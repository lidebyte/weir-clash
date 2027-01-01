use super::*;

#[derive(Debug)]
pub(super) enum HttpError {
    Transport { detail: String, proxy_only: bool },
    Source(String),
}

impl HttpError {
    pub(super) fn transport(detail: impl Into<String>, proxy_only: bool) -> Self {
        Self::Transport {
            detail: detail.into(),
            proxy_only,
        }
    }

    pub(super) fn detail(&self) -> &str {
        match self {
            Self::Transport { detail, .. } | Self::Source(detail) => detail,
        }
    }

    pub(super) fn into_check_error(self) -> CheckError {
        match self {
            Self::Source(detail) => CheckError::new(CheckErrorKind::SourceRejected, detail),
            Self::Transport { detail, proxy_only } => {
                let kind = if is_timeout_detail(&detail) {
                    CheckErrorKind::NetworkTimeout
                } else if proxy_only {
                    CheckErrorKind::ProxyUnavailable
                } else {
                    CheckErrorKind::Other
                };
                CheckError::new(kind, detail)
            }
        }
    }

    pub(super) fn merge(proxy: Self, direct: Self) -> Self {
        match (proxy, direct) {
            (_, Self::Source(detail)) => Self::Source(detail),
            (
                Self::Transport {
                    detail: proxy_detail,
                    ..
                },
                Self::Transport {
                    detail: direct_detail,
                    ..
                },
            ) => {
                // Both routes already failed. This is a general transport
                // failure, never a definitive "local proxy not ready" verdict.
                let timeout = is_timeout_detail(&proxy_detail) || is_timeout_detail(&direct_detail);
                Self::Transport {
                    detail: format!(
                        "proxy request failed: {proxy_detail}; direct request failed: {direct_detail}"
                    ),
                    proxy_only: timeout,
                }
            }
            (Self::Source(detail), _) => Self::Source(detail),
        }
    }
}

#[derive(Debug)]
pub(super) struct TransferSession<'a> {
    home: &'a Path,
    proxy_port: Option<u16>,
    proxy_exhausted: bool,
}

impl<'a> TransferSession<'a> {
    pub(super) fn new(home: &'a Path, proxy_port: Option<u16>) -> Self {
        Self {
            home,
            proxy_port,
            proxy_exhausted: false,
        }
    }

    pub(super) fn effective_proxy_port(&self) -> Option<u16> {
        if self.proxy_exhausted {
            None
        } else {
            self.proxy_port
        }
    }

    pub(super) fn mark_proxy_exhausted(&mut self, phase: &str) {
        if self.proxy_port.is_some() && !self.proxy_exhausted {
            self.proxy_exhausted = true;
            self.log_route(phase, "proxy -> retry -> direct_fallback");
        }
    }

    pub(super) fn log_route(&self, phase: &str, transition: &str) {
        append_route_log(self.home, phase, transition);
    }
}

pub(super) fn append_route_log(home: &Path, phase: &str, transition: &str) {
    if !home.is_absolute() {
        return;
    }
    let paths = weir_contract::RuntimePaths::new(home.to_path_buf());
    let Some(parent) = paths.supervisor_log.parent() else {
        return;
    };
    if fs::create_dir_all(parent).is_err() {
        return;
    }
    let line = format!(
        "[{}] [updater] route phase={} {}\n",
        chrono::Local::now().format("%Y-%m-%d %H:%M:%S"),
        phase,
        transition
    );
    if let Ok(mut file) = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&paths.supervisor_log)
    {
        let _ = file.write_all(line.as_bytes());
    }
}

pub(super) fn with_route_retries<T, F>(
    session: &mut TransferSession<'_>,
    phase: &str,
    mut operation: F,
) -> Result<T, HttpError>
where
    F: FnMut(Option<u16>, bool) -> Result<T, HttpError>,
{
    let mut proxy_error = None;
    if let Some(port) = session.effective_proxy_port() {
        for attempt in 1..=TRANSFER_MAX_ATTEMPTS {
            match operation(Some(port), true) {
                Ok(value) => {
                    session.log_route(phase, "path=proxy status=ok");
                    return Ok(value);
                }
                Err(err @ HttpError::Source(_)) => return Err(err),
                Err(err) => {
                    if attempt < TRANSFER_MAX_ATTEMPTS {
                        session.log_route(
                            phase,
                            &format!(
                                "proxy -> retry attempt={}/{}",
                                attempt + 1,
                                TRANSFER_MAX_ATTEMPTS
                            ),
                        );
                        std::thread::sleep(TRANSFER_RETRY_BACKOFF[attempt - 1]);
                    } else {
                        proxy_error = Some(err);
                    }
                }
            }
        }
        session.mark_proxy_exhausted(phase);
    }
    let direct_label = if session.proxy_port.is_some() {
        "direct_fallback"
    } else {
        "direct"
    };
    for attempt in 1..=TRANSFER_MAX_ATTEMPTS {
        match operation(None, false) {
            Ok(value) => {
                session.log_route(phase, &format!("path={direct_label} status=ok"));
                return Ok(value);
            }
            Err(err @ HttpError::Source(_)) => return Err(err),
            Err(err) => {
                if attempt < TRANSFER_MAX_ATTEMPTS {
                    session.log_route(
                        phase,
                        &format!(
                            "{direct_label} -> retry attempt={}/{}",
                            attempt + 1,
                            TRANSFER_MAX_ATTEMPTS
                        ),
                    );
                    std::thread::sleep(TRANSFER_RETRY_BACKOFF[attempt - 1]);
                } else if let Some(proxy_error) = proxy_error {
                    return Err(HttpError::merge(proxy_error, err));
                } else {
                    return Err(err);
                }
            }
        }
    }
    Err(HttpError::transport("transfer retries exhausted", false))
}

pub(super) struct RawHttpResponse {
    status: u16,
    etag: Option<String>,
    location: Option<String>,
    content_range: Option<String>,
    response: ureq::Response,
}

impl RawHttpResponse {
    pub(super) fn new(status: u16, response: ureq::Response) -> Self {
        Self {
            status,
            etag: response.header("etag").map(str::to_string),
            location: response.header("location").map(str::to_string),
            content_range: response.header("content-range").map(str::to_string),
            response,
        }
    }
}

pub(super) fn http_get(
    session: &mut TransferSession<'_>,
    phase: &str,
    url: &str,
    etag: Option<&str>,
    max_body: usize,
) -> Result<HttpResponse, HttpError> {
    let mut current = url.to_string();
    for _ in 0..5 {
        let response = with_route_retries(session, phase, |proxy_port, via_proxy| {
            let raw = open_response(proxy_port, via_proxy, &current, etag, None)?;
            read_http_response(raw, max_body, via_proxy)
        })?;
        if matches!(response.status, 301 | 302 | 303 | 307 | 308) {
            let Some(location) = response.location.as_deref() else {
                return Err(HttpError::Source(
                    "redirect response is missing Location".to_string(),
                ));
            };
            current = resolve_trusted_redirect(&current, location).map_err(HttpError::Source)?;
            continue;
        }
        return Ok(response);
    }
    Err(HttpError::Source("too many redirects".to_string()))
}

pub(super) fn read_http_response(
    raw: RawHttpResponse,
    max_body: usize,
    via_proxy: bool,
) -> Result<HttpResponse, HttpError> {
    let RawHttpResponse {
        status,
        etag,
        location,
        response,
        ..
    } = raw;
    if status == 304 {
        return Ok(HttpResponse {
            status,
            body: Vec::new(),
            etag,
            location,
        });
    }
    let mut body = Vec::new();
    let mut reader = response
        .into_reader()
        .take((max_body as u64).saturating_add(1));
    reader
        .read_to_end(&mut body)
        .map_err(|err| HttpError::transport(err.to_string(), via_proxy))?;
    if body.len() > max_body {
        return Err(HttpError::Source(format!(
            "response exceeded {max_body} byte limit"
        )));
    }
    Ok(HttpResponse {
        status,
        body,
        etag,
        location,
    })
}

pub(super) fn open_response(
    route_port: Option<u16>,
    via_proxy: bool,
    url: &str,
    etag: Option<&str>,
    range: Option<u64>,
) -> Result<RawHttpResponse, HttpError> {
    let https_only = !allow_local_http(url);
    let connector = tls_connector()?;
    let proxy = if via_proxy {
        let port =
            route_port.ok_or_else(|| HttpError::transport("missing local proxy port", true))?;
        let proxy = ureq::Proxy::new(format!("http://127.0.0.1:{port}"))
            .map_err(|err| HttpError::transport(err.to_string(), true))?;
        Some(proxy)
    } else {
        None
    };
    let agent = build_agent(https_only, proxy, connector);
    let mut req = agent.get(url);
    if let Some(etag) = etag {
        req = req.set("If-None-Match", etag);
    }
    if let Some(offset) = range {
        req = req.set("Range", &format!("bytes={offset}-"));
    }
    match req.call() {
        Ok(response) => {
            let status = response.status();
            Ok(RawHttpResponse::new(status, response))
        }
        Err(ureq::Error::Status(304, response)) => Ok(RawHttpResponse::new(304, response)),
        Err(ureq::Error::Status(code, _)) => Err(HttpError::Source(format!("HTTP {code}"))),
        Err(err) => Err(HttpError::transport(err.to_string(), via_proxy)),
    }
}

pub(super) fn tls_connector() -> Result<Arc<ureq::native_tls::TlsConnector>, HttpError> {
    ureq::native_tls::TlsConnector::new()
        .map(Arc::new)
        .map_err(|err| HttpError::transport(format!("TLS backend unavailable: {err}"), false))
}

pub(super) fn build_agent(
    https_only: bool,
    proxy: Option<ureq::Proxy>,
    connector: Arc<ureq::native_tls::TlsConnector>,
) -> ureq::Agent {
    let mut builder = ureq::AgentBuilder::new()
        .timeout_connect(HTTP_CONNECT_TIMEOUT)
        .timeout_read(HTTP_READ_IDLE_TIMEOUT)
        .timeout_write(HTTP_WRITE_TIMEOUT)
        .https_only(https_only)
        .redirects(0)
        .tls_connector(connector);
    if let Some(proxy) = proxy {
        builder = builder.proxy(proxy);
    }
    builder.build()
}

pub(super) fn parse_content_range(value: &str) -> Option<(u64, u64)> {
    let rest = value.trim().strip_prefix("bytes ")?;
    let (range, total) = rest.split_once('/')?;
    let (start, end) = range.split_once('-')?;
    let start: u64 = start.trim().parse().ok()?;
    let end: u64 = end.trim().parse().ok()?;
    if end < start {
        return None;
    }
    let total = if total.trim() == "*" {
        0
    } else {
        total.trim().parse::<u64>().ok()?
    };
    Some((start, total))
}

pub(super) fn cancel_requested(cancel: Option<&AtomicBool>) -> bool {
    cancel.is_some_and(|flag| flag.load(Ordering::Relaxed))
}

pub(super) fn cancelled_error() -> HttpError {
    HttpError::Source("update download cancelled".to_string())
}

pub(super) struct PartFile {
    path: PathBuf,
    file: File,
    #[cfg(target_os = "windows")]
    guard_id: u64,
    len: u64,
}

impl PartFile {
    pub(super) fn create(path: &Path) -> Result<Self, HttpError> {
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(true);
        #[cfg(target_os = "windows")]
        {
            use std::os::windows::fs::OpenOptionsExt;
            const FILE_SHARE_READ: u32 = 0x1;
            const FILE_SHARE_WRITE: u32 = 0x2;
            const FILE_SHARE_DELETE: u32 = 0x4;
            options.share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE);
        }
        let file = options
            .open(path)
            .map_err(|err| HttpError::Source(format!("cannot open package part file: {err}")))?;
        #[cfg(target_os = "windows")]
        let guard_id = {
            use std::os::windows::fs::OpenOptionsExt;
            const DELETE: u32 = 0x0001_0000;
            const FILE_SHARE_READ: u32 = 0x1;
            const FILE_SHARE_WRITE: u32 = 0x2;
            const FILE_SHARE_DELETE: u32 = 0x4;
            let mut guard_options = OpenOptions::new();
            guard_options
                .access_mode(DELETE)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE);
            let guard = guard_options.open(path).map_err(|err| {
                HttpError::Source(format!("cannot arm package part cleanup: {err}"))
            })?;
            let id = NEXT_PART_GUARD_ID.fetch_add(1, Ordering::Relaxed);
            part_guard_registry()
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .push((id, guard));
            id
        };
        Ok(Self {
            path: path.to_path_buf(),
            file,
            #[cfg(target_os = "windows")]
            guard_id,
            len: 0,
        })
    }

    pub(super) fn len(&self) -> u64 {
        self.len
    }

    pub(super) fn reset(&mut self) -> Result<(), HttpError> {
        self.file
            .set_len(0)
            .and_then(|_| self.file.seek(SeekFrom::Start(0)).map(|_| ()))
            .map_err(|err| HttpError::Source(format!("cannot reset package part file: {err}")))?;
        self.len = 0;
        Ok(())
    }

    pub(super) fn seek_end(&mut self) -> Result<(), HttpError> {
        self.len = self
            .file
            .seek(SeekFrom::End(0))
            .map_err(|err| HttpError::Source(format!("cannot seek package part file: {err}")))?;
        Ok(())
    }

    pub(super) fn write(&mut self, bytes: &[u8]) -> Result<(), HttpError> {
        self.file
            .write_all(bytes)
            .map_err(|err| HttpError::Source(format!("cannot write package part file: {err}")))?;
        self.len = self.len.saturating_add(bytes.len() as u64);
        Ok(())
    }

    pub(super) fn flush(&mut self) -> Result<(), HttpError> {
        self.file
            .flush()
            .map_err(|err| HttpError::Source(format!("cannot flush package part file: {err}")))
    }

    pub(super) fn sync_data(&mut self) -> Result<(), HttpError> {
        self.file
            .sync_data()
            .map_err(|err| HttpError::Source(format!("cannot sync package part file: {err}")))
    }

    pub(super) fn read_all(&mut self) -> Result<Vec<u8>, HttpError> {
        self.file
            .seek(SeekFrom::Start(0))
            .map_err(|err| HttpError::Source(format!("cannot seek package part file: {err}")))?;
        let mut bytes = Vec::new();
        self.file
            .read_to_end(&mut bytes)
            .map_err(|err| HttpError::Source(format!("cannot read package part file: {err}")))?;
        Ok(bytes)
    }
}

impl Drop for PartFile {
    fn drop(&mut self) {
        #[cfg(target_os = "windows")]
        {
            if let Ok(mut guards) = part_guard_registry().lock()
                && let Some(index) = guards.iter().position(|(id, _)| *id == self.guard_id)
            {
                guards.remove(index);
            }
        }
        let _ = fs::remove_file(&self.path);
    }
}

pub(super) fn download_package_to_part(
    session: &mut TransferSession<'_>,
    phase: &str,
    url: &str,
    expected_size: u64,
    part_path: &Path,
    on_chunk: &(dyn Fn(u64) + Send + Sync),
    cancel: Option<&AtomicBool>,
) -> Result<Vec<u8>, HttpError> {
    let mut part: Option<PartFile> = None;
    with_route_retries(session, phase, |proxy_port, via_proxy| {
        download_package_attempt(
            url,
            proxy_port,
            via_proxy,
            expected_size,
            part_path,
            &mut part,
            on_chunk,
            cancel,
        )
    })
}

#[allow(clippy::too_many_arguments)]
pub(super) fn download_package_attempt(
    url: &str,
    route_port: Option<u16>,
    via_proxy: bool,
    expected_size: u64,
    part_path: &Path,
    part: &mut Option<PartFile>,
    on_chunk: &(dyn Fn(u64) + Send + Sync),
    cancel: Option<&AtomicBool>,
) -> Result<Vec<u8>, HttpError> {
    let mut current = url.to_string();
    for _ in 0..5 {
        if cancel_requested(cancel) {
            return Err(cancelled_error());
        }
        if let Some(part_file) = part.as_mut() {
            part_file.sync_data()?;
        }
        let offset = part.as_ref().map(PartFile::len).unwrap_or(0);
        let raw = open_response(
            route_port,
            via_proxy,
            &current,
            None,
            (offset > 0).then_some(offset),
        )?;
        let RawHttpResponse {
            status,
            location,
            content_range,
            response,
            ..
        } = raw;
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            let Some(location) = location.as_deref() else {
                return Err(HttpError::Source(
                    "redirect response is missing Location".to_string(),
                ));
            };
            current = resolve_trusted_redirect(&current, location).map_err(HttpError::Source)?;
            continue;
        }
        if status != 200 && status != 206 {
            return Err(HttpError::Source(format!(
                "package download returned HTTP {status}"
            )));
        }
        let append = status == 206;
        if append {
            if offset == 0 {
                return Err(HttpError::Source(
                    "unexpected HTTP 206 without a partial download".to_string(),
                ));
            }
            let Some(content_range) = content_range.as_deref() else {
                return Err(HttpError::Source(
                    "HTTP 206 response is missing Content-Range".to_string(),
                ));
            };
            let Some((start, total)) = parse_content_range(content_range) else {
                return Err(HttpError::Source(
                    "invalid Content-Range header".to_string(),
                ));
            };
            if start != offset {
                return Err(HttpError::Source(
                    "Content-Range start does not match partial download".to_string(),
                ));
            }
            if expected_size > 0 && total != 0 && total != expected_size {
                return Err(HttpError::Source(
                    "Content-Range total does not match package size".to_string(),
                ));
            }
            let Some(part_file) = part.as_mut() else {
                return Err(HttpError::Source(
                    "Content-Range resume has no partial package".to_string(),
                ));
            };
            part_file.seek_end()?;
        } else {
            match part.as_mut() {
                Some(part_file) => {
                    part_file.reset()?;
                    if offset > 0 {
                        on_chunk(0);
                    }
                }
                None => {
                    *part = Some(PartFile::create(part_path)?);
                }
            }
        }
        let part_file = part.as_mut().expect("part file exists after status check");
        let mut reader = response.into_reader();
        let mut buffer = [0u8; 64 * 1024];
        let mut written = if append { offset } else { 0 };
        let max_allowed = if expected_size > 0 {
            expected_size
        } else {
            MAX_PACKAGE_BYTES as u64
        };
        loop {
            if cancel_requested(cancel) {
                return Err(cancelled_error());
            }
            let read = reader
                .read(&mut buffer)
                .map_err(|err| HttpError::transport(err.to_string(), via_proxy))?;
            if read == 0 {
                break;
            }
            written = written.saturating_add(read as u64);
            if written > max_allowed {
                return Err(HttpError::Source(
                    "package download exceeded expected size".to_string(),
                ));
            }
            part_file.write(&buffer[..read])?;
            on_chunk(written);
            if cancel_requested(cancel) {
                return Err(cancelled_error());
            }
        }
        part_file.flush()?;
        if cancel_requested(cancel) {
            return Err(cancelled_error());
        }
        if expected_size > 0 && written < expected_size {
            return Err(HttpError::transport(
                format!("package download ended early at {written} of {expected_size} bytes"),
                via_proxy,
            ));
        }
        return part_file.read_all();
    }
    Err(HttpError::Source("too many redirects".to_string()))
}
