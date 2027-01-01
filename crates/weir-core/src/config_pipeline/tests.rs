// Tests are organized by domain under tests/.
#[cfg(test)]
use super::*;

use std::io::{BufRead, BufReader, ErrorKind, Read, Write};

use std::net::{Shutdown, TcpListener, TcpStream};

use std::thread::JoinHandle;

const SOCKET_IO_TIMEOUT: Duration = Duration::from_secs(2);

const PEER_CLOSE_WAIT: Duration = Duration::from_millis(200);

const LISTENER_POLL_INTERVAL: Duration = Duration::from_millis(5);

const ACCEPT_TIMEOUT: Duration = Duration::from_secs(10);

const MAX_REQUEST_HEADER_BYTES: usize = 64 * 1024;

const MAX_REQUEST_BODY_BYTES: usize = 1024 * 1024;

fn test_cfg() -> PipelineConfig {
    PipelineConfig {
        mixed_port: 53670,
        api_port: 53671,
        secret: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
        mode: "rule".to_string(),
        log_level: "warning".to_string(),
        core_running: false,
        tun_enabled: false,
        lock_mixed_port: false,
    }
}

fn parse_doc(value: Value) -> override_doc::OverrideDocument {
    override_doc::validate_document(&value).expect("valid override doc")
}

fn unique_test_dir(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "weir-config-pipeline-{tag}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0)
    ))
}

fn assert_no_preflight_temp_files(paths: &RuntimePaths) {
    let leftovers: Vec<String> = fs::read_dir(&paths.tmp)
        .map(|entries| {
            entries
                .filter_map(|entry| entry.ok())
                .map(|entry| entry.file_name().to_string_lossy().to_string())
                .filter(|name| name.starts_with("preflight-"))
                .collect()
        })
        .unwrap_or_default();
    assert!(
        leftovers.is_empty(),
        "preflight temp files were not cleaned up: {leftovers:?}"
    );
}

fn fake_cfg(api_port: u16) -> PipelineConfig {
    let mut cfg = test_cfg();
    cfg.api_port = api_port;
    cfg.core_running = true;
    cfg
}

fn configure_test_stream(stream: TcpStream) -> std::io::Result<TcpStream> {
    // Windows can inherit non-blocking state from a non-blocking listener.
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(SOCKET_IO_TIMEOUT))?;
    stream.set_write_timeout(Some(SOCKET_IO_TIMEOUT))?;
    Ok(stream)
}

fn read_test_request_path(stream: &mut TcpStream) -> Option<String> {
    let mut reader = BufReader::new(stream);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).ok()? == 0 {
        return None;
    }
    let path = request_line
        .split_whitespace()
        .nth(1)
        .unwrap_or("/")
        .to_string();
    let mut header_bytes = request_line.len();
    let mut content_length = 0usize;
    loop {
        let mut line = String::new();
        let read = reader.read_line(&mut line).ok()?;
        header_bytes += read;
        if header_bytes > MAX_REQUEST_HEADER_BYTES {
            return None;
        }
        if read == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.trim().eq_ignore_ascii_case("content-length") {
            content_length = value.trim().parse::<usize>().ok()?;
            if content_length > MAX_REQUEST_BODY_BYTES {
                return None;
            }
        }
    }
    let mut remaining = content_length;
    let mut scratch = [0u8; 512];
    while remaining > 0 {
        let limit = remaining.min(scratch.len());
        let read = reader.read(&mut scratch[..limit]).ok()?;
        if read == 0 {
            return None;
        }
        remaining -= read;
    }
    Some(path)
}

fn drain_peer_close(stream: &mut TcpStream) {
    let deadline = Instant::now() + PEER_CLOSE_WAIT;
    let mut drain = [0u8; 64];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        if stream.set_read_timeout(Some(remaining)).is_err() {
            break;
        }
        match stream.read(&mut drain) {
            Ok(0) => break,
            Ok(_) => continue,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
}

fn write_test_response(
    stream: &mut TcpStream,
    status_line: &str,
    content_type: Option<&str>,
    body: &str,
) -> std::io::Result<()> {
    let mut head = format!("HTTP/1.1 {status_line}\r\n");
    if let Some(content_type) = content_type {
        head.push_str("Content-Type: ");
        head.push_str(content_type);
        head.push_str("\r\n");
    }
    head.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    ));
    stream.write_all(head.as_bytes())?;
    stream.write_all(body.as_bytes())?;
    stream.flush()?;
    let _ = stream.shutdown(Shutdown::Write);
    drain_peer_close(stream);
    Ok(())
}

fn serve_fake_api_connection(stream: TcpStream, status_line: &str, body: &str) {
    let Ok(mut stream) = configure_test_stream(stream) else {
        return;
    };
    if read_test_request_path(&mut stream).is_some() {
        let _ = write_test_response(&mut stream, status_line, Some("application/json"), body);
    }
}

fn read_test_request_method_path_body(stream: &mut TcpStream) -> Option<(String, String, Vec<u8>)> {
    let mut reader = BufReader::new(stream);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).ok()? == 0 {
        return None;
    }
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next().unwrap_or("/").to_string();
    let mut header_bytes = request_line.len();
    let mut content_length = 0usize;
    loop {
        let mut line = String::new();
        let read = reader.read_line(&mut line).ok()?;
        header_bytes += read;
        if header_bytes > MAX_REQUEST_HEADER_BYTES {
            return None;
        }
        if read == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.trim().eq_ignore_ascii_case("content-length") {
            content_length = value.trim().parse::<usize>().ok()?;
            if content_length > MAX_REQUEST_BODY_BYTES {
                return None;
            }
        }
    }
    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        reader.read_exact(&mut body).ok()?;
    }
    Some((method, path, body))
}

fn spawn_fake_api(status_line: &'static str, body: String) -> (u16, JoinHandle<()>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind fake core API");
    listener
        .set_nonblocking(true)
        .expect("nonblocking fake core API");
    let port = listener.local_addr().expect("fake API addr").port();
    let handle = std::thread::spawn(move || {
        let deadline = Instant::now() + ACCEPT_TIMEOUT;
        loop {
            match listener.accept() {
                Ok((stream, _)) => {
                    serve_fake_api_connection(stream, status_line, &body);
                    break;
                }
                Err(err) if err.kind() == ErrorKind::WouldBlock => {
                    if Instant::now() >= deadline {
                        break;
                    }
                    std::thread::sleep(LISTENER_POLL_INTERVAL);
                }
                Err(_) => break,
            }
        }
    });
    (port, handle)
}

const DAILY_FIXTURE: &str = include_str!("../../tests/fixtures/daily-sanitized.yaml");

const MINIMAL_GEOSITE_DAT: &[u8] = &[
    0x0A, 0x20, 0x0A, 0x02, 0x63, 0x6E, 0x12, 0x10, 0x08, 0x02, 0x12, 0x0C, 0x65, 0x78, 0x61, 0x6D,
    0x70, 0x6C, 0x65, 0x2E, 0x74, 0x65, 0x73, 0x74, 0x12, 0x08, 0x08, 0x00, 0x12, 0x04, 0x74, 0x65,
    0x73, 0x74, 0x0A, 0x1D, 0x0A, 0x07, 0x70, 0x72, 0x69, 0x76, 0x61, 0x74, 0x65, 0x12, 0x07, 0x08,
    0x02, 0x12, 0x03, 0x6C, 0x61, 0x6E, 0x12, 0x09, 0x08, 0x00, 0x12, 0x05, 0x6C, 0x6F, 0x63, 0x61,
    0x6C,
];

static REAL_CORE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn seed_offline_geosite(paths: &RuntimePaths) {
    fs::create_dir_all(&paths.preflight_data).expect("create preflight data dir");
    fs::write(
        paths.preflight_data.join("GeoSite.dat"),
        MINIMAL_GEOSITE_DAT,
    )
    .expect("seed offline GeoSite.dat");
}

fn seed_offline_run_geosite(paths: &RuntimePaths) {
    fs::create_dir_all(&paths.run).expect("create runtime data dir");
    fs::write(paths.run.join("GeoSite.dat"), MINIMAL_GEOSITE_DAT)
        .expect("seed offline runtime GeoSite.dat");
}

fn test_mihomo_binary() -> Option<PathBuf> {
    if let Ok(env) = std::env::var("WEIR_TEST_MIHOMO") {
        let trimmed = env.trim();
        if !trimmed.is_empty() {
            let path = PathBuf::from(trimmed);
            if path.is_file() {
                return Some(path);
            }
        }
    }
    let candidate = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../_verify_v020/mihomo.exe");
    candidate.is_file().then_some(candidate)
}

fn free_loopback_port_pair() -> (u16, u16) {
    // Real mihomo must bind these ports itself, so both reservations are
    // released before spawning it; holding them simultaneously keeps the
    // pair distinct and leaves only a small, bounded reuse race.
    let mixed = TcpListener::bind(("127.0.0.1", 0)).expect("reserve mixed loopback port");
    let api = TcpListener::bind(("127.0.0.1", 0)).expect("reserve api loopback port");
    let mixed_port = mixed.local_addr().expect("mixed port address").port();
    let api_port = api.local_addr().expect("api port address").port();
    drop(mixed);
    drop(api);
    (mixed_port, api_port)
}

fn real_core_cfg() -> PipelineConfig {
    let mut cfg = test_cfg();
    let (mixed_port, api_port) = free_loopback_port_pair();
    cfg.mixed_port = mixed_port;
    cfg.api_port = api_port;
    cfg.tun_enabled = false;
    cfg.core_running = false;
    cfg
}

struct TempRootGuard {
    root: PathBuf,
}

impl Drop for TempRootGuard {
    fn drop(&mut self) {
        for _ in 0..20 {
            if fs::remove_dir_all(&self.root).is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

fn copy_mihomo_to_temp(root: &Path) -> PathBuf {
    let source = test_mihomo_binary().expect("real-core binary checked");
    let dir = root.join("core");
    fs::create_dir_all(&dir).expect("create core copy dir");
    let target = dir.join("mihomo.exe");
    fs::copy(&source, &target).expect("copy mihomo into temp dir");
    target
}

struct RealCore {
    child: std::process::Child,
    root: PathBuf,
}

impl RealCore {
    fn read_log(&self) -> String {
        fs::read_to_string(self.root.join("mihomo.log")).unwrap_or_default()
    }
}

impl Drop for RealCore {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        for _ in 0..20 {
            if fs::remove_dir_all(&self.root).is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

fn spawn_real_core_with_initial(
    root: &Path,
    exe: &Path,
    paths: &RuntimePaths,
    cfg: &PipelineConfig,
    initial_config: &str,
) -> RealCore {
    paths.ensure_dirs().expect("runtime dirs");
    fs::write(&paths.effective_config, initial_config.as_bytes())
        .expect("write initial config before spawn");
    let log_path = root.join("mihomo.log");
    let log = fs::File::create(&log_path).expect("create mihomo log");
    let mut cmd = Command::new(exe);
    cmd.arg("-f")
        .arg(&paths.effective_config)
        .arg("-d")
        .arg(&paths.run)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::from(
            log.try_clone().expect("clone mihomo log"),
        ))
        .stderr(std::process::Stdio::from(log));
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let child = cmd.spawn().expect("spawn real mihomo");
    let mut guard = RealCore {
        child,
        root: root.to_path_buf(),
    };
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if mihomo_api::get_version(cfg.api_port, &cfg.secret, Duration::from_millis(300)).is_ok() {
            break;
        }
        if let Ok(Some(status)) = guard.child.try_wait() {
            let log = guard.read_log();
            panic!(
                "real mihomo exited early ({status}): {}",
                truncate(&log, 1200)
            );
        }
        if Instant::now() >= deadline {
            let log = guard.read_log();
            panic!(
                "real mihomo did not become ready on API port {}: {}",
                cfg.api_port,
                truncate(&log, 1200)
            );
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    guard
}

fn spawn_real_core(
    root: &Path,
    exe: &Path,
    paths: &RuntimePaths,
    cfg: &PipelineConfig,
) -> RealCore {
    let initial = String::from_utf8_lossy(&minimal_base_config(cfg)).to_string();
    spawn_real_core_with_initial(root, exe, paths, cfg, &initial)
}

#[derive(Clone, Copy)]
enum ProviderMode {
    Ok,
    Slow(u64),
    Fail500,
}

struct TestProviderServer {
    port: u16,
    mode: std::sync::Arc<std::sync::Mutex<ProviderMode>>,
    requests: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    handle: Option<JoinHandle<()>>,
    connections: std::sync::Arc<std::sync::Mutex<Vec<JoinHandle<()>>>>,
}

impl TestProviderServer {
    fn start() -> Self {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{Arc, Mutex};

        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind test provider server");
        listener
            .set_nonblocking(true)
            .expect("nonblocking provider");
        let port = listener.local_addr().expect("provider addr").port();
        let mode = Arc::new(Mutex::new(ProviderMode::Ok));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let connections: Arc<Mutex<Vec<JoinHandle<()>>>> = Arc::new(Mutex::new(Vec::new()));
        let mode_thread = mode.clone();
        let requests_thread = requests.clone();
        let stop_thread = stop.clone();
        let connections_thread = connections.clone();
        let handle = std::thread::spawn(move || {
            while !stop_thread.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let mode_conn = mode_thread.clone();
                        let requests_conn = requests_thread.clone();
                        let spawned = std::thread::Builder::new()
                            .name("test-provider-conn".into())
                            .spawn(move || {
                                handle_test_provider_connection(stream, mode_conn, requests_conn)
                            });
                        match spawned {
                            Ok(connection) => connections_thread
                                .lock()
                                .expect("connections lock")
                                .push(connection),
                            Err(_) => break,
                        }
                    }
                    Err(err) if err.kind() == ErrorKind::WouldBlock => {
                        std::thread::sleep(LISTENER_POLL_INTERVAL);
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            port,
            mode,
            requests,
            stop,
            handle: Some(handle),
            connections,
        }
    }

    fn set_mode(&self, mode: ProviderMode) {
        *self.mode.lock().expect("mode lock") = mode;
    }

    fn request_count(&self) -> usize {
        self.requests.lock().expect("requests lock").len()
    }
}

impl Drop for TestProviderServer {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
        let mut connections = self
            .connections
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for connection in connections.drain(..) {
            let _ = connection.join();
        }
    }
}

fn handle_test_provider_connection(
    stream: TcpStream,
    mode: std::sync::Arc<std::sync::Mutex<ProviderMode>>,
    requests: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
) {
    let Ok(mut stream) = configure_test_stream(stream) else {
        return;
    };
    let Some(path) = read_test_request_path(&mut stream) else {
        return;
    };
    requests.lock().expect("requests lock").push(path.clone());
    let current = *mode.lock().expect("mode lock");
    let (status_line, content_type, body) = match current {
        ProviderMode::Fail500 => (
            "500 Internal Server Error",
            "text/plain; charset=utf-8",
            "provider error".to_string(),
        ),
        ProviderMode::Slow(ms) => {
            std::thread::sleep(Duration::from_millis(ms));
            ("200 OK", "text/yaml", provider_ok_body(&path).to_string())
        }
        ProviderMode::Ok => ("200 OK", "text/yaml", provider_ok_body(&path).to_string()),
    };
    let _ = write_test_response(&mut stream, status_line, Some(content_type), &body);
}

fn provider_ok_body(path: &str) -> &'static str {
    if path.contains("ads") {
        "payload:\n  - '+.ads.example.test'\n"
    } else if path.contains("proxy") {
        "payload:\n  - '+.proxy.example.test'\n"
    } else {
        "payload:\n  - 'DOMAIN-SUFFIX,cn.example.test'\n"
    }
}

/// Test-only rewrite of fixture provider URLs to the loopback provider
/// server (production validation keeps rejecting loopback provider URLs).
fn rewrite_provider_endpoints(
    composed_text: &str,
    server_port: u16,
    path_prefix: Option<&str>,
    url_prefix: &str,
) -> String {
    let mut value: Value = serde_json::from_str(composed_text).expect("composed json");
    if let Some(providers) = value
        .get_mut("rule-providers")
        .and_then(Value::as_object_mut)
    {
        for (name, entry) in providers.iter_mut() {
            let Some(map) = entry.as_object_mut() else {
                continue;
            };
            let file = match name.as_str() {
                "ads" => "ads.yaml",
                "proxy" => "proxy.yaml",
                "cn" => "cn.yaml",
                other => other,
            };
            map.insert(
                "url".into(),
                json!(format!("http://127.0.0.1:{server_port}/{url_prefix}{file}")),
            );
            if let Some(prefix) = path_prefix {
                map.insert("path".into(), json!(format!("{prefix}/{name}.yaml")));
            }
        }
    }
    serde_json::to_string_pretty(&value).expect("serialize rewritten config")
}

fn compose_daily_fixture(cfg: &PipelineConfig) -> Map<String, Value> {
    let profile: Value = serde_yaml::from_str(DAILY_FIXTURE).expect("fixture YAML");
    let profile_root = profile.as_object().expect("fixture object");
    compose_config(
        Some(profile_root),
        &parse_doc(json!({})),
        &app_whitelist::AppWhitelistConfig::default(),
        cfg,
    )
    .expect("daily fixture composes")
}

fn real_core_skip(test: &str) -> bool {
    if test_mihomo_binary().is_none() {
        eprintln!("skipping {test}: real mihomo archive not found (set WEIR_TEST_MIHOMO to run)");
        return true;
    }
    false
}

mod compose;
mod runtime;
