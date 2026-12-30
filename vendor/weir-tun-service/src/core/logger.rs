use std::{
    collections::VecDeque,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
        mpsc::{self, SyncSender, TrySendError},
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};

use anyhow::Result;
use flexi_logger::{
    Cleanup, Criterion, DeferredNow, FileSpec, Naming, WriteMode,
    writers::{FileLogWriter, FileLogWriterBuilder, LogWriter as _},
};
use log::{Level, Record};
use once_cell::sync::{Lazy, OnceCell};
use parking_lot::{Mutex, RwLock};
use tracing_estuary::{Pipeline, PipelineBuilder};

use crate::core::paths::{ensure_persistent_state_layout, service_paths};
use crate::core::platform_security;
use crate::core::structure::WriterConfig;

// Buffered writes avoid flexi's one-syscall-per-line default; the background
// flusher bounds the hard-kill loss window.
const WRITE_BUFFER_CAPACITY: usize = 64 * 1024;
const WRITE_FLUSH_INTERVAL: Duration = Duration::from_millis(500);

const SERVICE_LOG_MAX_SIZE: u64 = 10 * 1024 * 1024;
const SERVICE_LOG_MAX_FILES: usize = 3;

static GLOBAL_WRITER: RwLock<Option<FileLogWriter>> = RwLock::new(None);
static SERVICE_LOG: OnceCell<Pipeline> = OnceCell::new();

/// Logs to stdout and to the service log file, since launchd and the Windows SCM discard stdout.
pub fn init_service_logging() {
    let (pipeline, file_error) = match service_log_writer()
        .and_then(|writer| PipelineBuilder::new().file_writer(writer).init())
    {
        Ok(pipeline) => (Ok(pipeline), None),
        Err(error) => (PipelineBuilder::new().init(), Some(error)),
    };
    match pipeline {
        Ok(pipeline) => {
            let _ = SERVICE_LOG.set(pipeline);
        }
        Err(error) => eprintln!("Failed to install service logging: {error:#}"),
    }
    if let Some(error) = file_error {
        tracing::warn!("Service log file unavailable, logging to stdout only: {error:#}");
    }
}

/// Writes out queued service log lines before the process exits.
pub fn flush_service_log() {
    if let Some(pipeline) = SERVICE_LOG.get() {
        pipeline.flush_all();
    }
}

fn service_log_writer() -> anyhow::Result<FileLogWriterBuilder> {
    ensure_persistent_state_layout()?;
    let directory = service_paths()?.logs_dir();
    platform_security::ensure_private_service_directory(&directory)?;
    Ok(FileLogWriter::builder(
        FileSpec::default()
            .directory(directory)
            .basename(crate::SERVICE_SLUG)
            .suppress_timestamp(),
    )
    .format(tracing_estuary::file_format_with_level)
    // Unbuffered, so a killed service keeps its last lines.
    .write_mode(WriteMode::Direct)
    // A restart must not rotate the previous run away.
    .append()
    .rotate(
        Criterion::Size(SERVICE_LOG_MAX_SIZE),
        Naming::TimestampsCustomFormat {
            current_infix: Some("latest"),
            format: "%Y-%m-%d_%H-%M-%S",
        },
        Cleanup::KeepLogFiles(SERVICE_LOG_MAX_FILES),
    ))
}

fn service_writer_builder(config: &WriterConfig) -> FileLogWriterBuilder {
    FileLogWriter::builder(
        FileSpec::default()
            .directory(config.directory.clone())
            .basename("service")
            .suppress_timestamp(),
    )
    .format(tracing_estuary::file_format_without_level)
    .write_mode(WriteMode::BufferAndFlushWith(
        WRITE_BUFFER_CAPACITY,
        WRITE_FLUSH_INTERVAL,
    ))
    .rotate(
        Criterion::Size(config.max_log_size),
        Naming::TimestampsCustomFormat {
            current_infix: Some("latest"),
            format: "%Y-%m-%d_%H-%M-%S",
        },
        Cleanup::KeepLogFiles(config.max_log_files),
    )
}

/// Resets the writer in place instead of rebuilding it: flexi's flusher thread
/// cannot be stopped, so every dropped writer would leak a thread and an fd.
pub async fn set_or_update_writer(config: &WriterConfig) -> Result<()> {
    let config = config.clone();
    tokio::task::spawn_blocking(move || configure_writer(&config)).await?
}

fn configure_writer(config: &WriterConfig) -> Result<()> {
    core_log_worker()?;
    let builder = service_writer_builder(config);
    let mut slot = GLOBAL_WRITER.write();
    match slot.as_ref() {
        Some(writer) => {
            // Propagate the drain failure so the buffered tail stays retryable.
            writer.flush()?;
            writer.reset(&builder)?;
        }
        None => *slot = Some(builder.try_build()?),
    }
    Ok(())
}

fn write_file_line(epoch: &Arc<()>, level: Level, line: &str) -> std::io::Result<()> {
    let guard = GLOBAL_WRITER.read();
    // Holding the writer lock through this check prevents a stale reader from writing into
    // the next owner's reset writer. Ring resets invalidate both queued and in-flight readers.
    if !LOG_RING.is_current(epoch) {
        return Ok(());
    }
    if let Some(writer) = guard.as_ref() {
        let mut now = DeferredNow::default();
        let args = format_args!("{line}");
        let record = Record::builder()
            .args(args)
            .level(level)
            .target("service")
            .build();
        writer.write(&mut now, &record)?;
    }
    Ok(())
}

fn flush_file_writer() {
    let guard = GLOBAL_WRITER.read();
    if let Some(writer) = guard.as_ref() {
        let _ = writer.flush();
    }
}

pub(super) const MAX_CORE_LINE_BYTES: usize = 16 * 1024;
const LOGS_QUEUE_LEN: usize = 100;
const MAX_RING_BYTES: usize = 256 * 1024;
const FILE_QUEUE_LEN: usize = 64;

struct RingState {
    logs: VecDeque<String>,
    bytes: usize,
    epoch: Arc<()>,
}

pub struct LogRing {
    inner: Mutex<RingState>,
}

impl LogRing {
    fn new() -> Self {
        Self {
            inner: Mutex::new(RingState {
                logs: VecDeque::with_capacity(LOGS_QUEUE_LEN),
                bytes: 0,
                epoch: Arc::new(()),
            }),
        }
    }

    pub fn reader_epoch(&self) -> Arc<()> {
        Arc::clone(&self.inner.lock().epoch)
    }

    fn is_current(&self, epoch: &Arc<()>) -> bool {
        Arc::ptr_eq(&self.inner.lock().epoch, epoch)
    }

    pub fn append_log(&self, epoch: &Arc<()>, log: String) {
        let mut state = self.inner.lock();
        if !Arc::ptr_eq(&state.epoch, epoch) {
            return;
        }
        // Readers already cap input bytes. Keep this boundary safe for every caller as well.
        let mut log = log;
        let mut end = log.len().min(MAX_CORE_LINE_BYTES);
        while !log.is_char_boundary(end) {
            end -= 1;
        }
        log.truncate(end);
        while state.logs.len() >= LOGS_QUEUE_LEN || state.bytes + log.len() > MAX_RING_BYTES {
            if let Some(old) = state.logs.pop_front() {
                state.bytes -= old.len();
            } else {
                break;
            }
        }
        state.bytes += log.len();
        state.logs.push_back(log);
    }

    pub fn get_logs(&self) -> Vec<String> {
        self.inner.lock().logs.iter().cloned().collect()
    }

    pub fn clear_logs(&self) {
        let mut state = self.inner.lock();
        state.logs.clear();
        state.bytes = 0;
        state.epoch = Arc::new(());
    }
}

pub static LOG_RING: Lazy<LogRing> = Lazy::new(LogRing::new);

enum CoreLogMessage {
    Line {
        epoch: Arc<()>,
        level: Level,
        line: String,
    },
    Flush(mpsc::Sender<()>),
}

struct CoreLogWorker {
    sender: SyncSender<CoreLogMessage>,
    dropped: Arc<AtomicU64>,
    // One worker belongs to the process-wide writer, across writer resets.
    _thread: JoinHandle<()>,
}

static CORE_LOG_WORKER: OnceCell<CoreLogWorker> = OnceCell::new();

fn core_log_worker() -> std::io::Result<&'static CoreLogWorker> {
    CORE_LOG_WORKER.get_or_try_init(|| {
        let (sender, receiver) = mpsc::sync_channel(FILE_QUEUE_LEN);
        let dropped = Arc::new(AtomicU64::new(0));
        let observed = Arc::clone(&dropped);
        let thread = std::thread::Builder::new()
            .name("core-log-writer".into())
            .spawn(move || {
                let mut failed = false;
                while let Ok(message) = receiver.recv() {
                    let lost = observed.swap(0, Ordering::Relaxed);
                    if lost != 0 {
                        tracing::warn!("Dropped {lost} core file log lines because the writer queue was full");
                    }
                    match message {
                        CoreLogMessage::Line { epoch, level, line } => match write_file_line(&epoch, level, &line) {
                            Ok(()) => failed = false,
                            Err(error) => {
                                if !failed {
                                    tracing::warn!("Core log file writer failed; continuing to drain output: {error}");
                                }
                                failed = true;
                            }
                        },
                        CoreLogMessage::Flush(done) => {
                            flush_file_writer();
                            let _ = done.send(());
                        }
                    }
                }
            })?;
        Ok(CoreLogWorker {
            sender,
            dropped,
            _thread: thread,
        })
    })
}

impl CoreLogWorker {
    fn enqueue(&self, epoch: &Arc<()>, level: Level, line: String) {
        if self
            .sender
            .try_send(CoreLogMessage::Line {
                epoch: Arc::clone(epoch),
                level,
                line,
            })
            .is_err()
        {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

const CORE_URI_SCHEMES: &[&str] = &[
    "https://",
    "http://",
    "hysteria2://",
    "anytls://",
    "socks5://",
    "vmess://",
    "vless://",
    "trojan://",
    "ssr://",
    "tuic://",
    "hy2://",
    "ss://",
];

const CORE_SENSITIVE_KEYS: &[&str] = &[
    "subscription-url",
    "subscription_url",
    "subscription",
    "authorization",
    "proxy-auth",
    "proxy_auth",
    "publickey",
    "public-key",
    "public_key",
    "privatekey",
    "private-key",
    "private_key",
    "password",
    "passwd",
    "psk",
    "api_key",
    "apikey",
    "api-key",
    "access_token",
    "access-token",
    "refresh_token",
    "refresh-token",
    "auth_token",
    "secret",
    "token",
    "uuid",
];

fn core_is_word_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-'
}

fn core_is_url_end(byte: u8) -> bool {
    byte.is_ascii_whitespace()
        || matches!(
            byte,
            b'"' | b'\'' | b',' | b';' | b')' | b']' | b'}' | b'<' | b'>' | b'`'
        )
}

fn core_is_hard_path_end(byte: u8) -> bool {
    byte.is_ascii_control()
        || matches!(
            byte,
            b'"' | b'\''
                | b'<'
                | b'>'
                | b'|'
                | b'*'
                | b'?'
                | b'('
                | b')'
                | b';'
                | b','
                | b'}'
                | b']'
                | b'{'
                | b'['
        )
}

fn redact_core_urls(input: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let bytes = input.as_bytes();
    let lower_bytes = lower.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;
    while i < len {
        let boundary_ok = i == 0 || !core_is_word_byte(bytes[i - 1]);
        let matched = CORE_URI_SCHEMES.iter().find_map(|scheme| {
            let scheme_len = scheme.len();
            (boundary_ok
                && i + scheme_len <= len
                && lower_bytes
                    .get(i..i + scheme_len)
                    .is_some_and(|tail| tail == scheme.as_bytes()))
            .then_some(scheme_len)
        });
        if let Some(scheme_len) = matched {
            out.push_str("[redacted-url]");
            let mut j = i + scheme_len;
            while j < len && !core_is_url_end(bytes[j]) {
                j += 1;
            }
            i = j;
            continue;
        }
        let ch = input[i..].chars().next().unwrap_or('\0');
        if ch == '\0' {
            break;
        }
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn redact_core_windows_users(input: &str) -> String {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;
    while i < len {
        let boundary_ok = i == 0 || !core_is_word_byte(bytes[i - 1]);
        if boundary_ok
            && i + 3 <= len
            && bytes[i].is_ascii_alphabetic()
            && bytes[i + 1] == b':'
            && matches!(bytes[i + 2], b'\\' | b'/')
        {
            let mut j = i + 2;
            while j < len && matches!(bytes[j], b'\\' | b'/') {
                j += 1;
            }
            if j + 5 <= len && bytes[j..j + 5].eq_ignore_ascii_case(b"users") {
                let after_users = j + 5;
                let mut sep = after_users;
                while sep < len && matches!(bytes[sep], b'\\' | b'/') {
                    sep += 1;
                }
                if sep > after_users && sep < len {
                    let username_start = sep;
                    let mut username_end = username_start;
                    while username_end < len
                        && !matches!(bytes[username_end], b'\\' | b'/')
                        && !core_is_hard_path_end(bytes[username_end])
                    {
                        username_end += 1;
                    }
                    if username_end > username_start {
                        out.push_str(&input[i..username_start]);
                        out.push_str("[user]");
                        i = username_end;
                        continue;
                    }
                }
            }
        }
        let ch = input[i..].chars().next().unwrap_or('\0');
        if ch == '\0' {
            break;
        }
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn core_sid_end(input: &str, start: usize) -> Option<usize> {
    let bytes = input.as_bytes();
    let len = bytes.len();
    if start + 4 > len
        || !bytes[start].eq_ignore_ascii_case(&b'S')
        || bytes[start + 1] != b'-'
        || bytes[start + 2] != b'1'
        || bytes[start + 3] != b'-'
    {
        return None;
    }
    let mut j = start + 4;
    let digit_start = j;
    while j < len && bytes[j].is_ascii_digit() {
        j += 1;
    }
    if j == digit_start {
        return None;
    }
    let mut groups = 0usize;
    while j < len && bytes[j] == b'-' {
        let next = j + 1;
        let mut k = next;
        while k < len && bytes[k].is_ascii_digit() {
            k += 1;
        }
        if k == next {
            break;
        }
        groups += 1;
        j = k;
    }
    if groups == 0 || (j < len && core_is_word_byte(bytes[j])) {
        return None;
    }
    Some(j)
}

fn core_is_uuid(text: &str) -> bool {
    if text.len() != 36 {
        return false;
    }
    for (index, byte) in text.bytes().enumerate() {
        if matches!(index, 8 | 13 | 18 | 23) {
            if byte != b'-' {
                return false;
            }
        } else if !byte.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

fn core_sensitive_value_span(input: &str) -> Option<(usize, usize)> {
    let bytes = input.as_bytes();
    let len = bytes.len();
    if len == 0 {
        return None;
    }
    let (key_quote, key_start) = match bytes[0] {
        b'"' | b'\'' => (Some(bytes[0]), 1usize),
        _ => (None, 0usize),
    };
    let mut key_end = key_start;
    while key_end < len
        && (bytes[key_end].is_ascii_alphanumeric() || matches!(bytes[key_end], b'_' | b'-'))
    {
        key_end += 1;
    }
    if key_end == key_start {
        return None;
    }
    let key = &input[key_start..key_end];
    if !CORE_SENSITIVE_KEYS
        .iter()
        .any(|wanted| key.eq_ignore_ascii_case(wanted))
    {
        return None;
    }
    let mut j = key_end;
    if let Some(quote) = key_quote {
        if j >= len || bytes[j] != quote {
            return None;
        }
        j += 1;
    }
    while j < len && bytes[j].is_ascii_whitespace() {
        j += 1;
    }
    if j >= len || !matches!(bytes[j], b':' | b'=') {
        return None;
    }
    j += 1;
    while j < len && bytes[j].is_ascii_whitespace() {
        j += 1;
    }
    let quote = if j < len && matches!(bytes[j], b'"' | b'\'') {
        let quote = bytes[j];
        j += 1;
        Some(quote)
    } else {
        None
    };
    let value_start = j;
    while j < len {
        if let Some(quote) = quote {
            if bytes[j] == quote {
                break;
            }
        } else if bytes[j].is_ascii_whitespace()
            || matches!(bytes[j], b',' | b';' | b'"' | b'\'' | b'}' | b']' | b')')
        {
            break;
        }
        j += 1;
    }
    if j > value_start {
        if quote.is_none() && input[value_start..j].eq_ignore_ascii_case("bearer") {
            let mut k = j;
            while k < len && bytes[k].is_ascii_whitespace() {
                k += 1;
            }
            while k < len {
                let byte = bytes[k];
                if byte.is_ascii_whitespace() || matches!(byte, b',' | b';' | b'"' | b'\'') {
                    break;
                }
                k += 1;
            }
            if k > j {
                return Some((value_start, k));
            }
        }
        return Some((value_start, j));
    }
    None
}

fn redact_core_tokens(input: &str) -> String {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;
    while i < len {
        let boundary_ok = i == 0 || !core_is_word_byte(bytes[i - 1]);
        if i + 36 <= len
            && let Some(candidate) = input.get(i..i + 36)
        {
            let end_ok = i + 36 == len || !core_is_word_byte(bytes[i + 36]);
            if boundary_ok && end_ok && core_is_uuid(candidate) {
                out.push_str("[uuid-redacted]");
                i += 36;
                continue;
            }
        }
        if boundary_ok && let Some(end) = core_sid_end(input, i) {
            out.push_str("[sid-redacted]");
            i = end;
            continue;
        }
        if boundary_ok
            && i + 7 <= len
            && input
                .get(i..i + 7)
                .is_some_and(|chunk| chunk.eq_ignore_ascii_case("bearer "))
        {
            out.push_str("Bearer [secret-redacted]");
            let mut j = i + 7;
            while j < len {
                let byte = bytes[j];
                if byte.is_ascii_whitespace()
                    || matches!(byte, b'"' | b'\'' | b',' | b';' | b')' | b']' | b'}')
                {
                    break;
                }
                j += 1;
            }
            i = j;
            continue;
        }
        if boundary_ok
            && let Some((value_start, value_end)) = core_sensitive_value_span(&input[i..])
        {
            let candidate = &input[i + value_start..i + value_end];
            let already_redacted = candidate.starts_with("[secret-redacted")
                || candidate.starts_with("[redacted-url")
                || candidate.starts_with("[uuid-redacted");
            if !already_redacted {
                out.push_str(&input[i..i + value_start]);
                out.push_str("[secret-redacted]");
                i += value_end;
                continue;
            }
        }
        if bytes[i].is_ascii_hexdigit() {
            let mut j = i;
            while j < len && bytes[j].is_ascii_hexdigit() {
                j += 1;
            }
            let end_ok = j == len || !core_is_word_byte(bytes[j]);
            if boundary_ok && end_ok && j - i >= 32 {
                out.push_str("[secret-redacted]");
                i = j;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap_or('\0');
        if ch == '\0' {
            break;
        }
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn redact_core_line(input: &str) -> String {
    let urls = redact_core_urls(input);
    let paths = redact_core_windows_users(&urls);
    redact_core_tokens(&paths)
}

pub fn write_core_line(epoch: &Arc<()>, level: Level, line: String) {
    let mut redacted = redact_core_line(&line);
    let mut end = redacted.len().min(MAX_CORE_LINE_BYTES);
    while !redacted.is_char_boundary(end) {
        end -= 1;
    }
    redacted.truncate(end);
    LOG_RING.append_log(epoch, redacted.clone());
    if let Some(worker) = CORE_LOG_WORKER.get() {
        worker.enqueue(epoch, level, redacted);
    }
}

pub fn flush_writer() {
    let Some(worker) = CORE_LOG_WORKER.get() else {
        return;
    };
    let (done, receiver) = mpsc::channel();
    let mut message = CoreLogMessage::Flush(done);
    let deadline = Instant::now() + Duration::from_secs(1);
    loop {
        match worker.sender.try_send(message) {
            Ok(()) => {
                let _ = receiver.recv_timeout(deadline.saturating_duration_since(Instant::now()));
                return;
            }
            Err(TrySendError::Disconnected(_)) => return,
            Err(TrySendError::Full(returned)) => {
                if Instant::now() >= deadline {
                    return;
                }
                message = returned;
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_bounds_bytes_and_rejects_outgoing_reader_tail() {
        let ring = LogRing::new();
        let outgoing = ring.reader_epoch();
        ring.append_log(&outgoing, "owner A".into());
        ring.clear_logs();
        let current = ring.reader_epoch();
        ring.append_log(&outgoing, "late owner A".into());
        for _ in 0..100 {
            ring.append_log(&current, "x".repeat(MAX_CORE_LINE_BYTES + 1));
        }
        let logs = ring.get_logs();
        assert!(logs.iter().all(|line| line.len() <= MAX_CORE_LINE_BYTES));
        assert!(logs.iter().map(String::len).sum::<usize>() <= MAX_RING_BYTES);
        assert!(!logs.iter().any(|line| line.contains("owner A")));
    }

    #[test]
    fn full_or_failed_file_queue_never_backpressures_output() {
        let (sender, receiver) = mpsc::sync_channel(FILE_QUEUE_LEN);
        let worker = CoreLogWorker {
            sender,
            dropped: Arc::new(AtomicU64::new(0)),
            _thread: std::thread::spawn(|| {}),
        };
        let epoch = Arc::new(());
        for _ in 0..FILE_QUEUE_LEN + 100 {
            worker.enqueue(&epoch, Level::Info, "fixture".into());
        }
        assert_eq!(worker.dropped.load(Ordering::Relaxed), 100);
        assert_eq!(receiver.try_iter().count(), FILE_QUEUE_LEN);
        drop(receiver);
        worker.enqueue(&epoch, Level::Info, "failed writer".into());
        assert_eq!(worker.dropped.load(Ordering::Relaxed), 101);
    }

    #[test]
    #[serial_test::serial]
    fn write_core_line_redacts_sensitive_samples_before_ring_and_disk() -> anyhow::Result<()> {
        let root = std::env::temp_dir().join(format!("service-log-redact-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        LOG_RING.clear_logs();
        configure_writer(&WriterConfig {
            directory: root.join("out").to_string_lossy().into_owned(),
            max_log_size: 1024 * 1024,
            max_log_files: 1,
        })?;
        let epoch = LOG_RING.reader_epoch();
        let sample = concat!(
            "fetch https://sub.example.test/api?key=sample-one ",
            r#"{"access_token":"sample-two","private_key":"sample-three","psk":"sample-four"} "#,
            "sid S-1-5-21-111-222-333-500 ",
            "path C:\\Users\\alice\\AppData\\Weir ",
            "vmess://sample-five@example.test:443"
        );
        write_core_line(&epoch, Level::Info, sample.to_string());
        flush_writer();
        let logs = LOG_RING.get_logs();
        let disk = std::fs::read_to_string(root.join("out/service_latest.log"))?;
        for (idx, forbidden) in [
            "sample-one",
            "sample-two",
            "sample-three",
            "sample-four",
            "sample-five",
            "sub.example.test",
            "S-1-5-21-111",
            "alice",
        ]
        .into_iter()
        .enumerate()
        {
            assert!(
                !disk.contains(forbidden),
                "disk fixture #{idx} was not redacted"
            );
            assert!(
                !logs.iter().any(|line| line.contains(forbidden)),
                "ring fixture #{idx} was not redacted"
            );
        }
        for marker in [
            "[redacted-url]",
            "[secret-redacted]",
            "[sid-redacted]",
            "[user]",
        ] {
            assert!(disk.contains(marker), "core log redaction marker missing");
        }
        configure_writer(&WriterConfig {
            directory: crate::core::paths::service_paths()?
                .logs_dir()
                .to_string_lossy()
                .into_owned(),
            max_log_size: 1024 * 1024,
            max_log_files: 1,
        })?;
        let _ = std::fs::remove_dir_all(&root);
        Ok(())
    }

    #[test]
    #[serial_test::serial]
    fn outgoing_reader_cannot_write_into_new_owner_ring_or_file() -> anyhow::Result<()> {
        let root = std::env::temp_dir().join(format!("service-log-owner-{}", std::process::id()));
        let configure = |name: &str| {
            configure_writer(&WriterConfig {
                directory: root.join(name).to_string_lossy().into_owned(),
                max_log_size: 1024 * 1024,
                max_log_files: 1,
            })
        };
        LOG_RING.clear_logs();
        configure("a")?;
        let old = LOG_RING.reader_epoch();
        let paused = Arc::new(std::sync::Barrier::new(2));
        let release = Arc::clone(&paused);
        let reader = std::thread::spawn(move || {
            release.wait();
            LOG_RING.append_log(&old, "outgoing-owner-tail".into());
            write_file_line(&old, Level::Info, "outgoing-owner-tail")
        });
        LOG_RING.clear_logs();
        configure("b")?;
        paused.wait();
        reader.join().expect("fixture reader failed")?;
        let current = LOG_RING.reader_epoch();
        write_file_line(&current, Level::Info, "current-owner")?;
        flush_file_writer();
        assert!(
            !LOG_RING
                .get_logs()
                .iter()
                .any(|line| line.contains("outgoing-owner-tail"))
        );
        let log = std::fs::read_to_string(root.join("b/service_latest.log"))?;
        assert!(log.contains("current-owner"));
        assert!(!log.contains("outgoing-owner-tail"));
        // Reset the persistent writer before removing only this fixture's directory.
        configure_writer(&WriterConfig {
            directory: crate::core::paths::service_paths()?
                .logs_dir()
                .to_string_lossy()
                .into_owned(),
            max_log_size: 1024 * 1024,
            max_log_files: 1,
        })?;
        std::fs::remove_dir_all(root)?;
        Ok(())
    }

    #[cfg(feature = "test")]
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial]
    async fn waiting_writer_configuration_does_not_block_status_or_output() -> anyhow::Result<()> {
        let root = std::env::temp_dir().join(format!("service-log-blocked-{}", std::process::id()));
        let credentials = crate::test_owner_credentials(&root)?;
        let owner = crate::core::auth::AuthenticatedOwner {
            key: crate::owner_key(&credentials.identity),
            identity: credentials.identity,
            app_data_root: root.clone(),
            is_admin: false,
        };
        let config = WriterConfig {
            directory: root.join("logs").to_string_lossy().into_owned(),
            max_log_size: 1024 * 1024,
            max_log_files: 1,
        };
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let held = std::thread::spawn(move || {
            let _writer = GLOBAL_WRITER.read();
            let _ = ready_tx.send(());
            let _ = release_rx.recv();
        });
        ready_rx.await?;
        let update = tokio::spawn(async move { set_or_update_writer(&config).await });
        // Yield to the configuration task while the file writer's lock is intentionally held.
        tokio::time::sleep(Duration::from_millis(25)).await;
        assert!(!update.is_finished());
        let progress = tokio::time::timeout(Duration::from_secs(1), async {
            crate::core::status::service_status_snapshot(&owner).await?;
            let mut drained = Vec::new();
            crate::core::manager::read_core_lines(&b"core output fixture\n"[..], |line| {
                drained.push(line)
            })
            .await;
            assert_eq!(drained, ["core output fixture"]);
            Ok::<_, anyhow::Error>(())
        })
        .await;
        let _ = release_tx.send(());
        held.join().expect("fixture holder failed");
        update.await??;
        progress??;
        configure_writer(&WriterConfig {
            directory: crate::core::paths::service_paths()?
                .logs_dir()
                .to_string_lossy()
                .into_owned(),
            max_log_size: 1024 * 1024,
            max_log_files: 1,
        })?;
        std::fs::remove_dir_all(root)?;
        Ok(())
    }
}
