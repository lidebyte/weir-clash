// Tests are organized by domain under tests/.
use super::parser::*;
use super::storage::*;
use super::yaml::*;
#[cfg(test)]
use super::*;

use std::io::{self, ErrorKind, Read, Write};

use std::net::{Shutdown, TcpListener, TcpStream};

use std::sync::Arc;

use std::sync::atomic::{AtomicBool, Ordering};

use std::thread::JoinHandle;

const MOCK_IO_TIMEOUT: Duration = Duration::from_secs(5);

const MOCK_ACCEPT_TIMEOUT: Duration = Duration::from_secs(5);

const MOCK_PEER_CLOSE_WAIT: Duration = Duration::from_millis(200);

const MOCK_LISTENER_POLL_INTERVAL: Duration = Duration::from_millis(5);

const MAX_MOCK_HEADER_BYTES: usize = 64 * 1024;

const MAX_MOCK_BODY_BYTES: usize = 1024 * 1024;

fn assert_no_yaml_merge_keys(value: &YamlValue) {
    match value {
        YamlValue::Sequence(items) => {
            for item in items {
                assert_no_yaml_merge_keys(item);
            }
        }
        YamlValue::Mapping(map) => {
            for (key, value) in map {
                assert_ne!(key.as_str(), Some("<<"));
                assert_no_yaml_merge_keys(key);
                assert_no_yaml_merge_keys(value);
            }
        }
        YamlValue::Tagged(tagged) => assert_no_yaml_merge_keys(&tagged.value),
        _ => {}
    }
}

struct MockServerHandle {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<String>>,
}

impl MockServerHandle {
    fn join(mut self) -> std::thread::Result<String> {
        self.stop.store(true, Ordering::SeqCst);
        match self.handle.take() {
            Some(handle) => handle.join(),
            None => Ok(String::new()),
        }
    }
}

impl Drop for MockServerHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn configure_mock_stream(stream: &TcpStream) -> io::Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(MOCK_IO_TIMEOUT))?;
    stream.set_write_timeout(Some(MOCK_IO_TIMEOUT))?;
    Ok(())
}

fn accept_mock_stream(listener: &TcpListener, stop: &AtomicBool) -> Option<TcpStream> {
    let deadline = Instant::now() + MOCK_ACCEPT_TIMEOUT;
    loop {
        if stop.load(Ordering::SeqCst) {
            return None;
        }
        match listener.accept() {
            Ok((stream, _)) => return Some(stream),
            Err(err) if err.kind() == ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    return None;
                }
                std::thread::sleep(MOCK_LISTENER_POLL_INTERVAL);
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => {}
            Err(_) => return None,
        }
    }
}

fn spawn_mock_connection<F>(handler: F) -> (u16, MockServerHandle)
where
    F: FnOnce(&mut TcpStream) -> String + Send + 'static,
{
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind mock subscription server");
    let port = listener
        .local_addr()
        .expect("mock subscription address")
        .port();
    listener
        .set_nonblocking(true)
        .expect("nonblocking mock subscription listener");
    let stop = Arc::new(AtomicBool::new(false));
    let thread_stop = Arc::clone(&stop);
    let handle = std::thread::spawn(move || {
        let Some(mut stream) = accept_mock_stream(&listener, &thread_stop) else {
            return String::new();
        };
        configure_mock_stream(&stream).expect("configure mock subscription stream");
        handler(&mut stream)
    });
    (
        port,
        MockServerHandle {
            stop,
            handle: Some(handle),
        },
    )
}

fn read_mock_request(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut request = Vec::new();
    let mut chunk = [0u8; 1024];
    let header_end = loop {
        if let Some(position) = request.windows(4).position(|window| window == b"\r\n\r\n") {
            break position + 4;
        }
        if request.len() >= MAX_MOCK_HEADER_BYTES {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "mock request headers exceed limit",
            ));
        }
        let read = stream.read(&mut chunk)?;
        if read == 0 {
            return Err(io::Error::new(
                ErrorKind::UnexpectedEof,
                "mock request closed before headers completed",
            ));
        }
        request.extend_from_slice(&chunk[..read]);
        if request.len() > MAX_MOCK_HEADER_BYTES {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "mock request headers exceed limit",
            ));
        }
    };
    let content_length = parse_mock_content_length(&request[..header_end])?;
    let received_body = request.len() - header_end;
    if received_body > content_length {
        request.truncate(header_end + content_length);
    }
    let mut remaining = content_length.saturating_sub(received_body);
    while remaining > 0 {
        let limit = remaining.min(chunk.len());
        let read = stream.read(&mut chunk[..limit])?;
        if read == 0 {
            return Err(io::Error::new(
                ErrorKind::UnexpectedEof,
                "mock request closed before body completed",
            ));
        }
        request.extend_from_slice(&chunk[..read]);
        remaining -= read;
    }
    Ok(request)
}

fn parse_mock_content_length(head: &[u8]) -> io::Result<usize> {
    let text = String::from_utf8_lossy(head);
    let mut content_length = 0usize;
    for line in text.split("\r\n").skip(1) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if !name.trim().eq_ignore_ascii_case("content-length") {
            continue;
        }
        let length = value.trim().parse::<usize>().map_err(|_| {
            io::Error::new(
                ErrorKind::InvalidData,
                "invalid mock request Content-Length",
            )
        })?;
        if length > MAX_MOCK_BODY_BYTES {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "mock request body exceeds limit",
            ));
        }
        content_length = length;
    }
    Ok(content_length)
}

fn drain_mock_peer(stream: &mut TcpStream) {
    let deadline = Instant::now() + MOCK_PEER_CLOSE_WAIT;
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
            Ok(_) => {}
            Err(err) if err.kind() == ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
}

fn write_mock_response(
    stream: &mut TcpStream,
    status_line: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> io::Result<()> {
    let mut head = format!("HTTP/1.1 {status_line}\r\n");
    for (name, value) in extra_headers {
        if name.eq_ignore_ascii_case("connection") || name.eq_ignore_ascii_case("content-length") {
            continue;
        }
        head.push_str(name);
        head.push_str(": ");
        head.push_str(value);
        head.push_str("\r\n");
    }
    head.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    ));
    let write_result = stream
        .write_all(head.as_bytes())
        .and_then(|_| stream.write_all(body));
    let _ = stream.flush();
    let _ = stream.shutdown(Shutdown::Write);
    drain_mock_peer(stream);
    write_result
}

fn base64_encode(input: &str) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes = input.as_bytes();
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        out.push(TABLE[(b[0] >> 2) as usize] as char);
        out.push(TABLE[(((b[0] & 3) << 4) | (b[1] >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b[1] & 15) << 2) | (b[2] >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b[2] & 63) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn serve_once(status_line: &'static str, body: Vec<u8>) -> (u16, MockServerHandle) {
    spawn_mock_connection(move |stream| {
        let request = read_mock_request(stream).expect("read subscription request");
        write_mock_response(stream, status_line, &[], &body).expect("write mock response");
        String::from_utf8_lossy(&request).to_string()
    })
}

fn temp_home(tag: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!(
        "weir-sub-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let paths = RuntimePaths::new(&root);
    paths.ensure_dirs().unwrap();
    root
}

mod core;
mod parse;
mod runtime;
