// Tests are organized by domain under tests/.
#[cfg(test)]
use super::*;

use crate::delay_test;

use std::io::{BufRead, BufReader, ErrorKind, Read, Write};

use std::net::Shutdown;

use std::sync::Arc;

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use std::thread::JoinHandle;

use weir_contract::{rpc_call, rpc_call_from};

const SOCKET_IO_TIMEOUT: Duration = Duration::from_secs(2);

const PEER_CLOSE_WAIT: Duration = Duration::from_millis(200);

const LISTENER_POLL_INTERVAL: Duration = Duration::from_millis(2);

const MAX_REQUEST_HEADER_BYTES: usize = 64 * 1024;

const MAX_REQUEST_BODY_BYTES: usize = 1024 * 1024;

#[derive(Default)]
struct FakeApiStats {
    delays: AtomicUsize,
    in_flight: AtomicUsize,
    max_in_flight: AtomicUsize,
    config_puts: AtomicUsize,
}

fn configure_fake_api_stream(stream: TcpStream) -> std::io::Result<TcpStream> {
    // Windows can inherit non-blocking state from a non-blocking listener.
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(SOCKET_IO_TIMEOUT))?;
    stream.set_write_timeout(Some(SOCKET_IO_TIMEOUT))?;
    Ok(stream)
}

fn read_fake_api_request(stream: &mut TcpStream) -> Option<(String, String)> {
    let mut reader = BufReader::new(stream);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).ok()? == 0 {
        return None;
    }
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let path = parts.next().unwrap_or("").to_string();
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
    Some((method, path))
}

fn drain_fake_api_peer_close(stream: &mut TcpStream) {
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

fn write_fake_api_response(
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
    drain_fake_api_peer_close(stream);
    Ok(())
}

fn fake_api_handle_conn(stream: TcpStream, delay_ms: u64, stats: Arc<FakeApiStats>) {
    let Ok(mut stream) = configure_fake_api_stream(stream) else {
        return;
    };
    let Some((method, path)) = read_fake_api_request(&mut stream) else {
        return;
    };
    if method == "PUT" && path.starts_with("/configs") {
        stats.config_puts.fetch_add(1, Ordering::SeqCst);
    }
    let is_delay = method == "GET" && path.starts_with("/proxies/") && path.contains("/delay");
    if is_delay {
        stats.delays.fetch_add(1, Ordering::Relaxed);
        let now = stats.in_flight.fetch_add(1, Ordering::AcqRel) + 1;
        stats.max_in_flight.fetch_max(now, Ordering::AcqRel);
        std::thread::sleep(Duration::from_millis(delay_ms));
        stats.in_flight.fetch_sub(1, Ordering::AcqRel);
        let _ = write_fake_api_response(
            &mut stream,
            "200 OK",
            Some("application/json"),
            "{\"delay\":42}",
        );
    } else {
        let _ = write_fake_api_response(&mut stream, "204 No Content", None, "");
    }
}

fn spawn_fake_mihomo_api(
    delay_ms: u64,
) -> (u16, Arc<FakeApiStats>, Arc<AtomicBool>, JoinHandle<()>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind fake core api");
    listener
        .set_nonblocking(true)
        .expect("nonblocking fake api");
    let port = listener.local_addr().expect("fake api addr").port();
    let stats = Arc::new(FakeApiStats::default());
    let stop = Arc::new(AtomicBool::new(false));
    let thread_stats = stats.clone();
    let thread_stop = stop.clone();
    let handle = std::thread::Builder::new()
        .name("fake-mihomo-api".into())
        .spawn(move || {
            let mut connections: Vec<JoinHandle<()>> = Vec::new();
            while !thread_stop.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let stats = thread_stats.clone();
                        let spawned = std::thread::Builder::new()
                            .name("fake-mihomo-conn".into())
                            .spawn(move || fake_api_handle_conn(stream, delay_ms, stats));
                        match spawned {
                            Ok(connection) => connections.push(connection),
                            Err(_) => break,
                        }
                    }
                    Err(err) if err.kind() == ErrorKind::WouldBlock => {
                        std::thread::sleep(LISTENER_POLL_INTERVAL);
                    }
                    Err(_) => break,
                }
            }
            for connection in connections {
                let _ = connection.join();
            }
        })
        .expect("spawn fake api");
    (port, stats, stop, handle)
}

fn build_stress_supervisor(home: &Path, api_port: u16, control_port: u16) -> Supervisor {
    let paths = RuntimePaths::new(home.to_path_buf());
    paths.ensure_dirs().expect("ensure runtime dirs");
    fs::write(&paths.override_json, "{\n}\n").expect("write override");
    let override_hash = hash_bytes(&fs::read(&paths.override_json).expect("read override"));
    let override_stamp = file_stamp(&paths.override_json);
    let mixed_port = if api_port == u16::MAX {
        1
    } else {
        api_port + 1
    };
    let runtime = RuntimeConfig {
        mixed_port,
        api_port,
        secret: "stress-secret".to_string(),
    };
    let manifest = Manifest {
        contract: CONTRACT_VERSION,
        active_slot: "slot-a".to_string(),
        last_known_good: "slot-a".to_string(),
        slots: BTreeMap::new(),
        updated_at: now(),
    };
    let config = ConfigStatusSnapshot {
        verified: true,
        checked_at: now(),
        duration_ms: 1,
        error: None,
        last_good_at: now(),
        seq: 1,
        reload_count: 0,
    };
    let subscriptions = SubscriptionManager::new(&paths);
    let (worker_tx, worker_rx) = channel();
    let effective_mixed_port = runtime.mixed_port;
    Supervisor {
        paths,
        runtime,
        effective_mixed_port,
        mixed_port_fallback: false,
        preferred_mixed_port: None,
        mixed_port_conflict: None,
        manifest,
        child: None,
        core_running: true,
        healthy: true,
        meta: true,
        version: "v1.19.35".to_string(),
        slot: "slot-a".to_string(),
        last_known_good: "slot-a".to_string(),
        mode: "rule".to_string(),
        config,
        last_failover: None,
        sysproxy_recovered: false,
        last_override_hash: Some(override_hash),
        last_profile_hash: None,
        last_override_stamp: override_stamp,
        last_profile_stamp: None,
        collector: None,
        delay_url: "http://127.0.0.1/generate_204".to_string(),
        delay_runner: DelayTestRunner::new(),
        subscriptions,
        tun_service_version: String::new(),
        tun_service_epoch: 0,
        tun_service_upgrade_required: false,
        tun_service_alignment: String::new(),
        started_at: now(),
        token: "stress-cli-token".to_string(),
        ui_token: "stress-token".to_string(),
        control_port,
        shutdown_requested: false,
        last_watch: Instant::now(),
        last_log_guard: Instant::now(),
        revision: 0,
        worker_tx,
        worker_rx,
        profile_apply_inflight: false,
        config_apply_inflight: false,
        tun_job_inflight: false,
        core_restart_attempts: 0,
        next_core_restart_at: None,
        core_watchdog_failed: false,
        tun_enabled: false,
        tun_installed: false,
        tun_service_running: false,
        tun_core_pid: None,
        tun_active_owner: false,
        tun_wintun_ready: false,
        tun_wintun_detail: String::new(),
        tun_last_error: String::new(),
        core_paused: false,
        standby_core_pending_at: None,
        session_end_cleaned: false,
        paused_takeover: PauseTakeoverMemory::default(),
        last_tun_state_poll: Instant::now(),
        startup_started: Instant::now(),
        startup_timing: StartupPhaseTiming::default(),
        startup_logged: std::sync::atomic::AtomicBool::new(false),
        #[cfg(test)]
        tun_runtime_hook: None,
        #[cfg(test)]
        tun_disable_hook: None,
        #[cfg(target_os = "windows")]
        child_job: None,
    }
}

fn unique_test_home(tag: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "weir-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ))
}

mod core;
mod runtime;
