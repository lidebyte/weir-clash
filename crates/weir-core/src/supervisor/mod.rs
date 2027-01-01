use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, Sender, TryRecvError, channel};
use std::time::{Duration, Instant};

use chrono::Local;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use weir_contract::{
    AgentControl, AppWhitelistEntry, CONTRACT_VERSION, ConfigIssueSnapshot, ConfigStatusSnapshot,
    ControlInfo, DataPlaneSnapshot, FailoverSnapshot, ProxyGroupSnapshot, ProxyNodeSnapshot,
    RpcRequest, RpcResponse, RuntimePaths, SupervisorSnapshot, TrayStatus, TunSnapshot,
    normalize_slot, weir_text,
};

use crate::agent::{sanitize_external, sanitize_name, sanitize_rule, sanitize_text};
use crate::app_whitelist::{self, AppWhitelistConfig};
use crate::config_pipeline::{
    PipelineConfig, PreparedConfig, commit_composed_config, ensure_default_override,
    minimal_base_config, preflight_active, preflight_override_text, prepare_active_config,
    prepare_profile_text_result, run_pipeline, run_pipeline_preloaded,
};
use crate::data_plane::{DataPlaneCollector, DataPlaneQuery};
use crate::delay_test::{DelayProbe, DelayTestRunner};
use crate::mihomo_api;
use crate::subscription::{
    CleanOutcome, DeletePlan, FetchedSubscription, PendingJob, SubscriptionManager,
};
use crate::sysproxy_guard;
use crate::takeover::{PauseTakeoverMemory, TakeoverMode};
use crate::tun::{self, TunError};

mod config_ops;
mod process;
mod proxy;
mod rpc;
mod rpc_handlers;
mod subscription_ops;
mod tun_ops;
mod watchdog;

use self::process::*;
use self::rpc::*;
use self::rpc_handlers::*;
use self::tun_ops::*;
#[cfg(test)]
use self::watchdog::*;

pub const HEALTH_PROBE_LIMIT: Duration = Duration::from_secs(10);
const PROBE_INTERVAL: Duration = Duration::from_millis(250);
const AUDIT_MAX_BYTES: u64 = 1024 * 1024;
const AUDIT_KEEP_FILES: usize = 3;
const SUPERVISOR_LOG_MAX_BYTES: u64 = 2 * 1024 * 1024;
const MIHOMO_LOG_MAX_BYTES: u64 = 2 * 1024 * 1024;
const LOG_KEEP_FILES: usize = 3;
const NODE_LIST_MAX: u64 = 100;
const CONNECTIONS_MAX: u64 = 100;
const MODE_STATE_FILE: &str = "routing-mode";

#[derive(Clone, Debug, Serialize, Deserialize)]
struct RuntimeConfig {
    mixed_port: u16,
    api_port: u16,
    secret: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
struct SlotInfo {
    version: String,
    meta: bool,
    installed_at: String,
    healthy: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Manifest {
    contract: u32,
    active_slot: String,
    last_known_good: String,
    slots: BTreeMap<String, SlotInfo>,
    updated_at: String,
}

impl Manifest {
    fn save(&mut self, path: &Path) -> Result<(), String> {
        self.updated_at = now();
        let bytes = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        weir_contract::write_bytes_atomic(path, &bytes).map_err(|e| e.to_string())
    }
}

// Local YAML imports carry up to 8 MiB documents JSON-escaped on one line.
const CONTROL_MAX_LINE: usize = 16 * 1024 * 1024;
const CONTROL_READ_TIMEOUT: Duration = Duration::from_secs(3);
const CORE_RESTART_MAX_ATTEMPTS: u32 = 3;

#[derive(Clone, Debug)]
enum ProfileJob {
    Subscription {
        job: PendingJob,
        fetched: FetchedSubscription,
        affects_active: bool,
    },
    LocalImport {
        name: String,
        raw_yaml: String,
        cleaned: CleanOutcome,
    },
    LocalNodes {
        name: String,
        cleaned: CleanOutcome,
        nodes: Vec<Value>,
    },
    Select {
        id: String,
        yaml: String,
    },
    DeleteCommit {
        id: String,
        yaml: String,
        plan: DeletePlan,
        tun_was_enabled: bool,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ConfigJobKind {
    Watch,
    AfterDelete,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TunJobKind {
    Install,
    Update,
    Uninstall,
}

enum WorkerEvent {
    ProfilePrepared {
        job: Box<ProfileJob>,
        result: Result<PreparedConfig, ConfigIssueSnapshot>,
    },
    ConfigPrepared {
        kind: ConfigJobKind,
        result: Result<PreparedConfig, ConfigIssueSnapshot>,
    },
    TunFinished {
        kind: TunJobKind,
        result: Result<String, TunError>,
    },
}

fn is_lower_hex_64(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn persist_private_token(path: &Path, token: &str) -> std::io::Result<()> {
    weir_contract::write_bytes_atomic_with(path, token.as_bytes(), |staged| {
        let _ = crate::tun::protect_private_file(staged);
    })?;
    let _ = crate::tun::protect_private_file(path);
    Ok(())
}

struct ProbeInfo {
    version: String,
    meta: bool,
    probe_ms: u64,
    attempts: u32,
}

struct ProbeFailure {
    reason: String,
    probe_ms: u64,
    attempts: u32,
}

/// Removes metadata/info rows and duplicate names before scheduling probes.
fn sanitize_delay_names(names: Vec<String>) -> Vec<String> {
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::with_capacity(names.len());
    for name in names {
        if name.trim().is_empty() || weir_contract::is_informational_node(&name) {
            continue;
        }
        if seen.insert(name.clone()) {
            out.push(name);
        }
    }
    out
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct StartupPhaseTiming {
    config_load_ms: u64,
    core_spawn_ms: u64,
    core_ready_ms: u64,
    first_snapshot_ms: u64,
    total_ready_ms: u64,
}

impl StartupPhaseTiming {
    fn from_millis(config_load_ms: u64, core_spawn_ms: u64, core_ready_ms: u64) -> Self {
        Self {
            config_load_ms,
            core_spawn_ms,
            core_ready_ms,
            first_snapshot_ms: 0,
            total_ready_ms: core_ready_ms,
        }
    }

    fn with_first_snapshot(mut self, first_snapshot_ms: u64, total_ready_ms: u64) -> Self {
        self.first_snapshot_ms = first_snapshot_ms;
        self.total_ready_ms = total_ready_ms;
        self
    }

    fn summary(&self) -> String {
        format!(
            "startup phases config_load_ms={} core_spawn_ms={} core_ready_ms={} first_snapshot_ms={} total_ready_ms={}",
            self.config_load_ms,
            self.core_spawn_ms,
            self.core_ready_ms,
            self.first_snapshot_ms,
            self.total_ready_ms
        )
    }
}

fn duration_ms(duration: Duration) -> u64 {
    duration.as_millis().min(u128::from(u64::MAX)) as u64
}

pub struct Supervisor {
    paths: RuntimePaths,
    runtime: RuntimeConfig,
    /// Cached `overrides.mixed-port` (or runtime fallback). Refreshed only at
    /// bootstrap and after a validated config apply; hot paths read memory.
    effective_mixed_port: u16,
    mixed_port_fallback: bool,
    preferred_mixed_port: Option<u16>,
    mixed_port_conflict: Option<u16>,
    manifest: Manifest,
    child: Option<Child>,
    core_running: bool,
    healthy: bool,
    meta: bool,
    version: String,
    slot: String,
    last_known_good: String,
    mode: String,
    config: ConfigStatusSnapshot,
    last_failover: Option<FailoverSnapshot>,
    sysproxy_recovered: bool,
    last_override_hash: Option<u64>,
    last_profile_hash: Option<u64>,
    last_override_stamp: Option<FileStamp>,
    last_profile_stamp: Option<FileStamp>,
    collector: Option<DataPlaneCollector>,
    delay_url: String,
    delay_runner: DelayTestRunner,
    subscriptions: SubscriptionManager,
    tun_service_version: String,
    tun_service_epoch: u16,
    tun_service_upgrade_required: bool,
    tun_service_alignment: String,
    started_at: String,
    token: String,
    ui_token: String,
    control_port: u16,
    shutdown_requested: bool,
    last_watch: Instant,
    last_log_guard: Instant,
    revision: u64,
    worker_tx: Sender<WorkerEvent>,
    worker_rx: Receiver<WorkerEvent>,
    profile_apply_inflight: bool,
    config_apply_inflight: bool,
    tun_job_inflight: bool,
    core_restart_attempts: u32,
    next_core_restart_at: Option<Instant>,
    core_watchdog_failed: bool,
    tun_enabled: bool,
    tun_installed: bool,
    tun_service_running: bool,
    tun_core_pid: Option<u32>,
    tun_active_owner: bool,
    tun_wintun_ready: bool,
    tun_wintun_detail: String,
    tun_last_error: String,
    core_paused: bool,
    standby_core_pending_at: Option<Instant>,
    session_end_cleaned: bool,
    paused_takeover: PauseTakeoverMemory,
    last_tun_state_poll: Instant,
    startup_started: Instant,
    startup_timing: StartupPhaseTiming,
    startup_logged: std::sync::atomic::AtomicBool,
    #[cfg(test)]
    tun_runtime_hook: Option<TunRuntimeHook>,
    #[cfg(test)]
    tun_disable_hook: Option<TunDisableHook>,
    #[cfg(target_os = "windows")]
    child_job: Option<isize>,
}

#[cfg(test)]
type TunRuntimeHook = Box<dyn FnMut(&Path, &str, u16) -> Result<(), String> + Send>;
#[cfg(test)]
type TunDisableHook = Box<dyn FnMut() -> Result<(), TunError> + Send>;

#[cfg(target_os = "windows")]
mod child_job {
    use std::ffi::c_void;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateJobObjectW(attrs: *mut c_void, name: *const u16) -> *mut c_void;
        fn SetInformationJobObject(
            job: *mut c_void,
            class: u32,
            info: *mut c_void,
            len: u32,
        ) -> i32;
        fn AssignProcessToJobObject(job: *mut c_void, process: *mut c_void) -> i32;
        fn CloseHandle(handle: *mut c_void) -> i32;
    }

    /// Job with JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE so a forced L1 death
    /// (Task Manager / Stop-Process -Force) never leaves an orphaned core
    /// holding the mixed/API ports.
    pub fn create_kill_on_close() -> Option<isize> {
        unsafe {
            let job = CreateJobObjectW(std::ptr::null_mut(), std::ptr::null());
            if job.is_null() {
                return None;
            }
            // JOBOBJECT_EXTENDED_LIMIT_INFORMATION is 144 bytes on x64;
            // BasicLimitInformation.LimitFlags sits at byte offset 16.
            let mut info = [0u64; 18];
            *(info.as_mut_ptr().cast::<u8>().add(16) as *mut u32) = 0x0000_2000;
            let ok = SetInformationJobObject(job, 9, info.as_mut_ptr().cast(), 144);
            if ok == 0 {
                CloseHandle(job);
                return None;
            }
            Some(job as isize)
        }
    }

    pub fn assign(job: isize, process: *mut c_void) -> bool {
        unsafe { AssignProcessToJobObject(job as *mut c_void, process) != 0 }
    }

    pub fn close(job: isize) {
        unsafe {
            CloseHandle(job as *mut c_void);
        }
    }
}

fn now() -> String {
    Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

pub(crate) fn record_trajectory_event(kind: &str, detail: &str) {
    let sanitized = weir_diagnostics::redact_text(&sanitize_external(detail, 240));
    weir_contract::trajectory::record(kind, &sanitized);
}

fn normalize_mode(value: &str) -> Option<&'static str> {
    match value.trim().to_ascii_lowercase().as_str() {
        "rule" => Some("rule"),
        "global" => Some("global"),
        "direct" => Some("direct"),
        _ => None,
    }
}

fn saved_mode_or_rule(value: Option<&str>) -> &'static str {
    value.and_then(normalize_mode).unwrap_or("rule")
}

fn hot_reload_allowed(allow_hot_reload: bool, core_running: bool, healthy: bool) -> bool {
    allow_hot_reload && core_running && healthy
}

fn random_secret_hex() -> Result<String, String> {
    let mut buf = [0u8; 32];
    fill_random(&mut buf)?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

#[cfg(target_os = "windows")]
fn fill_random(buf: &mut [u8]) -> Result<(), String> {
    #[link(name = "bcrypt")]
    unsafe extern "system" {
        fn BCryptGenRandom(
            algorithm: *mut core::ffi::c_void,
            buffer: *mut u8,
            len: u32,
            flags: u32,
        ) -> i32;
    }
    let status = unsafe {
        BCryptGenRandom(
            std::ptr::null_mut(),
            buf.as_mut_ptr(),
            buf.len() as u32,
            0x0000_0002,
        )
    };
    if status != 0 {
        return Err(format!("BCryptGenRandom failed with status {status}"));
    }
    Ok(())
}

#[cfg(not(target_os = "windows"))]
fn fill_random(_buf: &mut [u8]) -> Result<(), String> {
    Err("no operating-system CSPRNG is available".to_string())
}

fn pick_free_port() -> Result<u16, String> {
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    drop(listener);
    Ok(port)
}

fn pick_free_port_excluding(excluded: u16) -> Result<u16, String> {
    for _ in 0..16 {
        let port = pick_free_port()?;
        if port != excluded {
            return Ok(port);
        }
    }
    Err("cannot pick a distinct loopback mixed port".to_string())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct MixedPortSelection {
    port: u16,
    preferred: Option<u16>,
    fallback: bool,
    conflict: Option<u16>,
    legacy_port: Option<u16>,
}

fn mixed_port_bindable(port: u16, api_port: u16) -> bool {
    port != 0 && port != api_port && TcpListener::bind(("127.0.0.1", port)).is_ok()
}

fn scan_mixed_port_fallback_with<P>(api_port: u16, mut bindable: P) -> Option<u16>
where
    P: FnMut(u16, u16) -> bool,
{
    use weir_contract::config_schema::{MIXED_PORT_RANGE_END, MIXED_PORT_RANGE_START};
    (MIXED_PORT_RANGE_START..=MIXED_PORT_RANGE_END).find(|port| bindable(*port, api_port))
}

fn select_mixed_port_with<P, F>(
    preferred: Option<u16>,
    api_port: u16,
    mut bindable: P,
    mut dynamic_fallback: F,
) -> Result<MixedPortSelection, String>
where
    P: FnMut(u16, u16) -> bool,
    F: FnMut(u16) -> Result<u16, String>,
{
    use weir_contract::config_schema::DEFAULT_MIXED_PORT;
    if let Some(port) = preferred {
        if bindable(port, api_port) {
            return Ok(MixedPortSelection {
                port,
                preferred: Some(port),
                fallback: false,
                conflict: None,
                legacy_port: None,
            });
        }
        let fallback = match scan_mixed_port_fallback_with(api_port, &mut bindable) {
            Some(port) => port,
            None => dynamic_fallback(api_port)?,
        };
        return Ok(MixedPortSelection {
            port: fallback,
            preferred: Some(port),
            fallback: true,
            conflict: Some(port),
            legacy_port: None,
        });
    }
    if bindable(DEFAULT_MIXED_PORT, api_port) {
        return Ok(MixedPortSelection {
            port: DEFAULT_MIXED_PORT,
            preferred: None,
            fallback: false,
            conflict: None,
            legacy_port: None,
        });
    }
    let fallback = match scan_mixed_port_fallback_with(api_port, &mut bindable) {
        Some(port) => port,
        None => dynamic_fallback(api_port)?,
    };
    Ok(MixedPortSelection {
        port: fallback,
        preferred: None,
        fallback: true,
        conflict: None,
        legacy_port: None,
    })
}

/// Deterministic listener selection: a free fixed port wins outright; an
/// occupied fixed port falls back inside 17890..=17990 and records the
/// conflict so UI/CLI can explain what happened. Automatic mode prefers 17890
/// and only steps forward when it is occupied.
fn select_mixed_port(preferred: Option<u16>, api_port: u16) -> Result<MixedPortSelection, String> {
    select_mixed_port_with(
        preferred,
        api_port,
        mixed_port_bindable,
        pick_free_port_excluding,
    )
}

fn requested_mixed_port(paths: &RuntimePaths) -> Option<u16> {
    crate::settings::preferred_mixed_port(&paths.home)
        .or_else(|| crate::override_store::effective_mixed_port(paths))
}

/// Requested control port. `0` means the OS assigns an ephemeral loopback
/// port; `WEIR_CONTROL_PORT` is honored only as an explicit test/integration
/// override and invalid values fall back to `0`, never to a fixed port.
fn desired_control_port(override_value: Option<&str>) -> u16 {
    override_value
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .and_then(|value| value.parse::<u16>().ok())
        .unwrap_or(0)
}

fn bind_control_listener(requested_port: u16) -> Result<(TcpListener, u16), String> {
    let listener = TcpListener::bind(("127.0.0.1", requested_port))
        .map_err(|e| format!("control port {requested_port} unavailable: {e}"))?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    listener.set_nonblocking(true).map_err(|e| e.to_string())?;
    Ok((listener, port))
}

fn control_exe_path() -> String {
    let text = std::env::current_exe()
        .map(|path| path.to_string_lossy().to_string())
        .unwrap_or_default();
    text.strip_prefix(r"\\?\")
        .unwrap_or(text.as_str())
        .to_string()
}

fn control_record_is_stale(info: &ControlInfo, live_image: Option<&str>) -> bool {
    if info.contract != CONTRACT_VERSION
        || info.port == 0
        || info.pid == 0
        || info.exe_path.trim().is_empty()
    {
        return true;
    }
    match live_image {
        Some(image) => !weir_contract::autostart::same_exe_path(image, &info.exe_path),
        None => true,
    }
}

/// Removes a stale `run/control.json` before a new supervisor starts. A live
/// record matching its process image is left for the subsequent atomic write.
fn cleanup_stale_control_file(path: &Path) -> bool {
    let Ok(bytes) = fs::read(path) else {
        return false;
    };
    let stale = match serde_json::from_slice::<ControlInfo>(&bytes) {
        Ok(info) => {
            let live_image = (info.pid != 0)
                .then(|| weir_contract::instance::process_image_path(info.pid))
                .flatten();
            control_record_is_stale(&info, live_image.as_deref())
        }
        Err(_) => true,
    };
    if stale {
        fs::remove_file(path).is_ok()
    } else {
        false
    }
}

fn write_private_control_info(path: &Path, info: &ControlInfo) -> std::io::Result<()> {
    let bytes =
        serde_json::to_vec_pretty(info).map_err(|err| std::io::Error::other(err.to_string()))?;
    write_private_bytes_atomic(path, &bytes)
}

fn write_private_bytes_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    weir_contract::write_bytes_atomic_with(path, bytes, |staged| {
        let _ = crate::tun::protect_private_file(staged);
    })?;
    let _ = crate::tun::protect_private_file(path);
    Ok(())
}

fn write_override_backup_file(path: &Path, raw: &str) -> std::io::Result<()> {
    weir_contract::write_bytes_atomic(path, raw.as_bytes())
}

fn remove_control_file_if_owned(path: &Path, pid: u32, token: &str) -> bool {
    let Ok(bytes) = fs::read(path) else {
        return false;
    };
    let Ok(info) = serde_json::from_slice::<ControlInfo>(&bytes) else {
        return false;
    };
    if info.pid != pid || info.token != token {
        return false;
    }
    fs::remove_file(path).is_ok()
}

impl Drop for Supervisor {
    fn drop(&mut self) {
        if std::thread::panicking() {
            let _ = sysproxy_guard::restore_from_receipt_for_port(
                &self.paths.sysproxy_receipt,
                Some(self.effective_mixed_port()),
            );
            if tun::read_session(&self.paths).is_some() {
                let _ = tun::stop_clash_with_timeout(&self.paths, Duration::from_millis(500));
            }
            let _ = tun::flush_dns_cache();
        }
        #[cfg(target_os = "windows")]
        if let Some(job) = self.child_job.take() {
            child_job::close(job);
        }
    }
}

impl Supervisor {
    pub fn bootstrap(paths: RuntimePaths) -> Result<(Self, TcpListener), String> {
        let startup_started = Instant::now();
        paths.ensure_dirs().map_err(|e| e.to_string())?;
        ensure_default_override(&paths).map_err(|e| e.to_string())?;

        let (runtime, port_selection) = load_or_create_runtime_with_selection(&paths)?;
        let manifest = load_or_bootstrap_manifest(&paths)?;
        let config_load_ms = duration_ms(startup_started.elapsed());
        let active_slot = manifest.active_slot.clone();
        let last_known_good = manifest.last_known_good.clone();

        let control_override = std::env::var("WEIR_CONTROL_PORT").ok();
        let requested_control_port = desired_control_port(control_override.as_deref());
        let stale_control_removed = cleanup_stale_control_file(&paths.control_file);
        let (listener, control_port) = bind_control_listener(requested_control_port)?;

        let started_at = now();
        let token = random_secret_hex()?;
        let ui_token = match std::env::var("WEIR_UI_TOKEN")
            .ok()
            .map(|value| value.trim().to_ascii_lowercase())
            .filter(|value| is_lower_hex_64(value))
        {
            Some(value) => value,
            None => random_secret_hex()?,
        };
        let (worker_tx, worker_rx) = channel();
        let subscriptions = SubscriptionManager::new(&paths);
        let profile_recovery = recover_active_profile(&paths, &subscriptions);
        let profile_path = paths
            .active_profile()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        let collector = Some(DataPlaneCollector::start(
            runtime.api_port,
            runtime.secret.clone(),
            profile_path,
        ));
        let delay_url = std::env::var("WEIR_DELAY_URL")
            .ok()
            .filter(|value| !value.trim().is_empty())
            .unwrap_or_else(|| weir_contract::config_schema::SPEED_TEST_URL_DEFAULT.to_string());
        let saved_mode_text = fs::read_to_string(paths.run.join(MODE_STATE_FILE)).ok();
        let initial_mode = saved_mode_or_rule(saved_mode_text.as_deref()).to_string();
        let scm = tun::scm_state();
        let tun_alignment = tun::probe_alignment(scm.installed, scm.running);
        let initial_mixed_port = port_selection.port;
        let legacy_mixed_port = port_selection.legacy_port;
        let mut sup = Self {
            paths,
            runtime,
            effective_mixed_port: initial_mixed_port,
            mixed_port_fallback: port_selection.fallback,
            preferred_mixed_port: port_selection.preferred,
            mixed_port_conflict: port_selection.conflict,
            manifest,
            child: None,
            core_running: false,
            healthy: false,
            meta: false,
            version: String::new(),
            slot: active_slot.clone(),
            last_known_good: last_known_good.clone(),
            mode: initial_mode,
            config: ConfigStatusSnapshot {
                verified: true,
                checked_at: String::new(),
                duration_ms: 0,
                error: None,
                last_good_at: String::new(),
                seq: 0,
                reload_count: 0,
            },
            last_failover: None,
            sysproxy_recovered: false,
            last_override_hash: None,
            last_profile_hash: None,
            last_override_stamp: None,
            last_profile_stamp: None,
            collector,
            delay_url,
            delay_runner: DelayTestRunner::new(),
            subscriptions,
            tun_service_version: if scm.installed {
                if tun_alignment.installed_version.is_empty() {
                    format!("weir-tun-service-ipc v{}", tun::BUNDLED_TUN_SERVICE_VERSION)
                } else {
                    tun_alignment.installed_version.clone()
                }
            } else {
                String::new()
            },
            tun_service_epoch: tun_alignment.epoch,
            tun_service_upgrade_required: tun_alignment.upgrade_required,
            tun_service_alignment: tun_alignment.detail.clone(),
            started_at,
            token,
            ui_token,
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
            tun_installed: scm.installed,
            tun_service_running: scm.running,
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
            startup_started,
            startup_timing: StartupPhaseTiming::default(),
            startup_logged: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            tun_runtime_hook: None,
            #[cfg(test)]
            tun_disable_hook: None,
            #[cfg(target_os = "windows")]
            child_job: None,
        };
        sup.log("supervisor bootstrap begin");
        if let Some(detail) = profile_recovery {
            sup.log(detail);
        }
        let _ = persist_private_token(&sup.paths.run.join("ui.token"), &sup.ui_token);

        // Dead-man self-heal: a previous abnormal exit may have left the OS
        // pointing at a dead loopback port. Reconcile before touching anything.
        match sysproxy_guard::reconcile_startup_for_migration(
            &sup.paths.sysproxy_receipt,
            sup.effective_mixed_port(),
            legacy_mixed_port,
        ) {
            Ok(outcome) if outcome.restored => {
                sup.sysproxy_recovered = true;
                sup.log(format!(
                    "startup sysproxy reconciliation: {}",
                    outcome.detail
                ));
            }
            Ok(_) => {}
            Err(err) => sup.log(format!("startup sysproxy reconciliation failed: {err}")),
        }

        // Wintun capability on the active slot binary (cached for snapshots).
        // Startup skips the synchronous temp-dir sweep; it is scheduled after
        // the first ready state on a low-priority background thread.
        let (wintun_ready, wintun_detail) =
            tun::wintun_self_check_for_startup(&sup.slot_bin_path());
        sup.tun_wintun_ready = wintun_ready;
        sup.tun_wintun_detail = wintun_detail;
        let core_phase_started = Instant::now();

        // TUN adoption: a previous L1 may have crashed while weir_tun_service was
        // hosting the core. Never spawn a second mihomo on the same ports, and
        // never silently adopt a stale service binary that requires an update.
        let adopt_tun_core = tun_core_adoption_allowed(&tun_alignment);
        if scm.installed && scm.running && !adopt_tun_core {
            sup.log(format!(
                "skipping stale TUN core adoption: {}",
                sanitize_text(&tun_alignment.detail)
            ));
        }
        let session_present = tun::read_session(&sup.paths).is_some();
        if scm.installed
            && scm.running
            && !session_present
            && let Ok(status) = tun::query_service_status(&sup.paths)
            && status.is_active
        {
            sup.log(
                "TUN service core is active without local tun-session.json; attempting safe owner reclaim",
            );
            match tun::reclaim_clash_session(&sup.paths, Duration::from_secs(8)) {
                Ok(()) => {
                    sup.log("reclaimed orphan TUN core without local session proof");
                    sup.flush_dns_cache_best_effort("orphan TUN reclaim");
                }
                Err(err) => sup.log(format!(
                    "safe reclaim of orphan TUN core failed: {} ({})",
                    sanitize_text(&err.message),
                    err.code
                )),
            }
            std::thread::sleep(Duration::from_millis(600));
            sup.clear_tun_runtime_state();
        }
        let mut adopted_tun_core = false;
        if scm.installed
            && scm.running
            && adopt_tun_core
            && session_present
            && let Ok(status) = tun::query_service_status(&sup.paths)
            && status.is_active
            && status.desired_core_should_be_running
            && status.core_pid.is_some()
        {
            match sup.probe_existing_core() {
                Ok(info) => {
                    sup.tun_enabled = true;
                    sup.tun_active_owner = true;
                    sup.tun_core_pid = status.core_pid;
                    adopted_tun_core = true;
                    let slot = sup.slot.clone();
                    sup.mark_healthy(&slot, &info);
                    if let Ok(cfg) =
                        mihomo_api::get_configs(sup.runtime.api_port, &sup.runtime.secret)
                        && let Some(adopted_mode) = cfg
                            .get("mode")
                            .and_then(Value::as_str)
                            .and_then(normalize_mode)
                    {
                        sup.mode = adopted_mode.to_string();
                        sup.persist_mode(adopted_mode);
                        sup.log(format!("adopted TUN core mode={adopted_mode}"));
                    }
                    sup.log(format!(
                        "adopted TUN core hosted by weir_tun_service pid={:?} version={} probe_ms={}",
                        status.core_pid, info.version, info.probe_ms
                    ));
                }
                Err(failure) => {
                    sup.log(format!(
                        "stale TUN core from weir_tun_service is unhealthy ({}); stopping it",
                        failure.reason
                    ));
                    let _ = tun::stop_clash(&sup.paths);
                    std::thread::sleep(Duration::from_millis(600));
                    sup.flush_dns_cache_best_effort("bootstrap stale TUN cleanup");
                }
            }
        }

        // Initial compose + offline preflight. When we just adopted a healthy
        // service-hosted TUN core, verify/write the effective config locally
        // without a redundant PUT /configs (the running core already has it).
        let _ = sup.revalidate_config_with_mode(true, !adopted_tun_core);
        if sup.tun_enabled
            && let Err(err) = sup.sync_tun_runtime_result()
        {
            sup.log(format!(
                "bootstrap TUN runtime sync failed: {}",
                sanitize_text(&err.message)
            ));
        }
        if !sup.paths.effective_config.exists() {
            let cfg = sup.pipeline_config(false);
            let base = minimal_base_config(&cfg);
            let mut write_failed = false;
            if let Err(err) = write_private_bytes_atomic(&sup.paths.effective_config, &base) {
                sup.log(format!("minimal effective config write failed: {err}"));
                write_failed = true;
            }
            if let Err(err) = write_private_bytes_atomic(&sup.paths.last_good_config, &base) {
                sup.log(format!("minimal last-good config write failed: {err}"));
                write_failed = true;
            }
            if !write_failed {
                sup.log("effective config was absent; wrote locked minimal base config");
            }
        }

        let initial_slot = sup.manifest.active_slot.clone();
        if sup.tun_enabled {
            // Core is already healthy under weir_tun_service; skip local spawn.
            let _ = &initial_slot;
        } else {
            match sup.spawn_and_probe(&initial_slot) {
                Ok(info) => {
                    sup.mark_healthy(&initial_slot, &info);
                    sup.slot = initial_slot.clone();
                    sup.last_known_good = initial_slot.clone();
                    sup.update_manifest_slot(&initial_slot, true, &info);
                    sup.manifest.active_slot = initial_slot.clone();
                    sup.manifest.last_known_good = initial_slot;
                    let _ = sup.manifest.save(&sup.paths.manifest);
                    sup.log(format!(
                        "core healthy slot={} version={} meta={} probe_ms={} attempts={}",
                        sup.slot, info.version, info.meta, info.probe_ms, info.attempts
                    ));
                }
                Err(failure) => {
                    sup.log(format!(
                        "initial slot {} failed health probe after {} ms ({} attempts): {}",
                        initial_slot, failure.probe_ms, failure.attempts, failure.reason
                    ));
                    sup.manifest
                        .slots
                        .entry(initial_slot.clone())
                        .or_insert_with(|| SlotInfo {
                            installed_at: now(),
                            ..Default::default()
                        })
                        .healthy = false;
                    let candidate_failover = if last_known_good != initial_slot {
                        Some((last_known_good.clone(), failure))
                    } else {
                        None
                    };
                    if let Some((lkg, first_failure)) = candidate_failover {
                        match sup.spawn_and_probe(&lkg) {
                            Ok(info) => {
                                sup.mark_healthy(&lkg, &info);
                                sup.slot = lkg.clone();
                                sup.last_known_good = lkg.clone();
                                sup.update_manifest_slot(&lkg, true, &info);
                                sup.manifest.active_slot = lkg.clone();
                                sup.manifest.last_known_good = lkg.clone();
                                let _ = sup.manifest.save(&sup.paths.manifest);
                                sup.last_failover = Some(FailoverSnapshot {
                                    at: now(),
                                    from_slot: initial_slot,
                                    to_slot: lkg.clone(),
                                    reason: first_failure.reason,
                                    probe_ms: first_failure.probe_ms,
                                    attempts: first_failure.attempts,
                                });
                                sup.log(format!("rolled back to last-known-good slot {lkg}"));
                            }
                            Err(second) => {
                                sup.log(format!(
                                    "last-known-good slot {lkg} also failed: {} ({} ms)",
                                    second.reason, second.probe_ms
                                ));
                            }
                        }
                    }
                    let _ = sup.manifest.save(&sup.paths.manifest);
                }
            }
        }

        let core_spawn_ms = duration_ms(core_phase_started.elapsed());
        let core_ready_ms = duration_ms(startup_started.elapsed());
        sup.startup_timing =
            StartupPhaseTiming::from_millis(config_load_ms, core_spawn_ms, core_ready_ms);

        if sup.mode == "global" {
            sup.persist_mode("global");
        }

        let control = ControlInfo {
            contract: CONTRACT_VERSION,
            port: sup.control_port,
            token: sup.token.clone(),
            pid: std::process::id(),
            exe_path: control_exe_path(),
        };
        write_private_control_info(&sup.paths.control_file, &control).map_err(|e| e.to_string())?;
        sup.log(format!(
            "control endpoint ready on 127.0.0.1:{} (contract v{}, pid={}, stale_removed={})",
            sup.control_port,
            CONTRACT_VERSION,
            std::process::id(),
            stale_control_removed
        ));
        if let Err(err) = tun::spawn_stale_installer_staging_cleanup() {
            sup.log(format!("deferred staging cleanup spawn failed: {err}"));
        }
        Ok((sup, listener))
    }

    pub fn run(mut self, listener: TcpListener) {
        loop {
            self.harvest_worker_events();
            self.harvest_delay_completions();
            self.harvest_subscription();
            self.maybe_auto_refresh_subscription();
            self.maybe_start_pending_standby_core();
            self.check_core_watchdog();
            match listener.accept() {
                Ok((stream, _)) => {
                    self.handle_connection(stream);
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(err) => {
                    self.log(format!("accept error: {err}"));
                }
            }
            if self.shutdown_requested {
                break;
            }
            if self.last_watch.elapsed() >= Duration::from_millis(300) {
                self.last_watch = Instant::now();
                if self.last_log_guard.elapsed() >= Duration::from_secs(5) {
                    self.last_log_guard = Instant::now();
                    bound_log_file(&self.paths.mihomo_log, MIHOMO_LOG_MAX_BYTES, LOG_KEEP_FILES);
                }
                let active = self.paths.active_override();
                let mut changed = false;
                let (override_hash, override_stamp) =
                    watched_file_hash(&active, self.last_override_stamp, self.last_override_hash);
                if let Some(hash) = override_hash
                    && self.last_override_hash != Some(hash)
                {
                    changed = true;
                }
                let (profile_hash, profile_stamp) = match self.paths.active_profile() {
                    Some(profile) => {
                        watched_file_hash(&profile, self.last_profile_stamp, self.last_profile_hash)
                    }
                    None => (None, None),
                };
                if self.last_profile_hash != profile_hash {
                    changed = true;
                }
                if self.last_tun_state_poll.elapsed() >= Duration::from_secs(1) {
                    self.last_tun_state_poll = Instant::now();
                    let scm = tun::scm_state();
                    let service_changed = scm.installed != self.tun_installed
                        || scm.running != self.tun_service_running;
                    self.tun_installed = scm.installed;
                    self.tun_service_running = scm.running;
                    if service_changed {
                        self.refresh_tun_alignment();
                    }
                }
                if changed && !self.apply_inflight() {
                    if override_hash.is_some() {
                        self.last_override_hash = override_hash;
                        self.last_override_stamp = override_stamp;
                    }
                    self.last_profile_hash = profile_hash;
                    self.last_profile_stamp = profile_stamp;
                    self.spawn_active_config_worker(ConfigJobKind::Watch);
                }
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        if let Err(err) = sysproxy_guard::restore_from_receipt_for_port(
            &self.paths.sysproxy_receipt,
            Some(self.effective_mixed_port()),
        ) {
            self.log(format!("final system proxy reconciliation failed: {err}"));
        }
        if self.tun_enabled {
            let _ = tun::stop_clash(&self.paths);
            self.tun_enabled = false;
            self.tun_active_owner = false;
            self.tun_core_pid = None;
        }
        if !self.session_end_cleaned {
            self.flush_dns_cache_best_effort("run exit");
        }
        self.stop_core();
        let _ =
            remove_control_file_if_owned(&self.paths.control_file, std::process::id(), &self.token);
        self.log("supervisor stopped");
    }
}

#[cfg(test)]
mod tests;
