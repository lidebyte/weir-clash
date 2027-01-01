//! Weir TUN integration: thin synchronous client for the isolated
//! `weir_tun_service` (vendored clash-verge-service-ipc v2.8.2), SCM checks,
//! owner-token provisioning, UAC-bounded installer launch and Wintun self-check.

use std::ffi::c_void;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use weir_contract::{RuntimePaths, TunSnapshot, weir_text};

pub const SERVICE_NAME: &str = "weir_tun_service";
pub const REQUIRED_TUN_COMPONENTS: [&str; 3] = [
    "weir-tun-service.exe",
    "weir-tun-service-install.exe",
    "weir-tun-service-uninstall.exe",
];
const TUN_COMPONENT_DISPLAY_DIR: &str = "bin";
const INSTALLED_CORE_FILE_NAME: &str = "weir-mihomo.exe";
pub const PIPE_PATH: &str = r"\\.\pipe\weir-tun-service";
pub const TOKEN_FILE_NAME: &str = ".weir-tun-service-owner-token";
pub const SESSION_FILE_NAME: &str = "tun-session.json";
pub const PROTOCOL_HEADER: &str = "X-Weir-Tun-Service-Protocol";
pub const PROTOCOL_VALUE: &str = "2.6";
pub const MAGIC_HEADER: &str = "X-IPC-Magic";
pub const MAGIC_VALUE: &str =
    "Weir TUN service IPC magic: weir-tun-service/v1; never share this string with other software.";
pub const PROTOCOL_EPOCH: u16 = 2;
pub const MIN_SERVICE_REVISION: u16 = 5;
/// Version bundled with this Weir release. The vendor crate pins 2.8.2.
pub const BUNDLED_TUN_SERVICE_VERSION: &str = "2.8.2";
pub const PINNED_CORE_SHA256: &str =
    "c9fd94ddd922bbf0151d046f3b3db4f4be02da9f8bfc32cf288acde0cd507f27";
const BUILT_SERVICE_SHA256: Option<&str> = option_env!("WEIR_TUN_SERVICE_SHA256");
const BUILT_INSTALLER_SHA256: Option<&str> = option_env!("WEIR_TUN_INSTALLER_SHA256");
const BUILT_UNINSTALLER_SHA256: Option<&str> = option_env!("WEIR_TUN_UNINSTALLER_SHA256");
const BUILT_MIHOMO_SHA256: Option<&str> = option_env!("WEIR_MIHOMO_SHA256");
const TUN_PIPE_MAX_RESPONSE: usize = 4 * 1024 * 1024;
const WINDOWS_ENV: &str = "PROGRAMDATA";
const SERVICE_ERROR_PROTOCOL_MISMATCH: u16 = 1007;
const SERVICE_ERROR_APP_DATA_ROOT_NOT_OWNED: u16 = 1012;
const LEGACY_COPIED_ASSET_ERROR: &str = "declared both as a copied asset and as a remote provider";

#[derive(Debug, Clone)]
pub struct TunError {
    pub code: &'static str,
    pub message: String,
}

impl TunError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

pub fn service_upgrade_required_message() -> String {
    weir_text!(
        "检测到旧版 TUN 服务，请点击“更新服务”完成同步后再开启",
        "Outdated TUN service detected; click \"Update service\" to sync before enabling"
    )
    .to_string()
}

pub fn service_upgrade_required_error() -> TunError {
    TunError::new(
        "TUN_SERVICE_UNAVAILABLE",
        service_upgrade_required_message(),
    )
}

fn service_core_missing_message() -> String {
    weir_text!(
        "TUN 服务未找到受信任的内核文件，请点击“更新服务”重新安装服务组件后再开启",
        "TUN service could not find its approved core; click \"Update service\" to reinstall the service component before enabling"
    )
    .to_string()
}

pub fn service_core_missing_error() -> TunError {
    TunError::new("TUN_SERVICE_UNAVAILABLE", service_core_missing_message())
}

pub fn is_service_upgrade_required_error(err: &TunError) -> bool {
    err.code == "TUN_SERVICE_UNAVAILABLE"
        && (err.message == service_upgrade_required_message()
            || err.message == service_core_missing_message())
}

fn is_missing_core_service_error(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    lower.contains("failed to canonicalize core")
        || lower.contains("approved copy of")
        || lower.contains("failed to canonicalize approved core")
        || lower.contains("core is unavailable")
}

fn legacy_service_error_message(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    lower.contains(LEGACY_COPIED_ASSET_ERROR)
        || (lower.contains("copied asset") && lower.contains("remote provider"))
        || lower.contains("service protocol version does not match")
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct OwnerCredentials {
    identity: OwnerIdentity,
    app_data_dir: String,
    token: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
enum OwnerIdentity {
    Windows { sid: String },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct OwnerSessionProof {
    generation: u64,
    token: String,
}

#[derive(Clone, Debug, Serialize)]
struct AuthenticatedRequest<T> {
    credentials: OwnerCredentials,
    payload: T,
}

#[derive(Clone, Debug, Serialize)]
struct AuthenticatedSessionRequest<T> {
    credentials: OwnerCredentials,
    session: OwnerSessionProof,
    payload: T,
}

#[derive(Clone, Debug, Serialize)]
struct RuntimeAsset {
    source: String,
    destination: String,
}

#[derive(Clone, Debug, Serialize)]
struct RemoteProvider {
    destination: String,
    url: String,
}

#[derive(Clone, Debug, Serialize)]
struct RuntimeBundle {
    yaml: String,
    assets: Vec<RuntimeAsset>,
    remote_providers: Vec<RemoteProvider>,
    core_path: String,
}

#[derive(Clone, Debug, Serialize)]
struct StartClashRequest {
    runtime: RuntimeBundle,
    proposed_session_token: String,
    macos_proxy: Option<Value>,
}

#[derive(Clone, Debug, Deserialize)]
struct ResponseEnvelope<T> {
    #[serde(default)]
    code: u16,
    #[serde(default)]
    message: String,
    #[serde(default)]
    data: Option<T>,
}

#[derive(Clone, Debug, Deserialize)]
struct StartClashResult {
    session: SessionHandle,
}

#[derive(Clone, Debug, Deserialize)]
struct SessionHandle {
    generation: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct ServiceStatus {
    #[serde(default)]
    pub is_active: bool,
    #[serde(default)]
    pub active_generation: Option<u64>,
    #[serde(default)]
    pub core_pid: Option<u32>,
    #[serde(default)]
    pub desired_core_should_be_running: bool,
    #[serde(default)]
    pub service_state: Value,
}

#[derive(Clone, Debug, Default, Deserialize)]
struct ServiceCapabilities {
    #[serde(default)]
    seed_and_remote_provider: bool,
}

#[derive(Clone, Debug, Deserialize)]
struct ProtocolInfo {
    #[serde(default)]
    build_version: String,
    protocol: ProtocolVersion,
    #[serde(default)]
    min_client_revision: u16,
    #[serde(default)]
    binary_sha256: String,
    #[serde(default)]
    capabilities: ServiceCapabilities,
}

#[derive(Clone, Debug, Deserialize)]
struct ProtocolVersion {
    epoch: u16,
    revision: u16,
}

/// Public protocol summary returned by the TUN service `/version` route.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct ServiceProtocolInfo {
    pub build_version: String,
    pub epoch: u16,
    pub revision: u16,
    pub min_client_revision: u16,
    pub binary_sha256: String,
    pub seed_and_remote_provider: bool,
}

impl From<ProtocolInfo> for ServiceProtocolInfo {
    fn from(info: ProtocolInfo) -> Self {
        Self {
            build_version: info.build_version,
            epoch: info.protocol.epoch,
            revision: info.protocol.revision,
            min_client_revision: info.min_client_revision,
            binary_sha256: info.binary_sha256,
            seed_and_remote_provider: info.capabilities.seed_and_remote_provider,
        }
    }
}

/// Result of comparing the installed service with the bundled `bin/` service.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct ServiceAlignment {
    pub upgrade_required: bool,
    pub epoch: u16,
    pub installed_version: String,
    pub detail: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TunSessionFile {
    pub generation: u64,
    pub token: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct ScmState {
    pub installed: bool,
    pub running: bool,
    pub pid: Option<u32>,
}

pub fn program_data() -> PathBuf {
    std::env::var_os(WINDOWS_ENV)
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
}

pub fn installed_core_path() -> PathBuf {
    program_data()
        .join("weir-tun-service")
        .join("cores")
        .join(INSTALLED_CORE_FILE_NAME)
}

pub fn session_path(paths: &RuntimePaths) -> PathBuf {
    paths.run.join(SESSION_FILE_NAME)
}

pub fn read_session(paths: &RuntimePaths) -> Option<TunSessionFile> {
    let bytes = fs::read(session_path(paths)).ok()?;
    serde_json::from_slice(&bytes).ok()
}

pub fn write_session(paths: &RuntimePaths, session: &TunSessionFile) -> std::io::Result<()> {
    let path = session_path(paths);
    let bytes = serde_json::to_vec_pretty(session).unwrap_or_default();
    weir_contract::write_bytes_atomic_with(&path, &bytes, |staged| {
        let _ = protect_private_file(staged);
    })?;
    let _ = protect_private_file(&path);
    Ok(())
}

pub fn clear_session(paths: &RuntimePaths) {
    let _ = fs::remove_file(session_path(paths));
}

pub fn random_hex32() -> Result<String, TunError> {
    let mut buf = [0u8; 32];
    fill_random(&mut buf)?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

fn fill_random(buf: &mut [u8]) -> Result<(), TunError> {
    #[link(name = "bcrypt")]
    unsafe extern "system" {
        fn BCryptGenRandom(algorithm: *mut c_void, buffer: *mut u8, len: u32, flags: u32) -> i32;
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
        return Err(TunError::new(
            "TUN_SERVICE_UNAVAILABLE",
            weir_text!(
                "系统随机数生成器不可用",
                "The operating-system random generator is unavailable"
            ),
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Win32 FFI
// ---------------------------------------------------------------------------

type Handle = *mut c_void;

#[cfg(target_os = "windows")]
mod win {
    use super::Handle;
    use std::ffi::c_void;

    #[repr(C)]
    #[derive(Default)]
    pub struct ServiceStatusProcess {
        pub service_type: u32,
        pub current_state: u32,
        pub controls_accepted: u32,
        pub win32_exit_code: u32,
        pub service_specific_exit_code: u32,
        pub check_point: u32,
        pub wait_hint: u32,
        pub process_id: u32,
        pub service_flags: u32,
    }

    #[repr(C)]
    pub struct Overlapped {
        pub internal: usize,
        pub internal_high: usize,
        pub offset: u32,
        pub offset_high: u32,
        pub h_event: Handle,
    }

    impl Default for Overlapped {
        fn default() -> Self {
            Self {
                internal: 0,
                internal_high: 0,
                offset: 0,
                offset_high: 0,
                h_event: std::ptr::null_mut(),
            }
        }
    }

    #[repr(C)]
    pub struct ShellExecuteInfoW {
        pub cb_size: u32,
        pub f_mask: u32,
        pub hwnd: *mut c_void,
        pub lp_verb: *const u16,
        pub lp_file: *const u16,
        pub lp_parameters: *const u16,
        pub lp_directory: *const u16,
        pub n_show: i32,
        pub h_inst_app: *mut c_void,
        pub lp_id_list: *mut c_void,
        pub lp_class: *const u16,
        pub hkey_class: *mut c_void,
        pub dw_hot_key: u32,
        pub h_icon_or_monitor: *mut c_void,
        pub h_process: *mut c_void,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        pub fn GetCurrentProcess() -> Handle;
        pub fn CloseHandle(handle: Handle) -> i32;
        pub fn LocalFree(mem: *mut c_void) -> *mut c_void;
        pub fn CreateFileW(
            name: *const u16,
            access: u32,
            share: u32,
            sa: *mut c_void,
            disposition: u32,
            flags: u32,
            template: Handle,
        ) -> Handle;
        pub fn ReadFile(
            handle: Handle,
            buf: *mut u8,
            len: u32,
            read: *mut u32,
            overlapped: *mut c_void,
        ) -> i32;
        pub fn WriteFile(
            handle: Handle,
            buf: *const u8,
            len: u32,
            written: *mut u32,
            overlapped: *mut c_void,
        ) -> i32;
        pub fn CreateEventW(
            attributes: *mut c_void,
            manual_reset: i32,
            initial_state: i32,
            name: *const u16,
        ) -> Handle;
        pub fn CancelIoEx(handle: Handle, overlapped: *mut c_void) -> i32;
        pub fn GetOverlappedResult(
            handle: Handle,
            overlapped: *mut c_void,
            bytes: *mut u32,
            wait: i32,
        ) -> i32;
        pub fn WaitNamedPipeW(name: *const u16, timeout: u32) -> i32;
        pub fn GetNamedPipeServerProcessId(pipe: Handle, pid: *mut u32) -> i32;
        pub fn GetLastError() -> u32;
        pub fn WaitForSingleObject(handle: Handle, ms: u32) -> u32;
        pub fn GetExitCodeProcess(handle: Handle, code: *mut u32) -> i32;
    }

    #[link(name = "advapi32")]
    unsafe extern "system" {
        pub fn OpenProcessToken(process: Handle, access: u32, token: *mut Handle) -> i32;
        pub fn GetTokenInformation(
            token: Handle,
            class: u32,
            info: *mut c_void,
            len: u32,
            ret_len: *mut u32,
        ) -> i32;
        pub fn ConvertSidToStringSidW(sid: *mut c_void, out: *mut *mut u16) -> i32;
        pub fn OpenSCManagerW(machine: *const u16, database: *const u16, access: u32) -> Handle;
        pub fn OpenServiceW(scm: Handle, name: *const u16, access: u32) -> Handle;
        pub fn QueryServiceStatusEx(
            service: Handle,
            level: i32,
            buf: *mut c_void,
            len: u32,
            needed: *mut u32,
        ) -> i32;
        pub fn CloseServiceHandle(handle: Handle) -> i32;
        pub fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl: *const u16,
            revision: u32,
            sd: *mut *mut c_void,
            size: *mut u32,
        ) -> i32;
        pub fn GetSecurityDescriptorDacl(
            sd: *mut c_void,
            present: *mut i32,
            dacl: *mut *mut c_void,
            defaulted: *mut i32,
        ) -> i32;
        pub fn SetNamedSecurityInfoW(
            object: *mut u16,
            object_type: u32,
            info: u32,
            owner: *mut c_void,
            group: *mut c_void,
            dacl: *mut c_void,
            sacl: *mut c_void,
        ) -> u32;
    }

    #[link(name = "shell32")]
    unsafe extern "system" {
        pub fn ShellExecuteExW(info: *mut ShellExecuteInfoW) -> i32;
    }
}

#[cfg(target_os = "windows")]
fn wide(input: &str) -> Vec<u16> {
    input.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(target_os = "windows")]
fn current_user_sid() -> Option<String> {
    use win::*;
    unsafe {
        let mut token: Handle = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), 0x0008, &mut token) == 0 {
            return None;
        }
        let mut needed = 0u32;
        let _ = GetTokenInformation(token, 1, std::ptr::null_mut(), 0, &mut needed);
        if needed == 0 {
            CloseHandle(token);
            return None;
        }
        let mut buffer = vec![0u8; needed as usize];
        let ok = GetTokenInformation(token, 1, buffer.as_mut_ptr().cast(), needed, &mut needed);
        if ok == 0 {
            CloseHandle(token);
            return None;
        }
        let sid = std::ptr::read_unaligned(buffer.as_ptr() as *const *mut c_void);
        let sid_text = sid_to_string(sid);
        CloseHandle(token);
        sid_text
    }
}

#[cfg(target_os = "windows")]
fn sid_to_string(sid: *mut c_void) -> Option<String> {
    use win::*;
    if sid.is_null() {
        return None;
    }
    unsafe {
        let mut out: *mut u16 = std::ptr::null_mut();
        if ConvertSidToStringSidW(sid, &mut out) == 0 || out.is_null() {
            return None;
        }
        let mut len = 0usize;
        while *out.add(len) != 0 {
            len += 1;
        }
        let text = String::from_utf16_lossy(std::slice::from_raw_parts(out, len));
        LocalFree(out.cast());
        Some(text)
    }
}

#[cfg(target_os = "windows")]
fn protect_with_sddl(path: &Path, sddl: &str) -> Result<(), u32> {
    use std::os::windows::ffi::OsStrExt as _;
    use win::*;
    let wide_path: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let wide_sddl = wide(sddl);
    unsafe {
        let mut sd: *mut c_void = std::ptr::null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide_sddl.as_ptr(),
            1,
            &mut sd,
            std::ptr::null_mut(),
        ) == 0
            || sd.is_null()
        {
            return Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(1) as u32);
        }
        let mut present = 0i32;
        let mut dacl: *mut c_void = std::ptr::null_mut();
        let mut defaulted = 0i32;
        let ok = GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) != 0
            && present != 0
            && !dacl.is_null();
        let result = if ok {
            // DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION
            let code = SetNamedSecurityInfoW(
                wide_path.as_ptr().cast_mut(),
                1, // SE_FILE_OBJECT
                0x0000_0004 | 0x8000_0000,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                dacl,
                std::ptr::null_mut(),
            );
            if code == 0 { Ok(()) } else { Err(code) }
        } else {
            Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(1) as u32)
        };
        LocalFree(sd);
        result
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtectPrivateOutcome {
    Protected,
    Unsupported,
    Failed(u32),
}

impl ProtectPrivateOutcome {
    pub fn is_protected(self) -> bool {
        matches!(self, Self::Protected)
    }

    pub fn is_unsupported(self) -> bool {
        matches!(self, Self::Unsupported)
    }
}

static ACL_DEGRADED_LOGGED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
static ACL_DEGRADED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn note_acl_degraded() {
    ACL_DEGRADED.store(true, std::sync::atomic::Ordering::Relaxed);
    if !ACL_DEGRADED_LOGGED.swap(true, std::sync::atomic::Ordering::Relaxed) {
        eprintln!(
            "{}",
            weir_text!(
                "当前运行目录文件系统不支持 NTFS 私有 ACL，已降级运行（TUN 需要 NTFS 分区）",
                "The runtime filesystem does not support NTFS private ACLs; continuing in degraded mode (TUN requires an NTFS volume)"
            )
        );
    }
}

pub fn private_acl_degraded() -> bool {
    ACL_DEGRADED.load(std::sync::atomic::Ordering::Relaxed)
}

fn classify_acl_error(code: u32) -> ProtectPrivateOutcome {
    if matches!(code, 1 | 50) {
        ProtectPrivateOutcome::Unsupported
    } else {
        ProtectPrivateOutcome::Failed(code)
    }
}

pub fn protect_private_outcome(path: &Path) -> ProtectPrivateOutcome {
    #[cfg(target_os = "windows")]
    {
        match current_user_sid() {
            Some(sid) => {
                let sddl = format!("D:P(A;;FA;;;{sid})(A;;FA;;;SY)(A;;FA;;;BA)");
                match protect_with_sddl(path, &sddl) {
                    Ok(()) => ProtectPrivateOutcome::Protected,
                    Err(code) => {
                        let outcome = classify_acl_error(code);
                        if outcome.is_unsupported() {
                            note_acl_degraded();
                        }
                        outcome
                    }
                }
            }
            None => ProtectPrivateOutcome::Failed(1),
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = path;
        protect_private_outcome_note_degraded()
    }
}

#[cfg(not(target_os = "windows"))]
fn protect_private_outcome_note_degraded() -> ProtectPrivateOutcome {
    note_acl_degraded();
    ProtectPrivateOutcome::Unsupported
}

/// Best-effort Windows resolver cache flush. Loads `dnsapi.dll` dynamically so
/// there is no static import; falls back to a hidden, bounded `ipconfig.exe
/// /flushdns`. Failure is logged by callers and never blocks shutdown/TUN
/// disable paths.
pub fn flush_dns_cache() -> bool {
    #[cfg(target_os = "windows")]
    {
        use std::ffi::c_void;
        use std::os::windows::ffi::OsStrExt as _;
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn LoadLibraryW(name: *const u16) -> *mut c_void;
            fn GetProcAddress(module: *mut c_void, name: *const std::ffi::c_char) -> *mut c_void;
            fn FreeLibrary(module: *mut c_void) -> i32;
        }
        let wide: Vec<u16> = std::ffi::OsStr::new("dnsapi.dll")
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let module = unsafe { LoadLibraryW(wide.as_ptr()) };
        if !module.is_null() {
            let proc = unsafe { GetProcAddress(module, c"DnsFlushResolverCache".as_ptr()) };
            if !proc.is_null() {
                let flush: unsafe extern "system" fn() -> i32 =
                    unsafe { std::mem::transmute(proc) };
                let ok = unsafe { flush() } != 0;
                unsafe {
                    FreeLibrary(module);
                }
                if ok {
                    return true;
                }
            } else {
                unsafe {
                    FreeLibrary(module);
                }
            }
        }
        let mut command = std::process::Command::new("ipconfig.exe");
        command
            .arg("/flushdns")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        use std::os::windows::process::CommandExt as _;
        command.creation_flags(0x0800_0000);
        let Ok(mut child) = command.spawn() else {
            return false;
        };
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(600);
        loop {
            match child.try_wait() {
                Ok(Some(status)) => return status.success(),
                Ok(None) if std::time::Instant::now() >= deadline => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return false;
                }
                Ok(None) => std::thread::sleep(std::time::Duration::from_millis(50)),
                Err(_) => return false,
            }
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        false
    }
}

pub(crate) fn protect_private_file(path: &Path) -> bool {
    protect_private_outcome(path).is_protected()
}

/// Returns the current user SID and the owner token hex string, creating and
/// ACL-protecting the 32-byte token file when absent.
pub fn ensure_owner_token(paths: &RuntimePaths) -> Result<(String, String), TunError> {
    let sid = current_user_sid()
        .filter(|sid| sid.starts_with("S-1-"))
        .ok_or_else(|| {
            TunError::new(
                "TUN_SERVICE_UNAVAILABLE",
                weir_text!(
                    "无法解析当前用户 SID",
                    "Cannot resolve the current user SID"
                ),
            )
        })?;
    let token_path = paths.home.join(TOKEN_FILE_NAME);
    if !token_path.exists() {
        let mut raw = [0u8; 32];
        fill_random(&mut raw)?;
        weir_contract::write_bytes_atomic_with(&token_path, &raw, |staged| {
            let _ = protect_private_file(staged);
        })
        .map_err(|e| {
            TunError::new(
                "TUN_SERVICE_UNAVAILABLE",
                format!(
                    weir_text!("无法安装所有者令牌: {e}", "Cannot install owner token: {e}"),
                    e = e
                ),
            )
        })?;
        let _ = protect_private_file(&token_path);
    }
    if protect_private_outcome(&token_path).is_unsupported() {
        return Err(TunError::new(
            "TUN_NTFS_REQUIRED",
            weir_text!(
                "虚拟网卡 (TUN) 需要 NTFS 分区以启用受保护 ACL；请将运行目录移至 NTFS 磁盘后重试",
                "The virtual adapter (TUN) requires an NTFS volume for protected ACLs; move the runtime directory to an NTFS disk and retry"
            ),
        ));
    }
    let bytes = fs::read(&token_path).map_err(|e| {
        TunError::new(
            "TUN_SERVICE_UNAVAILABLE",
            format!(
                weir_text!("无法读取所有者令牌: {e}", "Cannot read owner token: {e}"),
                e = e
            ),
        )
    })?;
    if bytes.len() != 32 {
        return Err(TunError::new(
            "TUN_SERVICE_UNAVAILABLE",
            weir_text!(
                "所有者令牌文件损坏（应为 32 字节）；请关闭 Weir 后删除该文件再重试",
                "Owner token file is corrupted (expected 32 bytes); quit Weir, delete the file and retry"
            ),
        ));
    }
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    Ok((sid, hex))
}

pub fn scm_state() -> ScmState {
    // Sandboxed tests/dev runs must never probe or adopt the machine-wide
    // Windows service; normal launches do not set this variable.
    if std::env::var("WEIR_NO_TUN_SERVICE").ok().as_deref() == Some("1") {
        return ScmState::default();
    }
    #[cfg(target_os = "windows")]
    unsafe {
        use win::*;
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), 0x0001);
        if scm.is_null() {
            return ScmState::default();
        }
        let name = wide(SERVICE_NAME);
        let svc = OpenServiceW(scm, name.as_ptr(), 0x0004);
        if svc.is_null() {
            CloseServiceHandle(scm);
            return ScmState::default();
        }
        let mut status = ServiceStatusProcess::default();
        let mut needed = 0u32;
        let ok = QueryServiceStatusEx(
            svc,
            0,
            (&mut status as *mut ServiceStatusProcess).cast(),
            std::mem::size_of::<ServiceStatusProcess>() as u32,
            &mut needed,
        );
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        if ok == 0 {
            return ScmState {
                installed: true,
                running: false,
                pid: None,
            };
        }
        ScmState {
            installed: true,
            running: status.current_state == 4,
            pid: (status.process_id != 0).then_some(status.process_id),
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        ScmState::default()
    }
}

#[cfg(target_os = "windows")]
fn pipe_server_is_trusted(handle: Handle) -> bool {
    use win::*;
    let mut pipe_pid = 0u32;
    if unsafe { GetNamedPipeServerProcessId(handle, &mut pipe_pid) } == 0 || pipe_pid == 0 {
        return false;
    }
    let scm = scm_state();
    match scm.pid {
        Some(pid) if pid == pipe_pid && scm.running => {}
        _ => return false,
    }
    // The SCM registration is admin-only. Require it to point at our own
    // installed LocalSystem service binary (same check family as upstream
    // clash-verge-service-ipc's windows_identity verifier, without opening
    // the SYSTEM process token which a non-elevated user cannot query).
    let expected_bin = program_data()
        .join("weir-tun-service")
        .join("bin")
        .join("weir-tun-service.exe");
    let expected = expected_bin
        .to_string_lossy()
        .replace('/', "\\")
        .to_ascii_lowercase();
    let hklm = winreg::RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE);
    let Ok(key) = hklm.open_subkey("SYSTEM\\CurrentControlSet\\Services\\weir_tun_service") else {
        return false;
    };
    let image: String = key.get_value("ImagePath").unwrap_or_default();
    let image = image
        .trim()
        .trim_matches('"')
        .replace('/', "\\")
        .to_ascii_lowercase();
    let account: String = key.get_value("ObjectName").unwrap_or_default();
    let account_ok = account.is_empty()
        || matches!(
            account.trim().to_ascii_lowercase().as_str(),
            "localsystem" | "nt authority\\system"
        );
    image == expected && account_ok
}

#[derive(Debug)]
struct PipeHttpResponse {
    status: u16,
    body: Vec<u8>,
}

fn http_pipe_call(
    method: &str,
    path: &str,
    _headers: &[(&str, &str)],
    body: Option<&[u8]>,
    timeout: Duration,
) -> Result<PipeHttpResponse, TunError> {
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (method, path, _headers, body, timeout);
        Err(TunError::new(
            "TUN_SERVICE_UNAVAILABLE",
            weir_text!(
                "TUN 服务仅支持 Windows",
                "TUN service is only supported on Windows"
            ),
        ))
    }
    #[cfg(target_os = "windows")]
    {
        http_pipe_call_on_pipe(PIPE_PATH, method, path, _headers, body, timeout)
    }
}

#[cfg(target_os = "windows")]
fn http_pipe_call_on_pipe(
    pipe_path: &str,
    method: &str,
    path: &str,
    _headers: &[(&str, &str)],
    body: Option<&[u8]>,
    timeout: Duration,
) -> Result<PipeHttpResponse, TunError> {
    unsafe {
        use win::*;
        let pipe_name = wide(pipe_path);
        let mut handle: Handle = (-1isize) as Handle;
        for _ in 0..10 {
            handle = CreateFileW(
                pipe_name.as_ptr(),
                0xC000_0000, // GENERIC_READ | GENERIC_WRITE
                0,
                std::ptr::null_mut(),
                3,           // OPEN_EXISTING
                0x4000_0000, // FILE_FLAG_OVERLAPPED
                std::ptr::null_mut(),
            );
            if handle != (-1isize) as Handle {
                break;
            }
            if GetLastError() == 231 {
                WaitNamedPipeW(pipe_name.as_ptr(), 250);
                continue;
            }
            std::thread::sleep(Duration::from_millis(120));
        }
        if handle == (-1isize) as Handle {
            return Err(TunError::new(
                "TUN_SERVICE_UNAVAILABLE",
                weir_text!(
                    "无法连接 Weir TUN 服务管道（服务未运行或正在启动）",
                    "Cannot connect to the Weir TUN service pipe (service not running or still starting)"
                ),
            ));
        }
        let guard = PipeClientGuard::new(handle);
        if !pipe_server_is_trusted(guard.raw()) {
            return Err(TunError::new(
                "TUN_SERVICE_UNTRUSTED",
                weir_text!(
                    "TUN 服务管道对端不是已注册的 LocalSystem 服务进程，已拒绝发送凭据",
                    "The TUN service pipe peer is not the registered LocalSystem service process; credentials were not sent"
                ),
            ));
        }
        let deadline = Instant::now() + timeout;
        let body_bytes = body.unwrap_or(&[]);
        let mut request = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\nConnection: close\r\n{PROTOCOL_HEADER}: {PROTOCOL_VALUE}\r\n{MAGIC_HEADER}: {MAGIC_VALUE}\r\n"
        );
        if !body_bytes.is_empty() {
            request.push_str("Content-Type: application/json\r\n");
            request.push_str(&format!("Content-Length: {}\r\n", body_bytes.len()));
        }
        request.push_str("\r\n");
        let mut request_bytes = request.into_bytes();
        request_bytes.extend_from_slice(body_bytes);
        write_pipe_with_deadline(guard.raw(), &request_bytes, deadline)?;
        let raw = read_pipe_with_deadline(guard.raw(), deadline)?;
        parse_http_response(&raw)
    }
}

#[cfg(target_os = "windows")]
fn remaining_pipe_wait_ms(deadline: Instant) -> Option<u32> {
    let remaining = deadline.checked_duration_since(Instant::now())?;
    Some(remaining.as_millis().clamp(1, u32::MAX as u128) as u32)
}

#[cfg(target_os = "windows")]
fn pipe_write_timeout_error() -> TunError {
    TunError::new(
        "TUN_SERVICE_UNAVAILABLE",
        weir_text!(
            "写入 TUN 服务管道超时",
            "Timed out writing to the TUN service pipe"
        ),
    )
}

#[cfg(target_os = "windows")]
fn pipe_read_timeout_error() -> TunError {
    TunError::new(
        "TUN_SERVICE_UNAVAILABLE",
        weir_text!(
            "等待 TUN 服务响应超时",
            "Timed out waiting for the TUN service response"
        ),
    )
}

#[cfg(target_os = "windows")]
fn write_pipe_with_deadline(
    handle: Handle,
    bytes: &[u8],
    deadline: Instant,
) -> Result<(), TunError> {
    use win::*;
    const WAIT_OBJECT_0: u32 = 0;
    const WAIT_TIMEOUT: u32 = 258;
    const ERROR_IO_PENDING: u32 = 997;

    unsafe {
        let event = CreateEventW(std::ptr::null_mut(), 0, 0, std::ptr::null());
        if event.is_null() {
            return Err(TunError::new(
                "TUN_SERVICE_UNAVAILABLE",
                "cannot create the pipe write completion event",
            ));
        }
        let _event_guard = HandleGuard(event);
        let mut written_total = 0usize;
        while written_total < bytes.len() {
            let Some(wait_ms) = remaining_pipe_wait_ms(deadline) else {
                return Err(pipe_write_timeout_error());
            };
            let mut overlapped = Overlapped {
                h_event: event,
                ..Default::default()
            };
            let remaining = bytes.len() - written_total;
            let len = remaining.min(u32::MAX as usize) as u32;
            let mut written = 0u32;
            let ok = WriteFile(
                handle,
                bytes[written_total..].as_ptr(),
                len,
                &mut written,
                (&mut overlapped as *mut Overlapped).cast(),
            );
            if ok == 0 {
                let code = GetLastError();
                if code == ERROR_IO_PENDING {
                    let wait = WaitForSingleObject(event, wait_ms);
                    if wait == WAIT_TIMEOUT {
                        CancelIoEx(handle, (&mut overlapped as *mut Overlapped).cast());
                        let mut completed = 0u32;
                        let _ = GetOverlappedResult(
                            handle,
                            (&mut overlapped as *mut Overlapped).cast(),
                            &mut completed,
                            1,
                        );
                        return Err(pipe_write_timeout_error());
                    }
                    if wait != WAIT_OBJECT_0 {
                        CancelIoEx(handle, (&mut overlapped as *mut Overlapped).cast());
                        let mut completed = 0u32;
                        let _ = GetOverlappedResult(
                            handle,
                            (&mut overlapped as *mut Overlapped).cast(),
                            &mut completed,
                            1,
                        );
                        return Err(TunError::new(
                            "TUN_SERVICE_UNAVAILABLE",
                            format!("failed to wait for the TUN service pipe write ({wait})"),
                        ));
                    }
                    if GetOverlappedResult(
                        handle,
                        (&mut overlapped as *mut Overlapped).cast(),
                        &mut written,
                        0,
                    ) == 0
                    {
                        let code = GetLastError();
                        return Err(TunError::new(
                            "TUN_SERVICE_UNAVAILABLE",
                            format!("failed to write to the TUN service pipe (Win32 {code})"),
                        ));
                    }
                } else {
                    return Err(TunError::new(
                        "TUN_SERVICE_UNAVAILABLE",
                        format!("failed to write to the TUN service pipe (Win32 {code})"),
                    ));
                }
            }
            if written == 0 {
                return Err(TunError::new(
                    "TUN_SERVICE_UNAVAILABLE",
                    weir_text!(
                        "写入 TUN 服务管道失败",
                        "Failed to write to the TUN service pipe"
                    ),
                ));
            }
            written_total += written as usize;
        }
        Ok(())
    }
}

#[cfg(target_os = "windows")]
fn read_pipe_with_deadline(handle: Handle, deadline: Instant) -> Result<Vec<u8>, TunError> {
    use win::*;
    const WAIT_OBJECT_0: u32 = 0;
    const WAIT_TIMEOUT: u32 = 258;
    const ERROR_IO_PENDING: u32 = 997;

    unsafe {
        let event = CreateEventW(std::ptr::null_mut(), 0, 0, std::ptr::null());
        if event.is_null() {
            return Err(TunError::new(
                "TUN_SERVICE_UNAVAILABLE",
                "cannot create the pipe read completion event",
            ));
        }
        let _event_guard = HandleGuard(event);
        let mut raw: Vec<u8> = Vec::new();
        let mut buffer = [0u8; 8192];
        loop {
            if complete_http_message(&raw) {
                break;
            }
            let Some(wait_ms) = remaining_pipe_wait_ms(deadline) else {
                return Err(pipe_read_timeout_error());
            };
            let mut overlapped = Overlapped {
                h_event: event,
                ..Default::default()
            };
            let mut read = 0u32;
            let ok = ReadFile(
                handle,
                buffer.as_mut_ptr(),
                buffer.len() as u32,
                &mut read,
                (&mut overlapped as *mut Overlapped).cast(),
            );
            if ok == 0 {
                let code = GetLastError();
                if code == ERROR_IO_PENDING {
                    let wait = WaitForSingleObject(event, wait_ms);
                    if wait == WAIT_TIMEOUT {
                        CancelIoEx(handle, (&mut overlapped as *mut Overlapped).cast());
                        let mut completed = 0u32;
                        let _ = GetOverlappedResult(
                            handle,
                            (&mut overlapped as *mut Overlapped).cast(),
                            &mut completed,
                            1,
                        );
                        return Err(pipe_read_timeout_error());
                    }
                    if wait != WAIT_OBJECT_0 {
                        CancelIoEx(handle, (&mut overlapped as *mut Overlapped).cast());
                        let mut completed = 0u32;
                        let _ = GetOverlappedResult(
                            handle,
                            (&mut overlapped as *mut Overlapped).cast(),
                            &mut completed,
                            1,
                        );
                        return Err(TunError::new(
                            "TUN_SERVICE_UNAVAILABLE",
                            format!("failed to wait for the TUN service pipe response ({wait})"),
                        ));
                    }
                    if GetOverlappedResult(
                        handle,
                        (&mut overlapped as *mut Overlapped).cast(),
                        &mut read,
                        0,
                    ) == 0
                    {
                        break;
                    }
                } else {
                    break;
                }
            }
            if read == 0 {
                break;
            }
            raw.extend_from_slice(&buffer[..read as usize]);
            if raw.len() > TUN_PIPE_MAX_RESPONSE {
                return Err(TunError::new(
                    "TUN_SERVICE_UNAVAILABLE",
                    weir_text!(
                        "TUN 服务响应超过大小上限",
                        "TUN service response exceeded the size limit"
                    ),
                ));
            }
        }
        Ok(raw)
    }
}

#[cfg(target_os = "windows")]
struct HandleGuard(Handle);

#[cfg(target_os = "windows")]
impl Drop for HandleGuard {
    fn drop(&mut self) {
        unsafe {
            win::CloseHandle(self.0);
        }
    }
}

#[cfg(test)]
static OPEN_PIPE_CLIENTS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
#[cfg(test)]
static TOTAL_PIPE_CLIENTS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

struct PipeClientGuard(HandleGuard);

impl PipeClientGuard {
    fn new(handle: Handle) -> Self {
        #[cfg(test)]
        {
            OPEN_PIPE_CLIENTS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            TOTAL_PIPE_CLIENTS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        Self(HandleGuard(handle))
    }

    fn raw(&self) -> Handle {
        self.0.0
    }
}

impl Drop for PipeClientGuard {
    fn drop(&mut self) {
        #[cfg(test)]
        OPEN_PIPE_CLIENTS.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// True once headers and the declared body (or a full chunked body) arrived.
fn complete_http_message(raw: &[u8]) -> bool {
    let Some(pos) = find_header_end(raw) else {
        return false;
    };
    let head = String::from_utf8_lossy(&raw[..pos]).to_ascii_lowercase();
    let body = &raw[pos + 4..];
    if head.contains("transfer-encoding: chunked") {
        return chunked_complete(body);
    }
    if let Some(len) = header_content_length(&head) {
        return body.len() >= len;
    }
    false
}

fn find_header_end(raw: &[u8]) -> Option<usize> {
    raw.windows(4).position(|window| window == b"\r\n\r\n")
}

fn header_content_length(head_lower: &str) -> Option<usize> {
    for line in head_lower.lines() {
        if let Some(value) = line.strip_prefix("content-length:") {
            return value.trim().parse::<usize>().ok();
        }
    }
    None
}

fn chunked_complete(body: &[u8]) -> bool {
    decode_chunked(body).is_some()
}

fn decode_chunked(body: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut rest = body;
    loop {
        let line_end = rest.windows(2).position(|w| w == b"\r\n")?;
        let size_text = std::str::from_utf8(rest.get(..line_end)?).ok()?;
        let size = usize::from_str_radix(size_text.trim().split(';').next()?, 16).ok()?;
        let after_size = rest.get(line_end.checked_add(2)?..)?;
        if size == 0 {
            return Some(out);
        }
        let needed = size.checked_add(2)?;
        if after_size.len() < needed {
            return None;
        }
        let chunk = after_size.get(..size)?;
        if out.len().saturating_add(chunk.len()) > TUN_PIPE_MAX_RESPONSE {
            return None;
        }
        out.extend_from_slice(chunk);
        rest = after_size.get(needed..)?;
    }
}

fn parse_http_response(raw: &[u8]) -> Result<PipeHttpResponse, TunError> {
    let Some(pos) = find_header_end(raw) else {
        return Err(TunError::new(
            "TUN_SERVICE_UNAVAILABLE",
            weir_text!(
                "TUN 服务返回了不完整的 HTTP 响应",
                "TUN service returned an incomplete HTTP response"
            ),
        ));
    };
    let head = String::from_utf8_lossy(&raw[..pos]).to_string();
    let head_lower = head.to_ascii_lowercase();
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| {
            TunError::new(
                "TUN_SERVICE_UNAVAILABLE",
                weir_text!(
                    "TUN 服务响应缺少状态码",
                    "TUN service response is missing a status code"
                ),
            )
        })?;
    let raw_body = &raw[pos + 4..];
    let body = if head_lower.contains("transfer-encoding: chunked") {
        decode_chunked(raw_body).unwrap_or_else(|| raw_body.to_vec())
    } else if let Some(len) = header_content_length(&head_lower) {
        raw_body[..raw_body.len().min(len)].to_vec()
    } else {
        raw_body.to_vec()
    };
    Ok(PipeHttpResponse { status, body })
}

fn parse_envelope<T: DeserializeOwned>(response: &PipeHttpResponse) -> Result<T, TunError> {
    let envelope: ResponseEnvelope<Value> =
        serde_json::from_slice(&response.body).map_err(|e| {
            TunError::new(
                "TUN_SERVICE_UNAVAILABLE",
                format!(
                    weir_text!(
                        "TUN 服务响应不是合法 JSON（HTTP {}）: {e}",
                        "TUN service response is not valid JSON (HTTP {}): {e}"
                    ),
                    response.status,
                    e = e
                ),
            )
        })?;
    if (200..300).contains(&response.status) && envelope.code == 0 {
        let value = envelope.data.unwrap_or(Value::Null);
        return serde_json::from_value::<T>(value).map_err(|e| {
            TunError::new(
                "TUN_SERVICE_UNAVAILABLE",
                format!(
                    weir_text!(
                        "TUN 服务响应字段不匹配: {e}",
                        "TUN service response fields do not match: {e}"
                    ),
                    e = e
                ),
            )
        });
    }
    if envelope.code == SERVICE_ERROR_APP_DATA_ROOT_NOT_OWNED {
        return Err(TunError::new(
            "TUN_SERVICE_UNAVAILABLE",
            weir_text!(
                "TUN 运行目录权限校验失败（错误码 1012）：目录可能由管理员组创建（常见于以管理员身份运行或关闭 UAC），或位于非 NTFS 分区。请以普通用户运行 Weir，或修复运行目录的所有者与权限后重试。",
                "TUN runtime directory ownership validation failed (code 1012): the directory may have been created by Administrators (often from running elevated or with UAC disabled), or it is on a non-NTFS volume. Run Weir as a standard user, or repair the runtime directory ownership and permissions and retry."
            ),
        ));
    }
    if envelope.code == SERVICE_ERROR_PROTOCOL_MISMATCH
        || legacy_service_error_message(&envelope.message)
    {
        return Err(service_upgrade_required_error());
    }
    if is_missing_core_service_error(&envelope.message) {
        return Err(service_core_missing_error());
    }
    let message = if envelope.message.is_empty() {
        format!("HTTP {}", response.status)
    } else {
        envelope.message
    };
    Err(TunError::new("TUN_SERVICE_UNAVAILABLE", message))
}

pub fn service_version_info() -> Result<ServiceProtocolInfo, TunError> {
    let response = http_pipe_call("GET", "/version", &[], None, Duration::from_secs(2))?;
    let info: ProtocolInfo = parse_envelope(&response)?;
    Ok(info.into())
}

pub fn ensure_service_compatible(
    probe: &ServiceProtocolInfo,
    bundled_sha256: Option<&str>,
) -> Result<(), TunError> {
    let alignment = evaluate_alignment(
        true,
        true,
        Some(probe),
        None,
        bundled_sha256,
        BUNDLED_TUN_SERVICE_VERSION,
    );
    if alignment.upgrade_required {
        Err(service_upgrade_required_error())
    } else {
        Ok(())
    }
}

fn ensure_running_service_compatible_for_tun() -> Result<ServiceProtocolInfo, TunError> {
    let info = service_version_info()?;
    let bundled_sha = bundled_service_binary().as_deref().and_then(file_sha256);
    ensure_service_compatible(&info, bundled_sha.as_deref())?;
    Ok(info)
}

fn map_tun_operation_error(err: TunError) -> TunError {
    if is_service_upgrade_required_error(&err) {
        err
    } else {
        TunError::new("TUN_START_FAILED", err.message)
    }
}

pub fn service_protocol() -> Result<String, TunError> {
    let info = service_version_info()?;
    let bundled_sha = bundled_service_binary().as_deref().and_then(file_sha256);
    ensure_service_compatible(&info, bundled_sha.as_deref())?;
    Ok(info.build_version)
}

pub fn installed_service_binary() -> PathBuf {
    program_data()
        .join("weir-tun-service")
        .join("bin")
        .join("weir-tun-service.exe")
}

pub fn bundled_service_binary() -> Option<PathBuf> {
    weir_contract::resolve_bin_tool("weir-tun-service.exe")
}

pub fn bundled_service_binary_for(exe: &Path) -> Option<PathBuf> {
    sibling_binary_for(exe, "weir-tun-service.exe")
}

pub fn file_sha256(path: &Path) -> Option<String> {
    sha256_file(path).ok()
}

/// Pure alignment rule: compares protocol epoch/revision, build version and
/// optional binary digests. Any stale component marks an upgrade as required.
pub fn evaluate_alignment(
    installed: bool,
    _running: bool,
    probe: Option<&ServiceProtocolInfo>,
    installed_sha256: Option<&str>,
    bundled_sha256: Option<&str>,
    bundled_version: &str,
) -> ServiceAlignment {
    if !installed {
        return ServiceAlignment {
            upgrade_required: false,
            epoch: 0,
            installed_version: String::new(),
            detail: "not installed".to_string(),
        };
    }
    let hash_mismatch = installed_sha256
        .zip(bundled_sha256)
        .is_some_and(|(installed, bundled)| !installed.eq_ignore_ascii_case(bundled));
    let Some(probe) = probe else {
        // A stopped/legacy service cannot reliably answer /version. If its
        // executable digest differs, or it is not running at all, tell the UI
        // that reinstalling/updating is the repair path.
        let upgrade_required = true;
        return ServiceAlignment {
            upgrade_required,
            epoch: 0,
            installed_version: String::new(),
            detail: if upgrade_required {
                "installed service is not running or did not report a version".to_string()
            } else {
                "service version unavailable".to_string()
            },
        };
    };
    let version_mismatch =
        !bundled_version.is_empty() && !probe.build_version.eq_ignore_ascii_case(bundled_version);
    let protocol_mismatch = probe.epoch != PROTOCOL_EPOCH
        || probe.revision < MIN_SERVICE_REVISION
        || probe.min_client_revision > 6;
    let capability_mismatch = !probe.seed_and_remote_provider;
    let probe_fingerprint = probe.binary_sha256.trim();
    let bundled_fingerprint = bundled_sha256
        .map(str::trim)
        .filter(|value| !value.is_empty());
    let fingerprint_mismatch = probe_fingerprint.is_empty()
        || bundled_fingerprint
            .is_some_and(|bundled| !probe_fingerprint.eq_ignore_ascii_case(bundled));
    let upgrade_required = protocol_mismatch
        || capability_mismatch
        || version_mismatch
        || fingerprint_mismatch
        || hash_mismatch;
    let detail = if protocol_mismatch {
        format!(
            "protocol epoch/revision mismatch (epoch {}, revision {}, needs epoch {} rev >= {})",
            probe.epoch, probe.revision, PROTOCOL_EPOCH, MIN_SERVICE_REVISION
        )
    } else if capability_mismatch {
        "service is missing the seed_and_remote_provider capability".to_string()
    } else if version_mismatch {
        format!(
            "version mismatch (installed {}, bundled {})",
            probe.build_version, bundled_version
        )
    } else if fingerprint_mismatch {
        "installed service binary fingerprint differs from bundled bin/weir-tun-service.exe"
            .to_string()
    } else if hash_mismatch {
        "installed service binary differs from bundled bin/weir-tun-service.exe".to_string()
    } else {
        "service matches bundled release".to_string()
    };
    ServiceAlignment {
        upgrade_required,
        epoch: probe.epoch,
        installed_version: probe.build_version.clone(),
        detail,
    }
}

/// Probes the installed service and compares it with the packaged binary.
pub fn probe_alignment(installed: bool, running: bool) -> ServiceAlignment {
    let probe = if installed && running {
        service_version_info().ok()
    } else {
        None
    };
    let installed_sha = if installed {
        file_sha256(&installed_service_binary())
    } else {
        None
    };
    let bundled_path = bundled_service_binary();
    let bundled_sha = bundled_path.as_deref().and_then(file_sha256);
    evaluate_alignment(
        installed,
        running,
        probe.as_ref(),
        installed_sha.as_deref(),
        bundled_sha.as_deref(),
        BUNDLED_TUN_SERVICE_VERSION,
    )
}

fn credentials_for(paths: &RuntimePaths) -> Result<OwnerCredentials, TunError> {
    let (sid, token) = ensure_owner_token(paths)?;
    let app_data_dir = fs::canonicalize(&paths.home)
        .map_err(|e| {
            TunError::new(
                "TUN_SERVICE_UNAVAILABLE",
                format!(
                    weir_text!(
                        "无法解析 Weir 运行目录: {e}",
                        "Cannot resolve the Weir runtime directory: {e}"
                    ),
                    e = e
                ),
            )
        })?
        .to_string_lossy()
        .to_string();
    Ok(OwnerCredentials {
        identity: OwnerIdentity::Windows { sid },
        app_data_dir,
        token: Some(token),
    })
}

pub fn query_service_status(paths: &RuntimePaths) -> Result<ServiceStatus, TunError> {
    let creds = credentials_for(paths)?;
    let body = serde_json::to_vec(&AuthenticatedRequest {
        credentials: creds,
        payload: (),
    })
    .map_err(|e| TunError::new("TUN_SERVICE_UNAVAILABLE", e.to_string()))?;
    let response = http_pipe_call("GET", "/status", &[], Some(&body), Duration::from_secs(4))?;
    if response.status == 409 {
        return Ok(ServiceStatus::default());
    }
    parse_envelope(&response)
}

const GEODATA_ASSET_NAMES: &[&str] = &[
    "GeoSite.dat",
    "GeoIP.dat",
    "Country.mmdb",
    "geoip.metadb",
    "ASN.mmdb",
    "GeoLite2-ASN.mmdb",
];

fn canonical_asset_source(path: &Path) -> Option<String> {
    if !path.is_file() {
        return None;
    }
    let canonical = fs::canonicalize(path).ok()?;
    canonical
        .is_file()
        .then(|| canonical.to_string_lossy().into_owned())
}

/// Maps a profile rule-provider `path` (relative to mihomo's `-d`) to a
/// service runtime destination such as `ruleset/reject.yaml`. Absolute paths
/// and traversal are rejected: the service only accepts plain relative
/// destinations inside its private generation directory.
fn normalize_provider_path(raw: &str) -> Option<String> {
    let normalized = raw.trim().replace('\\', "/");
    let mut trimmed = normalized.as_str();
    while let Some(stripped) = trimmed.strip_prefix("./") {
        trimmed = stripped;
    }
    if trimmed.is_empty() || trimmed.starts_with('/') || trimmed.contains(':') {
        return None;
    }
    let mut parts = Vec::new();
    for part in trimmed.split('/') {
        match part {
            "" | "." => continue,
            ".." => return None,
            other => parts.push(other),
        }
    }
    (!parts.is_empty()).then(|| parts.join("/"))
}

fn md5_hex(input: &[u8]) -> String {
    const SHIFT: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];

    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut message = input.to_vec();
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&bit_len.to_le_bytes());

    let mut state = [0x67452301u32, 0xefcdab89, 0x98badcfe, 0x10325476];
    for chunk in message.as_chunks::<64>().0 {
        let mut words = [0u32; 16];
        for (slot, word) in words.iter_mut().zip(chunk.as_chunks::<4>().0) {
            *slot = u32::from_le_bytes(*word);
        }
        let [mut a, mut b, mut c, mut d] = state;
        for index in 0..64 {
            let (mixed, word_index) = match index {
                0..=15 => ((b & c) | (!b & d), index),
                16..=31 => ((d & b) | (!d & c), (5 * index + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * index + 5) % 16),
                _ => (c ^ (b | !d), (7 * index) % 16),
            };
            let next_b = b.wrapping_add(
                a.wrapping_add(mixed)
                    .wrapping_add(K[index])
                    .wrapping_add(words[word_index])
                    .rotate_left(SHIFT[index]),
            );
            let next_a = d;
            let next_c = b;
            let next_d = c;
            a = next_a;
            b = next_b;
            c = next_c;
            d = next_d;
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
    }

    let mut digest = String::with_capacity(32);
    for word in state {
        use std::fmt::Write as _;
        for byte in word.to_le_bytes() {
            let _ = write!(digest, "{byte:02x}");
        }
    }
    digest
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ProviderCacheSpec {
    destination: String,
    url: Option<String>,
}

impl ProviderCacheSpec {
    fn cache_key(&self) -> &str {
        &self.destination
    }

    fn remote_provider(&self) -> Option<RemoteProvider> {
        self.url.as_ref().map(|url| RemoteProvider {
            destination: self.destination.clone(),
            url: url.clone(),
        })
    }
}

fn parse_provider_document(source: &str) -> Option<Value> {
    serde_json::from_str(source)
        .ok()
        .or_else(|| serde_yaml::from_str(source).ok())
}

fn provider_cache_destination(provider: &Value, default_prefix: &str) -> Option<ProviderCacheSpec> {
    let map = provider.as_object()?;
    let is_http = map
        .get("type")
        .and_then(Value::as_str)
        .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("http"));
    let raw_path = map
        .get("path")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|path| !path.is_empty());
    let explicit_destination = match raw_path {
        Some(raw) => Some(normalize_provider_path(raw)?),
        None => None,
    };
    if is_http {
        let url = map
            .get("url")
            .and_then(Value::as_str)
            .filter(|url| !url.trim().is_empty())?;
        let destination = explicit_destination
            .unwrap_or_else(|| format!("{default_prefix}/{}", md5_hex(url.as_bytes())));
        Some(ProviderCacheSpec {
            destination,
            url: Some(url.to_string()),
        })
    } else {
        explicit_destination.map(|destination| ProviderCacheSpec {
            destination,
            url: None,
        })
    }
}

fn provider_caches(source: &str) -> Vec<ProviderCacheSpec> {
    let Some(Value::Object(root)) = parse_provider_document(source) else {
        return Vec::new();
    };
    let mut caches = Vec::new();
    for (section, prefix) in [("rule-providers", "rules"), ("proxy-providers", "proxies")] {
        let Some(providers) = root.get(section).and_then(Value::as_object) else {
            continue;
        };
        for provider in providers.values() {
            if let Some(cache) = provider_cache_destination(provider, prefix)
                && !caches.iter().any(|existing: &ProviderCacheSpec| {
                    existing.cache_key() == cache.cache_key() && existing.url == cache.url
                })
            {
                caches.push(cache);
            }
        }
    }
    caches
}

fn runtime_remote_providers(source: &str) -> Vec<RemoteProvider> {
    let mut remote: Vec<RemoteProvider> = Vec::new();
    for cache in provider_caches(source) {
        let Some(provider) = cache.remote_provider() else {
            continue;
        };
        if !remote.iter().any(|existing| {
            existing.destination == provider.destination && existing.url == provider.url
        }) {
            remote.push(provider);
        }
    }
    remote
}

pub(crate) fn rule_provider_warning(yaml: &str, providers: &Value) -> Option<String> {
    let config = parse_provider_document(yaml)?;
    let declared = config.get("rule-providers")?.as_object()?;
    if declared.is_empty() {
        return None;
    }
    let provider_map = providers
        .get("providers")
        .and_then(Value::as_object)
        .or_else(|| providers.as_object())?;
    let mut empty: Vec<&str> = declared
        .keys()
        .filter(|name| {
            provider_map
                .get(*name)
                .and_then(|provider| provider.get("ruleCount"))
                .and_then(Value::as_u64)
                .unwrap_or(0)
                == 0
        })
        .map(String::as_str)
        .collect();
    if empty.is_empty() {
        return None;
    }
    empty.sort_unstable();
    let names = empty.join(", ");
    Some(format!(
        weir_text!(
            "TUN 规则集提供者未加载或规则为空（{names}），相关规则无法命中并可能回落至 MATCH",
            "TUN rule providers are missing or empty ({names}); related rules cannot match and may fall through to MATCH"
        ),
        names = names
    ))
}

/// The service-hosted core runs with its own private `-d` directory. Without
/// these assets, profiles that use `geosite:`/`GEOIP` or remote rule-providers
/// stall `mihomo` during startup (GeoSite download) or lose rules, and the
/// service times out waiting for the core IPC pipe.
fn runtime_assets(paths: &RuntimePaths, yaml: &str, core_path: &str) -> Vec<RuntimeAsset> {
    let mut assets = Vec::new();
    let mut destinations = std::collections::BTreeSet::new();
    if let Some(dir) = Path::new(core_path).parent() {
        let wintun = dir.join("wintun.dll");
        if let Some(source) = canonical_asset_source(&wintun) {
            destinations.insert("wintun.dll".to_string());
            assets.push(RuntimeAsset {
                source,
                destination: "wintun.dll".to_string(),
            });
        }
    }
    for name in GEODATA_ASSET_NAMES {
        if destinations.contains(*name) {
            continue;
        }
        let candidate = [paths.run.join(name), paths.preflight_data.join(name)]
            .into_iter()
            .find_map(|path| canonical_asset_source(&path));
        if let Some(source) = candidate
            && destinations.insert((*name).to_string())
        {
            assets.push(RuntimeAsset {
                source,
                destination: (*name).to_string(),
            });
        }
    }
    for cache in provider_caches(yaml) {
        let destination = cache.cache_key();
        if destinations.contains(destination) {
            continue;
        }
        if let Some(source) = canonical_asset_source(&paths.run.join(destination))
            && destinations.insert(destination.to_string())
        {
            assets.push(RuntimeAsset {
                source,
                destination: destination.to_string(),
            });
        }
    }
    assets
}

fn runtime_bundle(paths: &RuntimePaths, yaml: &str, core_path: &str) -> RuntimeBundle {
    RuntimeBundle {
        yaml: yaml.to_string(),
        assets: runtime_assets(paths, yaml, core_path),
        remote_providers: runtime_remote_providers(yaml),
        core_path: core_path.to_string(),
    }
}

#[derive(Clone, Debug)]
pub struct StartedSession {
    pub generation: u64,
    pub token: String,
}

pub fn start_clash(
    paths: &RuntimePaths,
    yaml: &str,
    core_path: &str,
) -> Result<StartedSession, TunError> {
    ensure_running_service_compatible_for_tun()?;
    let creds = credentials_for(paths)?;
    let proposed_token = random_hex32()?;
    let request = StartClashRequest {
        runtime: runtime_bundle(paths, yaml, core_path),
        proposed_session_token: proposed_token.clone(),
        macos_proxy: None,
    };
    let body = serde_json::to_vec(&AuthenticatedRequest {
        credentials: creds,
        payload: request,
    })
    .map_err(|e| TunError::new("TUN_START_FAILED", e.to_string()))?;
    let response = http_pipe_call(
        "POST",
        "/clash/start",
        &[],
        Some(&body),
        Duration::from_secs(40),
    )
    .map_err(|err| TunError::new("TUN_START_FAILED", err.message))?;
    let result: StartClashResult = parse_envelope(&response).map_err(map_tun_operation_error)?;
    let session = TunSessionFile {
        generation: result.session.generation,
        token: proposed_token,
    };
    if let Err(err) = write_session(paths, &session) {
        // Without the persisted proof a later stop could not authenticate.
        let _ = stop_with_session(paths, &session, Duration::from_secs(40));
        return Err(TunError::new(
            "TUN_START_FAILED",
            format!(
                weir_text!(
                    "无法持久化 TUN 会话凭据: {err}",
                    "Cannot persist TUN session credentials: {err}"
                ),
                err = err
            ),
        ));
    }
    Ok(StartedSession {
        generation: session.generation,
        token: session.token,
    })
}

fn stop_with_session(
    paths: &RuntimePaths,
    session: &TunSessionFile,
    timeout: Duration,
) -> Result<(), TunError> {
    let creds = credentials_for(paths)?;
    let body = serde_json::to_vec(&AuthenticatedSessionRequest {
        credentials: creds,
        session: OwnerSessionProof {
            generation: session.generation,
            token: session.token.clone(),
        },
        payload: (),
    })
    .map_err(|e| TunError::new("TUN_STOP_FAILED", e.to_string()))?;
    let response = http_pipe_call("DELETE", "/clash/stop", &[], Some(&body), timeout)
        .map_err(|err| TunError::new("TUN_STOP_FAILED", err.message))?;
    match parse_envelope::<Value>(&response) {
        Ok(_) => Ok(()),
        Err(err) => {
            // A stale session with no active owner is already stopped.
            if let Ok(status) = query_service_status(paths)
                && !status.is_active
            {
                return Ok(());
            }
            Err(TunError::new("TUN_STOP_FAILED", err.message))
        }
    }
}

fn reclaim_without_session(paths: &RuntimePaths, timeout: Duration) -> Result<(), TunError> {
    let creds = credentials_for(paths)?;
    let body = serde_json::to_vec(&AuthenticatedRequest {
        credentials: creds,
        payload: (),
    })
    .map_err(|e| TunError::new("TUN_STOP_FAILED", e.to_string()))?;
    let response = http_pipe_call("DELETE", "/clash/reclaim", &[], Some(&body), timeout)
        .map_err(|err| TunError::new("TUN_STOP_FAILED", err.message))?;
    parse_envelope::<Value>(&response)
        .map(|_| ())
        .map_err(|err| TunError::new("TUN_STOP_FAILED", err.message))
}

/// Explicit owner-authenticated safe stop for a live service core whose local
/// `tun-session.json` proof file was lost.
pub fn reclaim_clash_session(paths: &RuntimePaths, timeout: Duration) -> Result<(), TunError> {
    let result = reclaim_without_session(paths, timeout);
    if result.is_ok() {
        clear_session(paths);
    }
    result
}

/// Explicit takeover path: starts a fresh core/session for this authenticated
/// owner even when the previous local session proof was lost.
pub fn takeover_clash(
    paths: &RuntimePaths,
    yaml: &str,
    core_path: &str,
) -> Result<StartedSession, TunError> {
    start_clash(paths, yaml, core_path)
}

pub fn stop_clash(paths: &RuntimePaths) -> Result<(), TunError> {
    stop_clash_with_timeout(paths, Duration::from_secs(40))
}

pub fn stop_clash_with_timeout(paths: &RuntimePaths, timeout: Duration) -> Result<(), TunError> {
    let Some(session) = read_session(paths) else {
        let active = query_service_status(paths)
            .map(|status| status.is_active)
            .unwrap_or(true);
        if !active {
            clear_session(paths);
            return Ok(());
        }
        return match reclaim_without_session(paths, timeout) {
            Ok(()) => {
                clear_session(paths);
                Ok(())
            }
            Err(err) => Err(TunError::new(
                "TUN_STOP_FAILED",
                format!(
                    weir_text!(
                        "缺少 TUN 会话凭据，且安全回收服务内核失败：{}",
                        "TUN session credentials are missing and safe service-core reclaim failed: {}"
                    ),
                    err.message
                ),
            )),
        };
    };
    let result = stop_with_session(paths, &session, timeout);
    if result.is_ok() {
        clear_session(paths);
    }
    result
}

#[derive(Clone, Debug)]
pub enum RuntimeStagingOutcome {
    /// The service committed a new generation and returned the live config
    /// path that the caller must load into the running core.
    Staged { config_path: String },
    /// The service could not stage in place and the caller restarted the core.
    Restarted(StartedSession),
}

/// Stages an updated runtime bundle for the running core. Returns
/// `Restarted` when the service required a full restart (the old session is
/// invalid then); `Staged` still requires the caller to reload `config_path`
/// through the core API so the new listener/configuration takes effect.
pub fn stage_runtime(
    paths: &RuntimePaths,
    yaml: &str,
    core_path: &str,
) -> Result<RuntimeStagingOutcome, TunError> {
    ensure_running_service_compatible_for_tun()?;
    let Some(session) = read_session(paths) else {
        return Err(TunError::new(
            "TUN_START_FAILED",
            weir_text!("缺少 TUN 会话凭据", "TUN session credentials are missing"),
        ));
    };
    let creds = credentials_for(paths)?;
    let body = serde_json::to_vec(&AuthenticatedSessionRequest {
        credentials: creds,
        session: OwnerSessionProof {
            generation: session.generation,
            token: session.token.clone(),
        },
        payload: runtime_bundle(paths, yaml, core_path),
    })
    .map_err(|e| TunError::new("TUN_START_FAILED", e.to_string()))?;
    let response = http_pipe_call(
        "PUT",
        "/clash/stage-runtime",
        &[],
        Some(&body),
        Duration::from_secs(40),
    )
    .map_err(|err| TunError::new("TUN_START_FAILED", err.message))?;
    let data: Value = parse_envelope(&response).map_err(map_tun_operation_error)?;
    match data.get("outcome").and_then(Value::as_str) {
        Some("staged") => {
            let config_path = data
                .get("config_path")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_string)
                .ok_or_else(|| {
                    TunError::new(
                        "TUN_START_FAILED",
                        "TUN service did not report the staged config path",
                    )
                })?;
            Ok(RuntimeStagingOutcome::Staged { config_path })
        }
        Some("restart_required") => {
            stop_clash(paths)?;
            let started = start_clash(paths, yaml, core_path)?;
            Ok(RuntimeStagingOutcome::Restarted(started))
        }
        _ => Err(TunError::new(
            "TUN_START_FAILED",
            weir_text!(
                "TUN 服务返回了未知的暂存结果",
                "TUN service returned an unknown staging outcome"
            ),
        )),
    }
}

// ---------------------------------------------------------------------------
// Install / uninstall (UAC boundary; only ever called for `source = "ui"`)
// ---------------------------------------------------------------------------

struct LockedExecutable {
    file: File,
}

impl LockedExecutable {
    fn open(path: &Path, label: &str) -> Result<Self, TunError> {
        let mut options = fs::OpenOptions::new();
        options.read(true);
        #[cfg(target_os = "windows")]
        {
            use std::os::windows::fs::OpenOptionsExt as _;
            const FILE_SHARE_READ: u32 = 0x0000_0001;
            const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
            options
                .share_mode(FILE_SHARE_READ)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        }
        let file = options.open(path).map_err(|err| {
            TunError::new(
                "TUN_ANCHOR_IO",
                format!("cannot open {label} candidate for locked verification: {err}"),
            )
        })?;
        let metadata = file.metadata().map_err(|err| {
            TunError::new(
                "TUN_ANCHOR_IO",
                format!("cannot inspect locked {label} candidate: {err}"),
            )
        })?;
        #[cfg(target_os = "windows")]
        {
            use std::os::windows::fs::MetadataExt as _;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
            if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(TunError::new(
                    "TUN_ANCHOR_IO",
                    format!("{label} candidate is a reparse point"),
                ));
            }
        }
        if !metadata.is_file() {
            return Err(TunError::new(
                "TUN_ANCHOR_IO",
                format!("{label} candidate is not an ordinary file"),
            ));
        }
        Ok(Self { file })
    }

    fn sha256(&mut self) -> Result<String, String> {
        self.file
            .seek(SeekFrom::Start(0))
            .map_err(|e| e.to_string())?;
        let mut hasher = Sha256::new();
        let mut buffer = [0u8; 64 * 1024];
        loop {
            let read = self.file.read(&mut buffer).map_err(|e| e.to_string())?;
            if read == 0 {
                break;
            }
            hasher.update(&buffer[..read]);
        }
        Ok(hasher
            .finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect())
    }
}

#[cfg(target_os = "windows")]
fn run_elevated(
    exe: &Path,
    args: &str,
    wait: Duration,
    anchor: Option<&str>,
    debug_fallback: Option<&str>,
    label: &str,
) -> Result<(), TunError> {
    use win::*;
    if !exe.is_file() {
        return Err(TunError::new(
            "TUN_INSTALL_FAILED",
            format!(
                weir_text!("缺少提权安装器: {}", "Missing elevated installer: {}"),
                exe.display()
            ),
        ));
    }
    let mut locked = LockedExecutable::open(exe, label)?;
    verify_locked_anchor(&mut locked, anchor, debug_fallback, label)?;
    let verb = wide("runas");
    let file = wide(&exe.to_string_lossy());
    let params = wide(args);
    let mut info = ShellExecuteInfoW {
        cb_size: std::mem::size_of::<ShellExecuteInfoW>() as u32,
        f_mask: 0x0000_0040, // SEE_MASK_NOCLOSEPROCESS
        hwnd: std::ptr::null_mut(),
        lp_verb: verb.as_ptr(),
        lp_file: file.as_ptr(),
        lp_parameters: params.as_ptr(),
        lp_directory: std::ptr::null(),
        n_show: 0,
        h_inst_app: std::ptr::null_mut(),
        lp_id_list: std::ptr::null_mut(),
        lp_class: std::ptr::null(),
        hkey_class: std::ptr::null_mut(),
        dw_hot_key: 0,
        h_icon_or_monitor: std::ptr::null_mut(),
        h_process: std::ptr::null_mut(),
    };
    let launched = unsafe { ShellExecuteExW(&mut info) };
    drop(locked);
    unsafe {
        if launched == 0 {
            let code = GetLastError();
            if code == 1223 {
                return Err(TunError::new(
                    "UAC_CANCELLED",
                    weir_text!(
                        "已取消管理员授权（UAC）；未做任何更改",
                        "Administrator authorization (UAC) was cancelled; no changes were made"
                    ),
                ));
            }
            return Err(TunError::new(
                "TUN_INSTALL_FAILED",
                format!(
                    weir_text!(
                        "无法启动提权安装器（Win32 错误 {code}）",
                        "Cannot start elevated installer (Win32 error {code})"
                    ),
                    code = code
                ),
            ));
        }
        if info.h_process.is_null() {
            return Err(TunError::new(
                "TUN_INSTALL_FAILED",
                weir_text!(
                    "提权安装器未返回进程句柄",
                    "Elevated installer did not return a process handle"
                ),
            ));
        }
        let wait_result = WaitForSingleObject(info.h_process, wait.as_millis() as u32);
        if wait_result != 0 {
            CloseHandle(info.h_process);
            return Err(TunError::new(
                "TUN_INSTALL_FAILED",
                weir_text!(
                    "等待提权安装器超时",
                    "Timed out waiting for the elevated installer"
                ),
            ));
        }
        let mut exit_code = 1u32;
        GetExitCodeProcess(info.h_process, &mut exit_code);
        CloseHandle(info.h_process);
        if exit_code != 0 {
            return Err(TunError::new(
                "TUN_INSTALL_FAILED",
                format!(
                    weir_text!(
                        "提权安装器失败（退出码 {exit_code}）",
                        "Elevated installer failed (exit code {exit_code})"
                    ),
                    exit_code = exit_code
                ),
            ));
        }
    }
    Ok(())
}

#[cfg(not(target_os = "windows"))]
fn run_elevated(
    _exe: &Path,
    _args: &str,
    _wait: Duration,
    _anchor: Option<&str>,
    _debug_fallback: Option<&str>,
    _label: &str,
) -> Result<(), TunError> {
    Err(TunError::new(
        "TUN_INSTALL_FAILED",
        weir_text!(
            "TUN 服务仅支持 Windows",
            "TUN service is only supported on Windows"
        ),
    ))
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn expected_build_anchor(
    anchor: Option<&str>,
    debug_fallback: Option<&str>,
    label: &str,
) -> Result<Option<String>, TunError> {
    match anchor.map(str::trim).filter(|value| !value.is_empty()) {
        Some(value) if is_sha256_hex(value) => Ok(Some(value.to_ascii_lowercase())),
        Some(_) => Err(TunError::new(
            "TUN_ANCHOR_INVALID",
            format!("build-time {label} sha256 anchor is malformed"),
        )),
        None => {
            if let Some(fallback) = debug_fallback {
                Ok(Some(fallback.to_ascii_lowercase()))
            } else if cfg!(any(debug_assertions, test)) {
                Ok(None)
            } else {
                Err(TunError::new(
                    "TUN_ANCHOR_MISSING",
                    format!(
                        "this release build has no {label} sha256 anchor; TUN service installation is disabled"
                    ),
                ))
            }
        }
    }
}

fn verify_locked_anchor(
    locked: &mut LockedExecutable,
    anchor: Option<&str>,
    debug_fallback: Option<&str>,
    label: &str,
) -> Result<(), TunError> {
    let Some(expected) = expected_build_anchor(anchor, debug_fallback, label)? else {
        return Ok(());
    };
    let actual = locked.sha256().map_err(|err| {
        TunError::new(
            "TUN_ANCHOR_IO",
            format!("cannot hash locked {label} candidate: {err}"),
        )
    })?;
    if actual != expected {
        return Err(TunError::new(
            "TUN_ANCHOR_MISMATCH",
            format!("{label} does not match the build-time sha256 anchor"),
        ));
    }
    Ok(())
}

fn verify_locked_executable(
    path: &Path,
    anchor: Option<&str>,
    debug_fallback: Option<&str>,
    label: &str,
) -> Result<(), TunError> {
    let mut locked = LockedExecutable::open(path, label)?;
    verify_locked_anchor(&mut locked, anchor, debug_fallback, label)
}

fn verify_build_anchor(
    path: &Path,
    anchor: Option<&str>,
    debug_fallback: Option<&str>,
    label: &str,
) -> Result<(), TunError> {
    verify_locked_executable(path, anchor, debug_fallback, label)
}

fn verify_release_support_binaries(service: &Path, core: Option<&Path>) -> Result<(), TunError> {
    verify_build_anchor(service, BUILT_SERVICE_SHA256, None, "TUN service")?;
    if let Some(core) = core {
        verify_build_anchor(
            core,
            BUILT_MIHOMO_SHA256,
            Some(PINNED_CORE_SHA256),
            "mihomo core",
        )?;
    }
    Ok(())
}

fn sibling_binary(name: &str) -> Option<PathBuf> {
    weir_contract::resolve_bin_tool(name)
}

fn sibling_binary_for(exe: &Path, name: &str) -> Option<PathBuf> {
    weir_contract::resolve_bin_tool_for(exe, name)
}

fn missing_tun_component_error(code: &'static str, file_name: &str) -> TunError {
    let display = format!("{TUN_COMPONENT_DISPLAY_DIR}/{file_name}");
    TunError::new(
        code,
        format!(
            weir_text!(
                "缺少 TUN 组件 {display}。请检查杀毒软件隔离区，或重新解压完整便携包/重新安装完整安装版后再试。",
                "Missing TUN component {display}. Check your antivirus quarantine, or re-extract the full portable package / reinstall the full installer and try again."
            ),
            display = display
        ),
    )
}

fn missing_bundled_tun_components_for(exe: &Path) -> Vec<&'static str> {
    REQUIRED_TUN_COMPONENTS
        .into_iter()
        .filter(|name| sibling_binary_for(exe, name).is_none())
        .collect()
}

pub fn ensure_bundled_tun_components() -> Result<(), TunError> {
    cleanup_stale_installer_staging_dirs();
    let exe = std::env::current_exe().map_err(|err| {
        TunError::new(
            "TUN_COMPONENT_MISSING",
            format!(
                weir_text!(
                    "无法定位当前程序路径，无法校验 TUN 组件: {err}",
                    "Cannot locate the current executable path to verify TUN components: {err}"
                ),
                err = err
            ),
        )
    })?;
    if let Some(name) = missing_bundled_tun_components_for(&exe).first() {
        return Err(missing_tun_component_error("TUN_COMPONENT_MISSING", name));
    }
    Ok(())
}

const INSTALLER_STAGING_PREFIX: &str = "weir-tun-install-";
const INSTALLER_STAGING_MAX_AGE: Duration = Duration::from_secs(3600);

fn cleanup_stale_installer_staging_dirs_in(
    temp_root: &Path,
    now: SystemTime,
    max_age: Duration,
) -> usize {
    let Ok(entries) = fs::read_dir(temp_root) else {
        return 0;
    };
    let mut removed = 0usize;
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        if !name.starts_with(INSTALLER_STAGING_PREFIX) {
            continue;
        }
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if !file_type.is_dir() {
            continue;
        }
        let Ok(modified) = entry.metadata().and_then(|metadata| metadata.modified()) else {
            continue;
        };
        let Ok(age) = now.duration_since(modified) else {
            continue;
        };
        if age <= max_age {
            continue;
        }
        if fs::remove_dir_all(entry.path()).is_ok() {
            removed += 1;
        }
    }
    removed
}

fn cleanup_stale_installer_staging_dirs() -> usize {
    cleanup_stale_installer_staging_dirs_in(
        &std::env::temp_dir(),
        SystemTime::now(),
        INSTALLER_STAGING_MAX_AGE,
    )
}

fn cleanup_stale_installer_staging_dirs_async(
    temp_root: PathBuf,
    now: SystemTime,
    max_age: Duration,
) -> std::io::Result<std::thread::JoinHandle<usize>> {
    std::thread::Builder::new()
        .name("weir-tun-staging-cleanup".to_string())
        .spawn(move || cleanup_stale_installer_staging_dirs_in(&temp_root, now, max_age))
}

/// Starts best-effort cleanup of stale installer staging directories without
/// blocking the supervisor's cold-start critical path.
pub(crate) fn spawn_stale_installer_staging_cleanup()
-> std::io::Result<std::thread::JoinHandle<usize>> {
    cleanup_stale_installer_staging_dirs_async(
        std::env::temp_dir(),
        SystemTime::now(),
        INSTALLER_STAGING_MAX_AGE,
    )
}

#[derive(Debug)]
struct StagedInstallerCore {
    dir: PathBuf,
    path: PathBuf,
}

impl Drop for StagedInstallerCore {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn stage_installer_core(
    core_bin: &Path,
    expected_sha256: &str,
) -> Result<StagedInstallerCore, TunError> {
    let nonce = random_hex32().map_err(|err| TunError::new("TUN_INSTALL_FAILED", err.message))?;
    let dir = std::env::temp_dir().join(format!("weir-tun-install-{}", &nonce[..16]));
    fs::create_dir(&dir).map_err(|err| {
        TunError::new(
            "TUN_INSTALL_FAILED",
            format!(
                weir_text!(
                    "无法创建 TUN 内核安装暂存目录: {err}",
                    "Cannot create the TUN core installation staging directory: {err}"
                ),
                err = err
            ),
        )
    })?;
    let path = dir.join(INSTALLED_CORE_FILE_NAME);
    let staged = (|| -> Result<(), String> {
        fs::copy(core_bin, &path).map_err(|err| err.to_string())?;
        let actual = sha256_file(&path)?;
        if !actual.eq_ignore_ascii_case(expected_sha256) {
            return Err(format!(
                "sha256 mismatch: expected {expected_sha256}, got {actual}"
            ));
        }
        Ok(())
    })();
    if let Err(detail) = staged {
        let _ = fs::remove_dir_all(&dir);
        return Err(TunError::new(
            "TUN_INSTALL_FAILED",
            format!(
                weir_text!(
                    "无法准备 TUN 内核安装副本: {detail}",
                    "Cannot prepare the TUN core installation copy: {detail}"
                ),
                detail = detail
            ),
        ));
    }
    Ok(StagedInstallerCore { dir, path })
}

fn install_service_args(core_bin: &Path, anchor: &str) -> String {
    format!(
        "--install-service --install-core \"{}\" --sha256 {}",
        core_bin.display(),
        anchor
    )
}

fn sha256_file(path: &Path) -> Result<String, String> {
    let mut file = File::open(path).map_err(|e| e.to_string())?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer).map_err(|e| e.to_string())?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

/// Installs the isolated TUN service with a UAC prompt. Only meant to be called
/// from the UI control source; CLI/MCP must never invoke this path.
pub fn install_service(paths: &RuntimePaths, core_bin: &Path) -> Result<String, TunError> {
    if scm_state().installed {
        return Ok(weir_text!("服务已安装", "Service installed").to_string());
    }
    install_or_update(paths, core_bin)
}

/// Re-runs the elevated installer to replace an outdated installed service in
/// one UAC prompt. Only meant to be called from the UI control source.
pub fn update_service(paths: &RuntimePaths, core_bin: &Path) -> Result<String, TunError> {
    if !scm_state().installed {
        return Err(TunError::new(
            "TUN_SERVICE_NOT_INSTALLED",
            weir_text!(
                "尚未安装 Weir TUN 服务",
                "Weir TUN service is not installed"
            ),
        ));
    }
    install_or_update(paths, core_bin)
}

fn install_or_update(paths: &RuntimePaths, core_bin: &Path) -> Result<String, TunError> {
    if !core_bin.is_file() {
        return Err(TunError::new(
            "TUN_INSTALL_FAILED",
            format!(
                weir_text!("找不到内核文件: {}", "Core file not found: {}"),
                core_bin.display()
            ),
        ));
    }
    let installer = sibling_binary("weir-tun-service-install.exe").ok_or_else(|| {
        missing_tun_component_error("TUN_INSTALL_FAILED", "weir-tun-service-install.exe")
    })?;
    let service_binary = sibling_binary("weir-tun-service.exe")
        .ok_or_else(|| missing_tun_component_error("TUN_INSTALL_FAILED", "weir-tun-service.exe"))?;
    let _uninstaller_binary =
        sibling_binary("weir-tun-service-uninstall.exe").ok_or_else(|| {
            missing_tun_component_error("TUN_INSTALL_FAILED", "weir-tun-service-uninstall.exe")
        })?;
    verify_release_support_binaries(&service_binary, Some(core_bin))?;
    let anchor = BUILT_MIHOMO_SHA256
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or(PINNED_CORE_SHA256);
    cleanup_stale_installer_staging_dirs();
    let result = {
        let staged = stage_installer_core(core_bin, anchor)?;
        let staged_dir = staged.dir.clone();
        let args = install_service_args(&staged.path, anchor);
        let result = run_elevated(
            &installer,
            &args,
            Duration::from_secs(180),
            BUILT_INSTALLER_SHA256,
            None,
            "TUN installer",
        );
        let _ = fs::remove_dir_all(&staged_dir);
        result
    };
    result?;
    // Wait for the service to come up and answer /version.
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if scm_state().running && service_protocol().is_ok() {
            let _ = ensure_owner_token(paths);
            return Ok(weir_text!("Weir TUN 服务已就绪", "Weir TUN service is ready").to_string());
        }
        if Instant::now() >= deadline {
            return Err(TunError::new(
                "TUN_INSTALL_FAILED",
                weir_text!(
                    "服务安装器已结束，但 weir_tun_service 未在 15 秒内就绪",
                    "Service installer finished, but weir_tun_service did not become ready within 15 seconds"
                ),
            ));
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

pub fn uninstall_service(paths: &RuntimePaths) -> Result<String, TunError> {
    if !scm_state().installed {
        return Ok(weir_text!("服务未安装", "Service not installed").to_string());
    }
    let uninstaller = sibling_binary("weir-tun-service-uninstall.exe").ok_or_else(|| {
        missing_tun_component_error("TUN_UNINSTALL_FAILED", "weir-tun-service-uninstall.exe")
    })?;
    let _installer = sibling_binary("weir-tun-service-install.exe").ok_or_else(|| {
        missing_tun_component_error("TUN_UNINSTALL_FAILED", "weir-tun-service-install.exe")
    })?;
    let service_binary = sibling_binary("weir-tun-service.exe").ok_or_else(|| {
        missing_tun_component_error("TUN_UNINSTALL_FAILED", "weir-tun-service.exe")
    })?;
    verify_release_support_binaries(&service_binary, None)?;
    let result = run_elevated(
        &uninstaller,
        "",
        Duration::from_secs(180),
        BUILT_UNINSTALLER_SHA256,
        None,
        "TUN uninstaller",
    );
    if let Err(err) = result {
        if err.code == "UAC_CANCELLED" {
            return Err(err);
        }
        // Even if the elevated exit code was odd, re-check SCM state.
        if scm_state().installed {
            return Err(TunError::new("TUN_UNINSTALL_FAILED", err.message));
        }
    }
    clear_session(paths);
    if scm_state().installed {
        return Err(TunError::new(
            "TUN_UNINSTALL_FAILED",
            weir_text!(
                "卸载程序已结束，但服务仍然存在",
                "Uninstaller finished, but the service still exists"
            ),
        ));
    }
    Ok(weir_text!("Weir TUN 服务已卸载", "Weir TUN service uninstalled").to_string())
}

// ---------------------------------------------------------------------------
// Wintun self-check
// ---------------------------------------------------------------------------

/// Verifies that the selected core can create a Wintun adapter on this OS.
/// mihomo Meta v1.19.35 embeds wintun.dll 0.14.1 via sing-tun's memmod loader;
/// only unknown cores without the embedded marker require an adjacent DLL.
pub fn wintun_self_check(core_bin: &Path) -> (bool, String) {
    cleanup_stale_installer_staging_dirs();
    wintun_self_check_contents(core_bin)
}

pub(crate) fn wintun_self_check_for_startup(core_bin: &Path) -> (bool, String) {
    wintun_self_check_contents(core_bin)
}

fn wintun_self_check_contents(core_bin: &Path) -> (bool, String) {
    if !core_bin.is_file() {
        return (
            false,
            format!(
                weir_text!(
                    "找不到内核文件 {}。请确认安装目录 bin 或 runtime/cores 下的 mihomo.exe 完整后重试。",
                    "Core file not found {}. Verify mihomo.exe under the install bin/ or runtime/cores is intact and retry."
                ),
                core_bin.display()
            ),
        );
    }
    let build = windows_build_number().unwrap_or(0);
    if build != 0 && build < 17134 {
        return (
            false,
            format!(
                weir_text!(
                    "当前 Windows 内部版本 {build} 低于 17134（Windows 10 1803），Wintun 驱动不可用。请升级系统后重试。",
                    "Current Windows build {build} is below 17134 (Windows 10 1803); the Wintun driver is unavailable. Upgrade Windows and retry."
                ),
                build = build
            ),
        );
    }
    let digest = match sha256_file(core_bin) {
        Ok(digest) => digest,
        Err(err) => {
            return (
                false,
                format!(
                    weir_text!(
                        "无法读取内核文件进行自检：{err}。请检查文件权限后重试。",
                        "Cannot read core file for self-check: {err}. Check file permissions and retry."
                    ),
                    err = err
                ),
            );
        }
    };
    if digest == PINNED_CORE_SHA256 {
        return (
            true,
            weir_text!(
                "内核 Meta v1.19.35 已内嵌 Wintun 0.14.1，无需外部 wintun.dll",
                "Core Meta v1.19.35 embeds Wintun 0.14.1; no external wintun.dll is needed"
            )
            .to_string(),
        );
    }
    let embedded = file_contains_marker(core_bin, b"Wintun.DeviceDesc")
        || file_contains_marker(core_bin, b"Wintun Tunnel");
    if embedded {
        return (
            true,
            weir_text!(
                "内核已内嵌 Wintun 驱动支持（未在已知摘要表内）",
                "Core embeds Wintun driver support (not in the known digest table)"
            )
            .to_string(),
        );
    }
    let adjacent = core_bin
        .parent()
        .map(|dir| dir.join("wintun.dll").is_file())
        .unwrap_or(false);
    if adjacent {
        (
            true,
            weir_text!(
                "使用内核目录下的 wintun.dll",
                "Using wintun.dll from the core directory"
            )
            .to_string(),
        )
    } else {
        (
            false,
            format!(
                weir_text!(
                    "内核 {} 未内嵌 Wintun 驱动，且同目录缺少 wintun.dll。请使用官方 Meta v1.19.35 内核（已内嵌驱动），或把官方 wintun.dll（0.14.1，amd64）放到该目录后重试。",
                    "Core {} does not embed the Wintun driver and wintun.dll is missing from its directory. Use the official Meta v1.19.35 core (driver embedded), or place the official wintun.dll (0.14.1, amd64) in that directory and retry."
                ),
                core_bin.display()
            ),
        )
    }
}

fn windows_build_number() -> Option<u32> {
    let hklm = winreg::RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE);
    let key = hklm
        .open_subkey("SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion")
        .ok()?;
    let build: String = key.get_value("CurrentBuildNumber").ok()?;
    build.trim().parse().ok()
}

fn file_contains_marker(path: &Path, marker: &[u8]) -> bool {
    let Ok(mut file) = File::open(path) else {
        return false;
    };
    let mut carry: Vec<u8> = Vec::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let Ok(read) = file.read(&mut buffer) else {
            return false;
        };
        if read == 0 {
            return false;
        }
        let mut window = Vec::with_capacity(carry.len() + read);
        window.extend_from_slice(&carry);
        window.extend_from_slice(&buffer[..read]);
        if window.windows(marker.len()).any(|w| w == marker) {
            return true;
        }
        let keep = marker.len().saturating_sub(1).min(window.len());
        carry = window[window.len() - keep..].to_vec();
    }
}

/// Composite snapshot helper for the supervisor.
pub fn snapshot_from(
    enabled: bool,
    core_pid: Option<u32>,
    active_owner: bool,
    wintun_ready: bool,
    wintun_detail: String,
    last_error: String,
) -> TunSnapshot {
    let scm = scm_state();
    let external = crate::net_conflict::scan_external_tun().unwrap_or_default();
    TunSnapshot {
        installed: scm.installed,
        service_running: scm.running,
        enabled,
        service_version: if scm.installed {
            format!("weir-tun-service-ipc v{BUNDLED_TUN_SERVICE_VERSION}")
        } else {
            String::new()
        },
        service_upgrade_required: false,
        service_epoch: 0,
        bundled_service_version: if scm.installed {
            BUNDLED_TUN_SERVICE_VERSION.to_string()
        } else {
            String::new()
        },
        service_alignment: String::new(),
        core_pid,
        active_owner,
        wintun_ready,
        wintun_detail,
        last_error,
        external_tun_detected: !external.is_empty(),
        external_tun_detail: crate::net_conflict::format_adapter_names(&external),
    }
}

/// Convenience used by tests/manual probes: checks the installed service.
#[allow(dead_code)]
pub fn probe_service(paths: &RuntimePaths) -> Option<Value> {
    let scm = scm_state();
    let status = query_service_status(paths).ok();
    Some(json!({
        "installed": scm.installed,
        "running": scm.running,
        "pid": scm.pid,
        "status": status,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn probe(version: &str, epoch: u16, revision: u16) -> ServiceProtocolInfo {
        ServiceProtocolInfo {
            build_version: version.to_string(),
            epoch,
            revision,
            min_client_revision: 2,
            binary_sha256: "aa".to_string(),
            seed_and_remote_provider: true,
        }
    }

    #[test]
    fn service_alignment_flags_version_protocol_and_hash_mismatches() {
        let current = probe(
            BUNDLED_TUN_SERVICE_VERSION,
            PROTOCOL_EPOCH,
            MIN_SERVICE_REVISION,
        );
        let aligned = evaluate_alignment(
            true,
            true,
            Some(&current),
            Some("aa"),
            Some("aa"),
            BUNDLED_TUN_SERVICE_VERSION,
        );
        assert!(!aligned.upgrade_required, "{}", aligned.detail);
        assert_eq!(aligned.epoch, PROTOCOL_EPOCH);
        assert_eq!(aligned.installed_version, BUNDLED_TUN_SERVICE_VERSION);

        let stale_version = probe("2.7.7", PROTOCOL_EPOCH, MIN_SERVICE_REVISION);
        let by_version = evaluate_alignment(
            true,
            true,
            Some(&stale_version),
            Some("aa"),
            Some("aa"),
            BUNDLED_TUN_SERVICE_VERSION,
        );
        assert!(by_version.upgrade_required);
        assert!(by_version.detail.contains("version mismatch"));

        let old_epoch = probe(BUNDLED_TUN_SERVICE_VERSION, 1, MIN_SERVICE_REVISION);
        let by_epoch = evaluate_alignment(
            true,
            true,
            Some(&old_epoch),
            Some("aa"),
            Some("aa"),
            BUNDLED_TUN_SERVICE_VERSION,
        );
        assert!(by_epoch.upgrade_required);
        assert!(by_epoch.detail.contains("protocol"));

        let by_hash = evaluate_alignment(
            true,
            true,
            Some(&current),
            Some("bb"),
            Some("aa"),
            BUNDLED_TUN_SERVICE_VERSION,
        );
        assert!(by_hash.upgrade_required);
        assert!(by_hash.detail.contains("differs"));

        let missing_probe = evaluate_alignment(
            true,
            true,
            None,
            Some("aa"),
            Some("aa"),
            BUNDLED_TUN_SERVICE_VERSION,
        );
        assert!(missing_probe.upgrade_required);
        let not_installed = evaluate_alignment(false, false, None, None, None, "2.8.2");
        assert!(!not_installed.upgrade_required);
    }

    #[test]
    fn parses_http_response_with_content_length() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 16\r\n\r\n{\"code\":0,\"x\":1}";
        let parsed = parse_http_response(raw).unwrap();
        assert_eq!(parsed.status, 200);
        assert_eq!(parsed.body, b"{\"code\":0,\"x\":1}");
    }

    #[test]
    fn parses_chunked_http_response() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let parsed = parse_http_response(raw).unwrap();
        assert_eq!(parsed.status, 200);
        assert_eq!(parsed.body, b"hello world");
    }

    #[test]
    fn response_envelope_requires_zero_code_on_2xx() {
        let ok = PipeHttpResponse {
            status: 200,
            body: br#"{"code":0,"message":"Success","data":{"x":3}}"#.to_vec(),
        };
        let value: Value = parse_envelope(&ok).unwrap();
        assert_eq!(value["x"], 3);
        let bad = PipeHttpResponse {
            status: 200,
            body: br#"{"code":5,"message":"stale"}"#.to_vec(),
        };
        let err = parse_envelope::<Value>(&bad).unwrap_err();
        assert!(err.message.contains("stale"));
    }

    #[test]
    fn missing_core_service_error_maps_to_actionable_upgrade_guidance() {
        for message in [
            "failed to canonicalize core: 系统找不到指定的文件。 (os error 2)",
            "no approved copy of \"weir-mihomo.exe\" is installed in \"C:\\\\ProgramData\\\\weir-tun-service\\\\cores\" (系统找不到指定的文件。 (os error 2)); run the elevated service installer with --install-core to stage it",
        ] {
            let body = serde_json::json!({ "code": 1004, "message": message }).to_string();
            let response = PipeHttpResponse {
                status: 422,
                body: body.into_bytes(),
            };
            let err = parse_envelope::<Value>(&response).unwrap_err();
            assert_eq!(err.code, "TUN_SERVICE_UNAVAILABLE");
            assert!(
                err.message
                    .contains(weir_text!("更新服务", "Update service")),
                "{}",
                err.message
            );
            assert!(!err.message.contains("canonicalize"), "{}", err.message);
            assert!(!err.message.contains("os error 2"), "{}", err.message);
        }
    }

    #[test]
    fn app_data_root_not_owned_maps_to_actionable_bilingual_error() {
        let response = PipeHttpResponse {
            status: 401,
            body: br#"{"code":1012,"message":"owner credential path has an unexpected owner"}"#
                .to_vec(),
        };
        let err = parse_envelope::<Value>(&response).unwrap_err();
        assert_eq!(err.code, "TUN_SERVICE_UNAVAILABLE");
        assert!(err.message.contains("1012"), "{}", err.message);
        assert!(
            err.message
                .contains(weir_text!("管理员组", "Administrators")),
            "{}",
            err.message
        );
        assert!(err.message.contains("NTFS"), "{}", err.message);
        assert!(
            err.message
                .contains(weir_text!("普通用户", "standard user")),
            "{}",
            err.message
        );
        assert!(
            !err.message
                .contains("owner credential path has an unexpected owner"),
            "{}",
            err.message
        );
    }

    #[test]
    fn legacy_copied_asset_service_error_maps_to_bilingual_upgrade_guidance() {
        let response = PipeHttpResponse {
            status: 422,
            body: br#"{"code":1004,"message":"runtime destination \"rules/ipcidr.yaml\" is declared both as a copied asset and as a remote provider"}"#
                .to_vec(),
        };
        let err = parse_envelope::<Value>(&response).unwrap_err();
        let expected = weir_text!(
            "检测到旧版 TUN 服务，请点击“更新服务”完成同步后再开启",
            "Outdated TUN service detected; click \"Update service\" to sync before enabling"
        );
        assert_eq!(err.code, "TUN_SERVICE_UNAVAILABLE");
        assert_eq!(err.message, expected);
        assert!(!err.message.contains("copied asset"), "{}", err.message);
        assert!(!err.message.contains("remote provider"), "{}", err.message);
        assert!(!err.message.contains("declared both"), "{}", err.message);
    }

    #[test]
    fn legacy_protocol_mismatch_error_maps_to_bilingual_upgrade_guidance() {
        let response = PipeHttpResponse {
            status: 422,
            body: br#"{"code":1007,"message":"service protocol version does not match"}"#.to_vec(),
        };
        let err = parse_envelope::<Value>(&response).unwrap_err();
        assert_eq!(err.code, "TUN_SERVICE_UNAVAILABLE");
        assert_eq!(
            err.message,
            weir_text!(
                "检测到旧版 TUN 服务，请点击“更新服务”完成同步后再开启",
                "Outdated TUN service detected; click \"Update service\" to sync before enabling"
            )
        );
        assert!(!err.message.contains("protocol version does not match"));
    }

    #[test]
    fn legacy_service_probe_without_capability_is_rejected_even_without_disk_hash() {
        let legacy = ServiceProtocolInfo {
            build_version: BUNDLED_TUN_SERVICE_VERSION.to_string(),
            epoch: PROTOCOL_EPOCH,
            revision: 6,
            min_client_revision: 2,
            binary_sha256: String::new(),
            seed_and_remote_provider: false,
        };
        let alignment = evaluate_alignment(
            true,
            true,
            Some(&legacy),
            None,
            Some("bundled-sha"),
            BUNDLED_TUN_SERVICE_VERSION,
        );
        assert!(alignment.upgrade_required, "{}", alignment.detail);
        assert!(
            alignment.detail.contains("capability")
                || alignment.detail.contains("fingerprint")
                || alignment.detail.contains("differs"),
            "{}",
            alignment.detail
        );
        let error = ensure_service_compatible(&legacy, Some("bundled-sha"))
            .expect_err("legacy service must be blocked without disk access");
        assert_eq!(error.code, "TUN_SERVICE_UNAVAILABLE");
        assert_eq!(error.message, service_upgrade_required_message());
        assert!(!error.message.contains("copied asset"));
    }

    #[test]
    fn capable_service_probe_with_matching_fingerprint_passes_without_disk_hash() {
        let current = ServiceProtocolInfo {
            build_version: BUNDLED_TUN_SERVICE_VERSION.to_string(),
            epoch: PROTOCOL_EPOCH,
            revision: 6,
            min_client_revision: 2,
            binary_sha256: "bundled-sha".to_string(),
            seed_and_remote_provider: true,
        };
        let alignment = evaluate_alignment(
            true,
            true,
            Some(&current),
            None,
            Some("bundled-sha"),
            BUNDLED_TUN_SERVICE_VERSION,
        );
        assert!(!alignment.upgrade_required, "{}", alignment.detail);
        ensure_service_compatible(&current, Some("bundled-sha"))
            .expect("capable service with matching fingerprint must pass");

        let mismatched = ServiceProtocolInfo {
            binary_sha256: "other-sha".to_string(),
            ..current.clone()
        };
        let error = ensure_service_compatible(&mismatched, Some("bundled-sha"))
            .expect_err("fingerprint mismatch must be blocked");
        assert_eq!(error.message, service_upgrade_required_message());
    }

    #[test]
    fn protocol_info_parses_legacy_missing_capabilities_and_new_capability_fields() {
        let legacy: ProtocolInfo = serde_json::from_str(
            r#"{"build_version":"2.8.2","protocol":{"epoch":2,"revision":6},"min_client_revision":5}"#,
        )
        .expect("legacy protocol info");
        let legacy: ServiceProtocolInfo = legacy.into();
        assert!(!legacy.seed_and_remote_provider);
        assert!(legacy.binary_sha256.is_empty());

        let current: ProtocolInfo = serde_json::from_str(
            r#"{"build_version":"2.8.2","protocol":{"epoch":2,"revision":6},"min_client_revision":5,"binary_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","capabilities":{"seed_and_remote_provider":true}}"#,
        )
        .expect("current protocol info");
        let current: ServiceProtocolInfo = current.into();
        assert!(current.seed_and_remote_provider);
        assert_eq!(current.binary_sha256.len(), 64);
    }

    #[test]
    fn random_tokens_are_64_lowercase_hex() {
        let token = random_hex32().expect("random token");
        assert_eq!(token.len(), 64);
        assert!(
            token
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        );
    }

    #[test]
    fn rule_provider_warning_flags_missing_or_empty_declared_providers() {
        let yaml = json!({
            "rule-providers": {
                "ipcidr": {
                    "type": "http",
                    "behavior": "ipcidr",
                    "url": "https://rules.example.test/ipcidr.yaml"
                },
                "domain": {
                    "type": "http",
                    "behavior": "domain",
                    "url": "https://rules.example.test/domain.yaml"
                }
            }
        })
        .to_string();
        let empty = json!({
            "providers": {
                "ipcidr": {"ruleCount": 0},
                "domain": {"ruleCount": 12}
            }
        });
        let warning = rule_provider_warning(&yaml, &empty).expect("empty ipcidr warning");
        assert!(warning.contains("ipcidr"), "{warning}");
        assert!(!warning.contains("domain,"), "{warning}");
        assert!(
            warning.contains(weir_text!("回落至 MATCH", "fall through to MATCH")),
            "{warning}"
        );

        let missing = json!({"providers": {"domain": {"ruleCount": 12}}});
        assert!(
            rule_provider_warning(&yaml, &missing)
                .expect("missing provider warning")
                .contains("ipcidr")
        );

        let healthy = json!({
            "providers": {
                "ipcidr": {"ruleCount": 3},
                "domain": {"ruleCount": 12}
            }
        });
        assert!(rule_provider_warning(&yaml, &healthy).is_none());
        assert!(rule_provider_warning("{}", &healthy).is_none());
    }

    #[test]
    fn md5_hex_matches_reference_digests() {
        assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            md5_hex(b"https://rules.example.test/ipcidr.yaml"),
            "af5d22f19e4ac8b370fa40f706122ebc"
        );
    }

    #[test]
    fn provider_paths_are_normalized_without_traversal() {
        assert_eq!(
            normalize_provider_path("./ruleset/reject.yaml").as_deref(),
            Some("ruleset/reject.yaml")
        );
        assert_eq!(
            normalize_provider_path(".\\ruleset\\old.yaml").as_deref(),
            Some("ruleset/old.yaml")
        );
        assert_eq!(
            normalize_provider_path("ruleset/x.yaml").as_deref(),
            Some("ruleset/x.yaml")
        );
        assert!(normalize_provider_path("../escape.yaml").is_none());
        assert!(normalize_provider_path("/abs/x.yaml").is_none());
        assert!(normalize_provider_path("C:/abs/x.yaml").is_none());
        assert!(normalize_provider_path("./").is_none());
    }

    #[test]
    fn non_portable_fixture_resolves_tun_binaries_and_quotes_install_args() {
        let base = std::env::temp_dir().join(format!(
            "weir-tun-fixture-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        let install = base.join("Weir Install Dir");
        let bin = install.join("bin");
        let user_runtime = base.join("Weir User Data").join("runtime");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::create_dir_all(&user_runtime).unwrap();
        std::fs::write(install.join("Weir.exe"), b"stub-ui").unwrap();
        for name in [
            "weir.exe",
            "mihomo.exe",
            "weir-tun-service.exe",
            "weir-tun-service-install.exe",
            "weir-tun-service-uninstall.exe",
        ] {
            std::fs::write(bin.join(name), b"stub").unwrap();
        }
        let cli = bin.join("weir.exe");
        let paths = RuntimePaths::for_executable(&user_runtime, &cli);
        let core = paths.slot_binary_resolved("slot-a");
        assert_eq!(core, bin.join("mihomo.exe"));
        assert_eq!(
            bundled_service_binary_for(&cli),
            Some(bin.join("weir-tun-service.exe"))
        );
        assert_eq!(
            sibling_binary_for(&cli, "weir-tun-service-install.exe"),
            Some(bin.join("weir-tun-service-install.exe"))
        );
        let anchor = "a".repeat(64);
        let args = install_service_args(&core, &anchor);
        assert_eq!(
            args,
            format!(
                "--install-service --install-core \"{}\" --sha256 {}",
                core.display(),
                anchor
            )
        );
        paths.ensure_dirs().unwrap();
        assert!(
            !install.join("runtime").exists(),
            "non-portable runtime state must stay in the user data directory"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn installer_core_stage_uses_canonical_weir_mihomo_name_and_verifies_digest() {
        let base = std::env::temp_dir().join(format!(
            "weir-tun-stage-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&base).unwrap();
        let source = base.join("mihomo.exe");
        fs::write(&source, b"core-bytes").unwrap();
        let digest = sha256_file(&source).unwrap();
        let staged = stage_installer_core(&source, &digest).unwrap();
        assert_eq!(
            staged.path.file_name().unwrap().to_string_lossy(),
            INSTALLED_CORE_FILE_NAME
        );
        assert_eq!(
            staged.path.file_name(),
            installed_core_path().file_name(),
            "staged core name must match the path requested by TUN start"
        );
        assert_eq!(fs::read(&staged.path).unwrap(), b"core-bytes");
        let staged_dir = staged.dir.clone();
        drop(staged);
        assert!(
            !staged_dir.exists(),
            "staged core directory must be removed after installer handoff"
        );
        let mismatch = stage_installer_core(&source, &"0".repeat(64)).unwrap_err();
        assert_eq!(mismatch.code, "TUN_INSTALL_FAILED");
        assert!(
            mismatch
                .message
                .contains(weir_text!("无法准备", "Cannot prepare")),
            "{}",
            mismatch.message
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn stale_installer_staging_directories_are_removed_but_fresh_are_kept() {
        let base = std::env::temp_dir().join(format!(
            "weir-tun-staging-cleanup-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&base).unwrap();
        let stale = base.join("weir-tun-install-stale");
        let unrelated = base.join("other-stale");
        fs::create_dir_all(&stale).unwrap();
        fs::write(stale.join(INSTALLED_CORE_FILE_NAME), b"stale").unwrap();
        fs::create_dir_all(&unrelated).unwrap();
        std::thread::sleep(Duration::from_millis(120));
        let fresh = base.join("weir-tun-install-fresh");
        fs::create_dir_all(&fresh).unwrap();
        fs::write(fresh.join(INSTALLED_CORE_FILE_NAME), b"fresh").unwrap();
        let stale_modified = fs::metadata(&stale).unwrap().modified().unwrap();
        let max_age = INSTALLER_STAGING_MAX_AGE;
        let now = stale_modified + max_age + Duration::from_millis(60);
        assert_eq!(
            cleanup_stale_installer_staging_dirs_in(&base, now, max_age),
            1
        );
        assert!(!stale.exists(), "stale staging directory must be removed");
        assert!(fresh.exists(), "fresh staging directory must be preserved");
        assert!(
            unrelated.exists(),
            "directories without the staging prefix must be untouched"
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn stale_installer_staging_cleanup_async_runs_in_background() {
        let base = std::env::temp_dir().join(format!(
            "weir-tun-staging-async-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&base).unwrap();
        let stale = base.join("weir-tun-install-stale-async");
        let fresh = base.join("weir-tun-install-fresh-async");
        fs::create_dir_all(&stale).unwrap();
        fs::write(stale.join(INSTALLED_CORE_FILE_NAME), b"stale").unwrap();
        std::thread::sleep(Duration::from_millis(120));
        fs::create_dir_all(&fresh).unwrap();
        fs::write(fresh.join(INSTALLED_CORE_FILE_NAME), b"fresh").unwrap();
        let stale_modified = fs::metadata(&stale).unwrap().modified().unwrap();
        let max_age = INSTALLER_STAGING_MAX_AGE;
        let now = stale_modified + max_age + Duration::from_millis(60);
        let handle = cleanup_stale_installer_staging_dirs_async(base.clone(), now, max_age)
            .expect("spawn async staging cleanup");
        let removed = handle.join().expect("join async staging cleanup");
        assert_eq!(removed, 1);
        assert!(
            !stale.exists(),
            "stale staging directory must be removed asynchronously"
        );
        assert!(fresh.exists(), "fresh staging directory must be preserved");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn missing_bundled_tun_components_report_actionable_relative_names() {
        let base = std::env::temp_dir().join(format!(
            "weir-tun-components-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        let bin = base.join("bin");
        fs::create_dir_all(&bin).unwrap();
        let exe = base.join("Weir.exe");
        fs::write(&exe, b"stub-ui").unwrap();
        fs::write(bin.join("weir-tun-service.exe"), b"stub-service").unwrap();
        assert_eq!(
            missing_bundled_tun_components_for(&exe),
            vec![
                "weir-tun-service-install.exe",
                "weir-tun-service-uninstall.exe"
            ]
        );
        let err =
            missing_tun_component_error("TUN_COMPONENT_MISSING", "weir-tun-service-install.exe");
        assert_eq!(err.code, "TUN_COMPONENT_MISSING");
        assert!(
            err.message.contains("bin/weir-tun-service-install.exe"),
            "{}",
            err.message
        );
        assert!(
            err.message
                .contains(weir_text!("杀毒软件隔离区", "antivirus quarantine")),
            "{}",
            err.message
        );
        assert!(
            err.message
                .contains(weir_text!("便携包", "portable package")),
            "{}",
            err.message
        );
        assert!(
            err.message.contains(weir_text!("安装版", "installer")),
            "{}",
            err.message
        );
        for name in [
            "weir-tun-service-install.exe",
            "weir-tun-service-uninstall.exe",
        ] {
            fs::write(bin.join(name), b"stub").unwrap();
        }
        assert!(missing_bundled_tun_components_for(&exe).is_empty());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn runtime_assets_include_geodata_and_provider_caches() {
        let root =
            std::env::temp_dir().join(format!("weir-tun-assets-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let paths = RuntimePaths::new(&root);
        fs::create_dir_all(paths.run.join("ruleset")).unwrap();
        fs::write(paths.run.join("GeoSite.dat"), b"geosite").unwrap();
        fs::write(paths.run.join("ruleset/reject.yaml"), b"payload: []").unwrap();
        let yaml = r#"{"rule-providers":{"reject":{"type":"http","behavior":"domain","url":"https://example.test/reject.txt","path":"./ruleset/reject.yaml"},"missing":{"type":"http","behavior":"domain","url":"https://example.test/m.txt","path":"./ruleset/missing.yaml"}}}"#;
        let assets = runtime_assets(
            &paths,
            yaml,
            r"C:\ProgramData\weir-tun-service\cores\weir-mihomo.exe",
        );
        let mut pairs: Vec<(String, String)> = assets
            .into_iter()
            .map(|a| (a.destination, a.source.replace('\\', "/")))
            .collect();
        pairs.sort();
        assert!(
            pairs
                .iter()
                .any(|(d, s)| d == "GeoSite.dat" && s.ends_with("/run/GeoSite.dat")),
            "{pairs:?}"
        );
        assert!(
            pairs.iter().any(|(d, s)| d == "ruleset/reject.yaml"
                && s.ends_with("/run/ruleset/reject.yaml")),
            "{pairs:?}"
        );
        assert!(!pairs.iter().any(|(d, _)| d == "ruleset/missing.yaml"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn runtime_bundle_carries_pathless_provider_caches_and_remote_urls() {
        let root = std::env::temp_dir().join(format!(
            "weir-tun-provider-cache-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        let paths = RuntimePaths::new(&root);
        let rule_url = "https://rules.example.test/ipcidr.yaml";
        let proxy_url = "https://providers.example.test/nodes.yaml";
        let rule_destination = "rules/af5d22f19e4ac8b370fa40f706122ebc";
        let proxy_destination = "proxies/2de00654d2aff990e01d915807f0a59c";
        fs::create_dir_all(paths.run.join("rules")).unwrap();
        fs::create_dir_all(paths.run.join("proxies")).unwrap();
        fs::write(
            paths.run.join(rule_destination),
            b"payload:\n  - 1.1.1.1/32\n",
        )
        .unwrap();
        fs::write(paths.run.join(proxy_destination), b"proxies: []\n").unwrap();
        let yaml = json!({
            "rule-providers": {
                "ipcidr": {
                    "type": "http",
                    "behavior": "ipcidr",
                    "url": rule_url
                }
            },
            "proxy-providers": {
                "nodes": {
                    "type": "http",
                    "url": proxy_url
                }
            }
        })
        .to_string();

        let bundle = runtime_bundle(
            &paths,
            &yaml,
            r"C:\ProgramData\weir-tun-service\cores\weir-mihomo.exe",
        );
        let mut pairs: Vec<(String, String)> = bundle
            .assets
            .iter()
            .map(|asset| (asset.destination.clone(), asset.source.replace('\\', "/")))
            .collect();
        pairs.sort();
        assert!(
            pairs.iter().any(|(destination, source)| {
                destination == rule_destination
                    && source.ends_with("/run/rules/af5d22f19e4ac8b370fa40f706122ebc")
            }),
            "{pairs:?}"
        );
        assert!(
            pairs.iter().any(|(destination, source)| {
                destination == proxy_destination
                    && source.ends_with("/run/proxies/2de00654d2aff990e01d915807f0a59c")
            }),
            "{pairs:?}"
        );
        assert!(
            bundle.remote_providers.iter().any(|provider| {
                provider.destination == rule_destination && provider.url == rule_url
            }),
            "{:?}",
            bundle.remote_providers
        );
        assert!(
            bundle.remote_providers.iter().any(|provider| {
                provider.destination == proxy_destination && provider.url == proxy_url
            }),
            "{:?}",
            bundle.remote_providers
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn yaml_rule_provider_cache_is_staged_and_remote_url_is_declared() {
        let root = std::env::temp_dir().join(format!(
            "weir-tun-yaml-provider-cache-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        let paths = RuntimePaths::new(&root);
        let rule_url = "https://rules.example.test/ipcidr.yaml";
        let proxy_url = "https://providers.example.test/nodes.yaml";
        let explicit_destination = "ruleset/reject.yaml";
        let rule_destination = format!("rules/{}", md5_hex(rule_url.as_bytes()));
        let proxy_destination = format!("proxies/{}", md5_hex(proxy_url.as_bytes()));
        fs::create_dir_all(paths.run.join("ruleset")).unwrap();
        fs::create_dir_all(paths.run.join("rules")).unwrap();
        fs::create_dir_all(paths.run.join("proxies")).unwrap();
        fs::write(paths.run.join(explicit_destination), b"payload: []\n").unwrap();
        fs::write(
            paths.run.join(&rule_destination),
            b"payload:\n  - 1.1.1.1/32\n",
        )
        .unwrap();
        fs::write(paths.run.join(&proxy_destination), b"proxies: []\n").unwrap();
        let yaml = format!(
            "rule-providers:\n  reject:\n    type: http\n    behavior: domain\n    url: https://rules.example.test/reject.yaml\n    path: ./ruleset/reject.yaml\n  ipcidr:\n    type: http\n    behavior: ipcidr\n    url: {rule_url}\nproxy-providers:\n  nodes:\n    type: http\n    url: {proxy_url}\n"
        );
        let bundle = runtime_bundle(
            &paths,
            &yaml,
            r"C:\ProgramData\weir-tun-service\cores\weir-mihomo.exe",
        );
        let destinations: Vec<&str> = bundle
            .assets
            .iter()
            .map(|asset| asset.destination.as_str())
            .collect();
        assert!(
            destinations.contains(&explicit_destination),
            "{destinations:?}"
        );
        assert!(
            destinations.contains(&rule_destination.as_str()),
            "{destinations:?}"
        );
        assert!(
            destinations.contains(&proxy_destination.as_str()),
            "{destinations:?}"
        );
        assert!(
            bundle.remote_providers.iter().any(|provider| {
                provider.destination == explicit_destination
                    && provider.url == "https://rules.example.test/reject.yaml"
            }),
            "{:?}",
            bundle.remote_providers
        );
        assert!(
            bundle.remote_providers.iter().any(
                |provider| provider.destination == rule_destination && provider.url == rule_url
            ),
            "{:?}",
            bundle.remote_providers
        );
        assert!(
            bundle.remote_providers.iter().any(|provider| {
                provider.destination == proxy_destination && provider.url == proxy_url
            }),
            "{:?}",
            bundle.remote_providers
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn yaml_provider_url_change_invalidates_old_cache_and_hits_new_key() {
        let root = std::env::temp_dir().join(format!(
            "weir-tun-yaml-provider-invalidate-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        let paths = RuntimePaths::new(&root);
        let old_url = "https://rules.example.test/old.yaml";
        let new_url = "https://rules.example.test/new.yaml";
        let old_destination = format!("rules/{}", md5_hex(old_url.as_bytes()));
        let new_destination = format!("rules/{}", md5_hex(new_url.as_bytes()));
        fs::create_dir_all(paths.run.join("rules")).unwrap();
        fs::write(paths.run.join(&old_destination), b"payload: [old]\n").unwrap();
        fs::write(paths.run.join(&new_destination), b"payload: [new]\n").unwrap();
        let old_yaml = format!(
            "rule-providers:\n  ipcidr:\n    type: http\n    behavior: ipcidr\n    url: {old_url}\n"
        );
        let new_yaml = format!(
            "rule-providers:\n  ipcidr:\n    type: http\n    behavior: ipcidr\n    url: {new_url}\n"
        );
        let old_bundle = runtime_bundle(
            &paths,
            &old_yaml,
            r"C:\ProgramData\weir-tun-service\cores\weir-mihomo.exe",
        );
        assert!(
            old_bundle.remote_providers.iter().any(|provider| {
                provider.destination == old_destination && provider.url == old_url
            }),
            "{:?}",
            old_bundle.remote_providers
        );
        let new_bundle = runtime_bundle(
            &paths,
            &new_yaml,
            r"C:\ProgramData\weir-tun-service\cores\weir-mihomo.exe",
        );
        let destinations: Vec<&str> = new_bundle
            .assets
            .iter()
            .map(|asset| asset.destination.as_str())
            .collect();
        assert!(
            !destinations.contains(&old_destination.as_str()),
            "old pathless cache must not be staged after URL change: {destinations:?}"
        );
        assert!(
            destinations.contains(&new_destination.as_str()),
            "{destinations:?}"
        );
        assert!(
            new_bundle.remote_providers.iter().any(|provider| {
                provider.destination == new_destination && provider.url == new_url
            }),
            "{:?}",
            new_bundle.remote_providers
        );
        let explicit_old = "rule-providers:\n  reject:\n    type: http\n    url: https://rules.example.test/a.yaml\n    path: ./ruleset/reject.yaml\n";
        let explicit_new = "rule-providers:\n  reject:\n    type: http\n    url: https://rules.example.test/b.yaml\n    path: ./ruleset/reject.yaml\n";
        let explicit_old_bundle = runtime_bundle(
            &paths,
            explicit_old,
            r"C:\ProgramData\weir-tun-service\cores\weir-mihomo.exe",
        );
        let explicit_new_bundle = runtime_bundle(
            &paths,
            explicit_new,
            r"C:\ProgramData\weir-tun-service\cores\weir-mihomo.exe",
        );
        let old_remote = explicit_old_bundle
            .remote_providers
            .iter()
            .find(|provider| provider.destination == "ruleset/reject.yaml")
            .expect("explicit YAML provider must be declared");
        let new_remote = explicit_new_bundle
            .remote_providers
            .iter()
            .find(|provider| provider.destination == "ruleset/reject.yaml")
            .expect("updated explicit YAML provider must be declared");
        assert_ne!(old_remote.url, new_remote.url);
        assert_eq!(old_remote.url, "https://rules.example.test/a.yaml");
        assert_eq!(new_remote.url, "https://rules.example.test/b.yaml");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn runtime_assets_carry_asn_mmdb_and_legacy_geolite_alias() {
        let root = std::env::temp_dir().join(format!(
            "weir-tun-asn-asset-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        let paths = RuntimePaths::new(&root);
        fs::create_dir_all(&paths.run).unwrap();
        fs::write(paths.run.join("ASN.mmdb"), b"asn").unwrap();
        fs::write(paths.run.join("GeoLite2-ASN.mmdb"), b"legacy-asn").unwrap();

        let assets = runtime_assets(
            &paths,
            "{}",
            r"C:\ProgramData\weir-tun-service\cores\weir-mihomo.exe",
        );
        let mut pairs: Vec<(String, String)> = assets
            .into_iter()
            .map(|asset| (asset.destination, asset.source.replace('\\', "/")))
            .collect();
        pairs.sort();
        assert!(
            pairs.iter().any(|(destination, source)| {
                destination == "ASN.mmdb" && source.ends_with("/run/ASN.mmdb")
            }),
            "{pairs:?}"
        );
        assert!(
            pairs.iter().any(|(destination, source)| {
                destination == "GeoLite2-ASN.mmdb" && source.ends_with("/run/GeoLite2-ASN.mmdb")
            }),
            "{pairs:?}"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn decode_chunked_rejects_overflow_and_truncation() {
        let overflow = format!("{:x}\r\nxx\r\n", usize::MAX);
        assert!(decode_chunked(overflow.as_bytes()).is_none());
        assert!(decode_chunked(b"5\r\nhello").is_none());
        let ok = decode_chunked(b"2\r\nhi\r\n0\r\n\r\n").expect("valid chunks");
        assert_eq!(ok, b"hi");
    }

    #[test]
    fn build_anchors_require_exact_sha256() {
        let path = std::env::temp_dir().join(format!(
            "weir-tun-anchor-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::write(&path, b"anchor-content").unwrap();
        let actual = sha256_file(&path).unwrap();
        assert!(verify_build_anchor(&path, Some(&actual), None, "test").is_ok());
        assert!(verify_build_anchor(&path, Some(&"0".repeat(64)), None, "test").is_err());
        assert!(verify_build_anchor(&path, Some("not-hex"), None, "test").is_err());
        assert!(verify_build_anchor(&path, None, None, "test").is_ok());
        let _ = fs::remove_file(&path);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn locked_executable_hashes_same_handle_and_blocks_replacement() {
        let path = std::env::temp_dir().join(format!(
            "weir-tun-locked-anchor-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::write(&path, b"locked-installer-content").unwrap();
        let actual = sha256_file(&path).unwrap();
        let mut locked = LockedExecutable::open(&path, "TUN installer")
            .expect("locked handle must open an ordinary file");
        verify_locked_anchor(&mut locked, Some(&actual), None, "test")
            .expect("same locked handle must verify the build anchor");

        let write_blocked = fs::OpenOptions::new().write(true).open(&path).is_err();
        let moved = path.with_extension("renamed");
        let rename_blocked = fs::rename(&path, &moved).is_err();
        let delete_blocked = fs::remove_file(&path).is_err();
        assert!(write_blocked, "locked executable must reject write sharing");
        assert!(
            rename_blocked,
            "locked executable must reject rename/delete"
        );
        assert!(delete_blocked, "locked executable must reject deletion");

        drop(locked);
        assert!(
            fs::remove_file(&path).is_ok(),
            "dropping the guard must release the executable lock"
        );
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn locked_executable_rejects_tampered_target_before_elevation() {
        let path = std::env::temp_dir().join(format!(
            "weir-tun-tampered-anchor-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::write(&path, b"tampered-installer-content").unwrap();
        let mismatch =
            verify_locked_executable(&path, Some(&"0".repeat(64)), None, "TUN installer")
                .expect_err("tampered target must not pass the build anchor");
        assert_eq!(mismatch.code, "TUN_ANCHOR_MISMATCH");
        let malformed = verify_locked_executable(&path, Some("not-hex"), None, "TUN installer")
            .expect_err("malformed anchor must abort before elevation");
        assert_eq!(malformed.code, "TUN_ANCHOR_INVALID");
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn acl_error_classification_distinguishes_unsupported_and_permission_failures() {
        assert_eq!(classify_acl_error(1), ProtectPrivateOutcome::Unsupported);
        assert_eq!(classify_acl_error(50), ProtectPrivateOutcome::Unsupported);
        assert_eq!(classify_acl_error(5), ProtectPrivateOutcome::Failed(5));
    }

    #[cfg(target_os = "windows")]
    mod pipe_tests {
        use super::*;
        use std::sync::mpsc::{Sender, channel};
        use std::thread::{self, JoinHandle};

        type RawHandle = *mut c_void;
        type RawBool = i32;

        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn CreateNamedPipeW(
                name: *const u16,
                open_mode: u32,
                pipe_mode: u32,
                max_instances: u32,
                out_size: u32,
                in_size: u32,
                default_timeout: u32,
                attributes: *mut c_void,
            ) -> RawHandle;
            fn ConnectNamedPipe(pipe: RawHandle, overlapped: *mut c_void) -> RawBool;
            fn DisconnectNamedPipe(pipe: RawHandle) -> RawBool;
            fn CreateFileW(
                name: *const u16,
                access: u32,
                share: u32,
                attributes: *mut c_void,
                disposition: u32,
                flags: u32,
                template: RawHandle,
            ) -> RawHandle;
            fn WaitNamedPipeW(name: *const u16, timeout: u32) -> RawBool;
            fn CloseHandle(handle: RawHandle) -> RawBool;
            fn GetLastError() -> u32;
        }

        const INVALID_HANDLE_VALUE: RawHandle = !0usize as RawHandle;
        const FILE_FLAG_OVERLAPPED: u32 = 0x4000_0000;

        fn named_pipe_name(tag: &str) -> String {
            let stamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|value| value.as_nanos())
                .unwrap_or(0);
            format!(
                r"\\.\pipe\weir-tun-pipe-test-{tag}-{}-{stamp}",
                std::process::id()
            )
        }

        fn start_server(name: &str) -> Option<(Sender<()>, JoinHandle<()>)> {
            let wide_name: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
            let server = unsafe {
                CreateNamedPipeW(
                    wide_name.as_ptr(),
                    0x0000_0003, // PIPE_ACCESS_DUPLEX
                    0x0000_0000, // byte mode, blocking
                    1,
                    4096,
                    4096,
                    0,
                    std::ptr::null_mut(),
                )
            };
            if server == INVALID_HANDLE_VALUE {
                return None;
            }
            let (stop_tx, stop_rx) = channel::<()>();
            let server_addr = server as usize;
            let join = thread::spawn(move || {
                let server = server_addr as RawHandle;
                let _ = unsafe { ConnectNamedPipe(server, std::ptr::null_mut()) };
                let _ = stop_rx.recv_timeout(Duration::from_secs(5));
                unsafe {
                    DisconnectNamedPipe(server);
                    CloseHandle(server);
                }
            });
            Some((stop_tx, join))
        }

        fn open_client(name: &str) -> Result<RawHandle, String> {
            let wide_name: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
            for _ in 0..100 {
                let handle = unsafe {
                    CreateFileW(
                        wide_name.as_ptr(),
                        0xC000_0000,
                        0,
                        std::ptr::null_mut(),
                        3,
                        FILE_FLAG_OVERLAPPED,
                        std::ptr::null_mut(),
                    )
                };
                if handle != INVALID_HANDLE_VALUE {
                    return Ok(handle);
                }
                let error = unsafe { GetLastError() };
                if error == 231 {
                    unsafe {
                        WaitNamedPipeW(wide_name.as_ptr(), 100);
                    }
                } else {
                    thread::sleep(Duration::from_millis(10));
                }
            }
            Err("could not connect to the test named pipe".to_string())
        }

        #[test]
        fn pipe_write_timeout_cancels_pending_io_and_releases_handle() -> Result<(), String> {
            let name = named_pipe_name("timeout");
            let (stop_tx, server) = start_server(&name)
                .ok_or_else(|| "could not create the test named pipe".to_string())?;
            let client = open_client(&name)?;
            let payload = vec![0x5au8; 1024 * 1024];
            let started = Instant::now();
            let result = write_pipe_with_deadline(
                client,
                &payload,
                Instant::now() + Duration::from_millis(120),
            );
            assert!(result.is_err(), "blocked pipe write must time out");
            assert!(
                started.elapsed() < Duration::from_secs(3),
                "canceled pipe write must return promptly"
            );
            unsafe {
                CloseHandle(client);
            }
            let _ = stop_tx.send(());
            let _ = server.join();
            Ok(())
        }

        #[test]
        fn untrusted_pipe_peer_early_return_closes_handles() -> Result<(), String> {
            let probe_untrusted = || -> Result<(), String> {
                let name = named_pipe_name("untrusted");
                let (stop_tx, server) = start_server(&name)
                    .ok_or_else(|| "could not create the test named pipe".to_string())?;
                thread::sleep(Duration::from_millis(20));
                let error = http_pipe_call_on_pipe(
                    &name,
                    "GET",
                    "/magic",
                    &[],
                    None,
                    Duration::from_millis(500),
                )
                .expect_err("test pipe peer must be untrusted");
                assert_eq!(error.code, "TUN_SERVICE_UNTRUSTED");
                let _ = stop_tx.send(());
                let _ = server.join();
                Ok(())
            };
            probe_untrusted()?;
            let before_total = TOTAL_PIPE_CLIENTS.load(std::sync::atomic::Ordering::SeqCst);
            for _ in 0..8 {
                probe_untrusted()?;
                assert_eq!(
                    OPEN_PIPE_CLIENTS.load(std::sync::atomic::Ordering::SeqCst),
                    0,
                    "untrusted early return leaked a pipe client handle"
                );
            }
            assert_eq!(
                TOTAL_PIPE_CLIENTS.load(std::sync::atomic::Ordering::SeqCst) - before_total,
                8,
                "each probe must construct a counted pipe guard"
            );
            Ok(())
        }
    }
}
