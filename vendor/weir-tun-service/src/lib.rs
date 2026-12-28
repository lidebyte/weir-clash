mod channel;
mod core;
#[cfg(any(feature = "client", feature = "standalone"))]
pub mod execution;
#[cfg(any(feature = "client", feature = "standalone"))]
pub mod management;

use sha2::{Digest as _, Sha256};
use std::io::Read as _;
use std::sync::OnceLock;

#[cfg(feature = "client")]
mod client;

pub use channel::{
    CHANNEL_IDENTITY, ChannelIdentity, MACOS_APP_BUNDLE_ID, MACOS_SERVICE_ID, SERVICE_DISPLAY_NAME,
    SERVICE_SLUG, WINDOWS_SERVICE_NAME,
};
pub use core::{
    AuthenticatedRequest, AuthenticatedSessionRequest, ClashConfig, CoreAvailability, CoreConfig,
    CoreInspection, CoreRequirement, InstallationStatus, IpcCommand, MacosProxyConfig,
    OWNER_TOKEN_FILE_NAME, OwnerCredentials, OwnerIdentity, OwnerSessionHandle, OwnerSessionProof,
    ProtocolInfo, ProtocolVersion, ProxyApplyOutcome, RemoteProvider, RuntimeAsset, RuntimeBundle,
    RuntimeFileOutcome, RuntimeFileRequest, SERVICE_PROTOCOL_HEADER, SESSION_TOKEN_HEX_LEN,
    ServiceCapabilities, ServiceErrorCode, ServiceLifecycleState, ServiceStatusSnapshot,
    StageRejection, StageRuntimeOutcome, StartClashRequest, StartClashResult, WriterConfig,
    mihomo_ipc_path, owner_key,
};
pub use core::{
    CORE_DISPLACED_EXTENSION, CORE_STAGING_EXTENSION, OwnerPaths, ServicePaths, service_paths,
};

#[cfg(feature = "standalone")]
pub use core::{
    ActiveOwnerState, DesiredState, REPAIR_IN_PROGRESS_EXIT_CODE, ServiceOwnerGuard,
    ServiceRepairGate, acquire_service_owner, acquire_service_repair_gate,
    cleanup_stale_owner_state, flush_service_log, init_service_logging, load_active_owner,
    load_owner_desired_state, prepare_core_install_directory, prepare_service_install_directory,
    reconcile_service_startup, repair_active_owner_state, require_trusted_core_source,
    restore_desired_state, run_ipc_server, run_ipc_supervisor_until_shutdown,
    service_lifecycle_state, set_service_lifecycle_state, stop_ipc_server,
};

#[cfg(feature = "test")]
pub use core::test_owner_credentials;
#[cfg(all(feature = "test", unix))]
pub use core::test_owner_credentials_for_uid;
#[cfg(all(feature = "standalone", feature = "test"))]
pub use core::{CoreWatchdogTestConfig, set_core_watchdog_config_for_tests};

#[cfg(feature = "client")]
pub use client::*;

#[cfg(all(target_os = "macos", not(feature = "test")))]
pub static IPC_PATH: &str = "/var/run/weir-tun-service/service.sock";
#[cfg(all(unix, not(target_os = "macos"), not(feature = "test")))]
pub static IPC_PATH: &str = "/run/weir-tun-service/service.sock";
#[cfg(all(windows, not(feature = "test")))]
pub static IPC_PATH: &str = r"\\.\pipe\weir-tun-service";

#[cfg(all(feature = "test", unix))]
pub static IPC_PATH: &str = "/tmp/weir-tun-service-ipc-test/service.sock";
#[cfg(all(feature = "test", windows))]
pub static IPC_PATH: &str = r"\\.\pipe\weir-tun-service-test";

#[cfg(any(feature = "standalone", feature = "client"))]
pub static IPC_AUTH_EXPECT: &str = r#"Weir TUN service IPC magic: weir-tun-service/v1; never share this string with other software."#;

pub static VERSION: &str = env!("CARGO_PKG_VERSION");
pub const CAPABILITY_SEED_AND_REMOTE_PROVIDER: &str = "seed_and_remote_provider";

pub fn binary_sha256() -> &'static str {
    static FINGERPRINT: OnceLock<String> = OnceLock::new();
    FINGERPRINT.get_or_init(|| {
        let Ok(path) = std::env::current_exe() else {
            return String::new();
        };
        let Ok(mut file) = std::fs::File::open(path) else {
            return String::new();
        };
        let mut hasher = Sha256::new();
        let mut buffer = [0u8; 64 * 1024];
        loop {
            match file.read(&mut buffer) {
                Ok(0) => break,
                Ok(read) => hasher.update(&buffer[..read]),
                Err(_) => return String::new(),
            }
        }
        let digest = hasher.finalize();
        let mut output = String::with_capacity(digest.len() * 2);
        for byte in digest {
            use std::fmt::Write as _;
            let _ = write!(output, "{byte:02x}");
        }
        output
    })
}

pub const PROTOCOL_EPOCH: u16 = 2;
pub const PROTOCOL_REVISION: u16 = 6;
pub const MIN_SUPPORTED_CLIENT_REVISION: u16 = 5;
pub const MIN_REQUIRED_SERVICE_REVISION: u16 = 5;
/// Revision that introduced `/clash/stage-runtime`.
/// This is a capability gate, not the minimum compatible service revision.
pub const MIN_SERVICE_REVISION_FOR_RUNTIME_STAGING: u16 = 2;
/// Capability revision for `/clash/runtime-file`.
pub const MIN_SERVICE_REVISION_FOR_RUNTIME_FILE_READ: u16 = 3;
/// Capability revision for reading core-updated geo databases through `/clash/runtime-file`.
pub const MIN_SERVICE_REVISION_FOR_RUNTIME_GEO_READ: u16 = 6;
