use std::net::{SocketAddr, TcpStream};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use serde_json::json;
use weir_contract::{
    CORE_EXE_NAME, ControlInfo, RpcResponse, RuntimePaths, SupervisorSnapshot, instance,
    read_control_info, resolve_bin_tool, resolve_home, rpc_call_from,
};

pub const BRIDGE_INTERVAL: Duration = Duration::from_millis(200);
const FAST_COMMAND_QUEUE: usize = 64;
const SLOW_COMMAND_QUEUE: usize = 16;
const SNAPSHOT_FAILURE_LIMIT: u32 = 4;
const SLOW_FAILURE_LIMIT: u32 = 8;
const HIDDEN_WATCHDOG_INTERVAL: Duration = Duration::from_secs(2);
const RESPAWN_BACKOFF: Duration = Duration::from_secs(2);
const RESPAWN_BACKOFF_MAX: Duration = Duration::from_secs(30);
const UI_TOKEN_ENV: &str = "WEIR_UI_TOKEN";
const UI_TOKEN_FILE: &str = "ui.token";
const CONTROL_VERIFY_ERROR_PREFIX: &str = "control endpoint verification failed";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TransportFailure {
    Slow,
    Dead,
}

fn valid_hex64(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn random_ui_token() -> Result<String, String> {
    let mut bytes = [0_u8; 32];
    #[cfg(target_os = "windows")]
    {
        #[link(name = "bcrypt")]
        unsafe extern "system" {
            fn BCryptGenRandom(
                algorithm: *mut std::ffi::c_void,
                buffer: *mut u8,
                len: u32,
                flags: u32,
            ) -> i32;
        }
        let status = unsafe {
            BCryptGenRandom(
                std::ptr::null_mut(),
                bytes.as_mut_ptr(),
                bytes.len() as u32,
                2,
            )
        };
        if status != 0 {
            return Err(format!("BCryptGenRandom failed with status {status}"));
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        return Err("no operating-system CSPRNG is available for the UI token".to_string());
    }
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn env_ui_token() -> Option<String> {
    std::env::var(UI_TOKEN_ENV)
        .ok()
        .map(|value| value.trim().to_ascii_lowercase())
        .filter(|value| valid_hex64(value))
}

fn file_ui_token(paths: &RuntimePaths) -> Option<String> {
    std::fs::read_to_string(paths.run.join(UI_TOKEN_FILE))
        .ok()
        .map(|value| value.trim().to_ascii_lowercase())
        .filter(|value| valid_hex64(value))
}

fn initial_ui_token(paths: &RuntimePaths) -> Result<String, String> {
    if let Some(token) = env_ui_token().or_else(|| file_ui_token(paths)) {
        Ok(token)
    } else {
        random_ui_token()
    }
}

fn reload_ui_token(paths: &RuntimePaths, current: &mut String) -> bool {
    let candidate = file_ui_token(paths).or_else(env_ui_token);
    if let Some(candidate) = candidate
        && candidate != *current
    {
        *current = candidate;
        return true;
    }
    false
}

fn classify_transport_failure(err: &str, port: u16) -> TransportFailure {
    let lower = err.to_ascii_lowercase();
    if lower.contains("timed out")
        || lower.contains("timeout")
        || lower.contains("would block")
        || lower.contains("wouldblock")
        || lower.contains("10060")
    {
        return TransportFailure::Slow;
    }
    // Explicit refusal is conclusive; probing afterwards can race with
    // ephemeral port reuse and misclassify a dead endpoint as slow.
    if lower.contains("connection refused")
        || lower.contains("actively refused")
        || lower.contains("10061")
    {
        return TransportFailure::Dead;
    }
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    if TcpStream::connect_timeout(&addr, Duration::from_millis(120)).is_ok() {
        return TransportFailure::Slow;
    }
    TransportFailure::Dead
}

fn control_port_accepts(port: u16) -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    TcpStream::connect_timeout(&addr, Duration::from_millis(120)).is_ok()
}

pub(crate) fn version_mismatch_notice(
    ui_version: &str,
    disk_version: Option<&str>,
    supervisor_version: Option<&str>,
) -> String {
    format!(
        weir_contract::weir_text!(
            "程序目录版本不一致（Weir.exe v{} / bin\\weir.exe v{} / 后台核心 v{}）：请下载最新安装包覆盖安装一次以修复；不兼容操作已快速结束",
            "Program directory version mismatch (Weir.exe v{} / bin\\weir.exe v{} / supervisor v{}): reinstall the latest package over this folder once to repair. Incompatible operations fail fast."
        ),
        ui_version,
        disk_version.unwrap_or("?"),
        supervisor_version.unwrap_or("?")
    )
}

/// Canonical path of the supervisor binary expected to own the control port.
fn expected_control_exe() -> Option<String> {
    resolve_bin_tool(CORE_EXE_NAME).map(|path| {
        std::fs::canonicalize(&path)
            .unwrap_or(path)
            .to_string_lossy()
            .to_string()
    })
}

fn control_info_is_trusted(info: &ControlInfo, expected_exe: Option<&str>) -> bool {
    instance::verify_control_endpoint(info, expected_exe).is_ok()
}

/// Port from a verified control record; an unrelated listener on a stale or
/// fixed port is never treated as a live supervisor.
fn trusted_control_port(paths: &RuntimePaths, expected_exe: Option<&str>) -> Option<u16> {
    let info = read_control_info(&paths.control_file)?;
    (info.port != 0 && control_info_is_trusted(&info, expected_exe)).then_some(info.port)
}

#[allow(clippy::too_many_arguments)]
fn call_ui(
    info: &ControlInfo,
    ui_token: &mut String,
    paths: &RuntimePaths,
    expected_exe: Option<&str>,
    seq: u64,
    op: &str,
    params: serde_json::Value,
    timeout: Duration,
) -> Result<RpcResponse, String> {
    let verify = || {
        instance::verify_control_endpoint(info, expected_exe)
            .map_err(|err| format!("{CONTROL_VERIFY_ERROR_PREFIX}: {err}"))
    };
    verify()?;
    let first = rpc_call_from(info.port, ui_token, seq, op, params.clone(), timeout, "ui");
    if let Ok(response) = &first
        && !response.ok
        && response
            .error
            .as_ref()
            .is_some_and(|error| error.code == "UNAUTHORIZED")
        && reload_ui_token(paths, ui_token)
    {
        verify()?;
        return rpc_call_from(info.port, ui_token, seq, op, params, timeout, "ui");
    }
    first
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LossRecovery {
    Wait,
    WaitBackoff,
    RespawnNow,
    QuitNow,
}

/// Distinguishes an intentional full quit (pipe signal or marker) from an
/// unexpected L1 loss that the shell should heal by respawning the supervisor.
fn loss_recovery_action(
    exit_requested: bool,
    quit_marker: bool,
    failures: u32,
    cooldown_ready: bool,
) -> LossRecovery {
    if exit_requested || quit_marker {
        LossRecovery::QuitNow
    } else if failures < SNAPSHOT_FAILURE_LIMIT {
        LossRecovery::Wait
    } else if cooldown_ready {
        LossRecovery::RespawnNow
    } else {
        LossRecovery::WaitBackoff
    }
}

fn quit_marker_present(paths: &RuntimePaths) -> bool {
    paths.run.join(weir_contract::SHELL_QUIT_MARKER).is_file()
}

fn shell_quit_pending(paths: &RuntimePaths) -> bool {
    crate::runtime::shell_exit_requested() || quit_marker_present(paths)
}

fn handle_shell_quit(paths: &RuntimePaths) -> bool {
    if !shell_quit_pending(paths) {
        return false;
    }
    if quit_marker_present(paths) && !crate::runtime::shell_exit_requested() {
        // The /quit pipe may have been missed (UI busy/not ready); the marker
        // still closes the shell and suppresses supervisor auto-respawn.
        crate::runtime::schedule_shell_exit();
    }
    tracing::info!(
        target: "weir::bridge",
        "intentional shell quit detected; stopping supervisor auto-respawn"
    );
    true
}

fn read_fresh_control_with_verifier(
    paths: &RuntimePaths,
    rejected: Option<&(u16, String)>,
    verify: impl Fn(&ControlInfo) -> bool,
) -> Option<ControlInfo> {
    let info = read_control_info(&paths.control_file)?;
    if rejected.is_some_and(|(port, token)| *port == info.port && *token == info.token) {
        return None;
    }
    if !verify(&info) {
        tracing::debug!(
            target: "weir::bridge",
            port = info.port,
            "control endpoint failed owner verification; refusing to send credentials"
        );
        return None;
    }
    Some(info)
}

fn read_fresh_control(
    paths: &RuntimePaths,
    rejected: Option<&(u16, String)>,
    expected_exe: Option<&str>,
) -> Option<ControlInfo> {
    read_fresh_control_with_verifier(paths, rejected, |info| {
        control_info_is_trusted(info, expected_exe)
    })
}

#[derive(Clone, Debug)]
pub enum BridgeCommand {
    RevalidateConfig,
    SetDataNeeds {
        proxies: bool,
        connections: bool,
    },
    SetPreferredMixedPort {
        port: Option<u16>,
        request_seq: u64,
    },
    SetMode {
        mode: String,
        request_seq: u64,
    },
    SetSystemProxy {
        enabled: bool,
        request_seq: u64,
    },
    SetCoreEnabled {
        enabled: bool,
        request_seq: u64,
    },
    SelectProxy {
        group: String,
        name: String,
        request_seq: u64,
    },
    TestDelays {
        names: Vec<String>,
        request_seq: u64,
    },
    CloseConnection(String),
    SetTunEnabled {
        enabled: bool,
        request_seq: u64,
    },
    InstallTunService {
        request_seq: u64,
    },
    UninstallTunService {
        request_seq: u64,
    },
    UpdateTunService {
        request_seq: u64,
    },
    ClearPausedTakeover,
    SubscriptionAdd {
        url: String,
        name: Option<String>,
        request_seq: u64,
    },
    SubscriptionImportYaml {
        name: String,
        yaml: String,
        request_seq: u64,
    },
    LocalNodesImport {
        text: String,
        request_seq: u64,
    },
    SubscriptionSelect {
        id: String,
        request_seq: u64,
    },
    SubscriptionRefresh {
        id: String,
        request_seq: u64,
    },
    SubscriptionDelete {
        id: String,
        request_seq: u64,
    },
    SubscriptionSetSchedule {
        id: String,
        hours: u16,
        request_seq: u64,
    },
    SubscriptionEdit {
        id: String,
        remark: Option<String>,
        url: Option<String>,
        request_seq: u64,
    },
    SetAppWhitelist {
        enabled: bool,
        target_group: String,
        apps: Vec<(String, String)>,
        request_seq: u64,
    },
    NodeDetail {
        name: String,
        group: String,
    },
    UwpList,
    UwpExempt {
        target: Option<String>,
        all: bool,
        exempt: bool,
    },
    UwpClear,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BridgeLane {
    Fast,
    Slow,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ActionCategory {
    Tun,
    Core,
    Mode,
    SystemProxy,
    NodeSelection,
    LatencyTest,
    Subscription,
    Whitelist,
    Port,
    Config,
    NodeDetail,
    Uwp,
    Connection,
    General,
}

impl ActionCategory {
    pub(crate) fn title(self) -> &'static str {
        match self {
            Self::Tun => weir_contract::weir_text!("TUN 操作失败", "TUN operation failed"),
            Self::Core => weir_contract::weir_text!("核心操作失败", "Core operation failed"),
            Self::Mode => weir_contract::weir_text!("模式切换失败", "Mode switch failed"),
            Self::SystemProxy => {
                weir_contract::weir_text!("系统代理切换失败", "System proxy switch failed")
            }
            Self::NodeSelection => weir_contract::weir_text!("节点切换失败", "Node switch failed"),
            Self::LatencyTest => weir_contract::weir_text!("测速失败", "Speed test failed"),
            Self::Subscription => {
                weir_contract::weir_text!("订阅操作失败", "Subscription operation failed")
            }
            Self::Whitelist => {
                weir_contract::weir_text!("白名单操作失败", "App whitelist operation failed")
            }
            Self::Port => {
                weir_contract::weir_text!("本地端口设置失败", "Local port setting failed")
            }
            Self::Config => {
                weir_contract::weir_text!("配置校验失败", "Configuration check failed")
            }
            Self::NodeDetail => {
                weir_contract::weir_text!("节点详情加载失败", "Node details failed")
            }
            Self::Uwp => weir_contract::weir_text!("UWP 操作失败", "UWP operation failed"),
            Self::Connection => {
                weir_contract::weir_text!("关闭连接失败", "Connection close failed")
            }
            Self::General => weir_contract::weir_text!("操作失败", "Operation failed"),
        }
    }

    pub(crate) fn default_code(self) -> &'static str {
        match self {
            Self::Tun => "TUN_ACTION_FAILED",
            Self::Core => "CORE_ACTION_FAILED",
            Self::Mode => "MODE_SWITCH_FAILED",
            Self::SystemProxy => "SYSTEM_PROXY_SWITCH_FAILED",
            Self::NodeSelection => "NODE_SWITCH_FAILED",
            Self::LatencyTest => "DELAY_TEST_FAILED",
            Self::Subscription => "SUBSCRIPTION_ACTION_FAILED",
            Self::Whitelist => "WHITELIST_ACTION_FAILED",
            Self::Port => "PORT_APPLY_FAILED",
            Self::Config => "CONFIG_ACTION_FAILED",
            Self::NodeDetail => "NODE_DETAIL_FAILED",
            Self::Uwp => "UWP_ACTION_FAILED",
            Self::Connection => "CONNECTION_CLOSE_FAILED",
            Self::General => "ACTION_FAILED",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BridgeTransportError {
    TunTimeout,
    Unreachable,
}

impl BridgeTransportError {
    pub(crate) fn code(self) -> &'static str {
        match self {
            Self::TunTimeout => "TUN_START_FAILED",
            Self::Unreachable => "BRIDGE_TRANSPORT_FAILED",
        }
    }

    pub(crate) fn message(self) -> &'static str {
        match self {
            Self::TunTimeout => weir_contract::weir_text!(
                "操作超时：请稍后在界面确认虚拟网卡状态",
                "Operation timed out. Check the virtual adapter status in the app later."
            ),
            Self::Unreachable => weir_contract::weir_text!(
                "与后台核心通信失败，请重试",
                "Could not reach the background core. Please retry."
            ),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BridgeReceipt {
    None,
    Data,
    Action,
    Port,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BridgeCommandSpec {
    pub(crate) op: &'static str,
    pub(crate) report_op: &'static str,
    pub(crate) lane: BridgeLane,
    pub(crate) timeout_ms: u64,
    pub(crate) mutating: bool,
    pub(crate) receipt: BridgeReceipt,
    pub(crate) category: ActionCategory,
    pub(crate) transport_error: BridgeTransportError,
}

#[allow(clippy::too_many_arguments)]
const fn command_spec(
    op: &'static str,
    report_op: &'static str,
    lane: BridgeLane,
    timeout_ms: u64,
    mutating: bool,
    receipt: BridgeReceipt,
    category: ActionCategory,
    transport_error: BridgeTransportError,
) -> BridgeCommandSpec {
    BridgeCommandSpec {
        op,
        report_op,
        lane,
        timeout_ms,
        mutating,
        receipt,
        category,
        transport_error,
    }
}

impl BridgeCommand {
    pub(crate) fn spec(&self) -> BridgeCommandSpec {
        use ActionCategory::*;
        use BridgeLane::{Fast, Slow};
        use BridgeReceipt::{Action, Data, None as NoReceipt};
        use BridgeTransportError::{TunTimeout, Unreachable};
        match self {
            Self::RevalidateConfig => command_spec(
                "revalidate_config",
                "revalidate_config",
                Slow,
                6_000,
                false,
                NoReceipt,
                Config,
                Unreachable,
            ),
            Self::SetDataNeeds { .. } => command_spec(
                "set_data_needs",
                "set_data_needs",
                Fast,
                0,
                false,
                NoReceipt,
                General,
                Unreachable,
            ),
            Self::SetPreferredMixedPort { .. } => command_spec(
                "set_preferred_mixed_port",
                "set_preferred_mixed_port",
                Fast,
                30_000,
                true,
                BridgeReceipt::Port,
                ActionCategory::Port,
                Unreachable,
            ),
            Self::SetMode { .. } => command_spec(
                "set_mode",
                "set_mode",
                Fast,
                4_000,
                true,
                Action,
                Mode,
                Unreachable,
            ),
            Self::SetSystemProxy { .. } => command_spec(
                "set_system_proxy",
                "set_system_proxy",
                Fast,
                10_000,
                true,
                Action,
                SystemProxy,
                Unreachable,
            ),
            Self::SetCoreEnabled { .. } => command_spec(
                "set_core_enabled",
                "set_core_enabled",
                Fast,
                60_000,
                true,
                Action,
                Core,
                Unreachable,
            ),
            Self::SelectProxy { .. } => command_spec(
                "select_proxy",
                "select_proxy",
                Fast,
                4_000,
                true,
                Action,
                NodeSelection,
                Unreachable,
            ),
            Self::TestDelays { .. } => command_spec(
                "test_delays",
                "test_delays_accepted",
                Fast,
                4_000,
                true,
                Action,
                LatencyTest,
                Unreachable,
            ),
            Self::CloseConnection(_) => command_spec(
                "connection_close",
                "connection_close",
                Fast,
                3_000,
                true,
                NoReceipt,
                Connection,
                Unreachable,
            ),
            Self::SetTunEnabled { .. } => command_spec(
                "set_tun_enabled",
                "set_tun_enabled",
                Fast,
                60_000,
                true,
                Action,
                Tun,
                TunTimeout,
            ),
            Self::InstallTunService { .. } => command_spec(
                "install_tun_service",
                "install_tun_service",
                Slow,
                200_000,
                true,
                Action,
                Tun,
                Unreachable,
            ),
            Self::UninstallTunService { .. } => command_spec(
                "uninstall_tun_service",
                "uninstall_tun_service",
                Slow,
                200_000,
                true,
                Action,
                Tun,
                Unreachable,
            ),
            Self::UpdateTunService { .. } => command_spec(
                "update_tun_service",
                "update_tun_service",
                Slow,
                200_000,
                true,
                Action,
                Tun,
                Unreachable,
            ),
            Self::ClearPausedTakeover => command_spec(
                "clear_paused_takeover",
                "clear_paused_takeover",
                Fast,
                4_000,
                true,
                NoReceipt,
                General,
                Unreachable,
            ),
            Self::SubscriptionAdd { .. } => command_spec(
                "subscription_add",
                "subscription_add",
                Slow,
                8_000,
                true,
                Action,
                Subscription,
                Unreachable,
            ),
            Self::SubscriptionImportYaml { .. } => command_spec(
                "subscription_import_yaml",
                "subscription_import_yaml",
                Slow,
                30_000,
                true,
                Action,
                Subscription,
                Unreachable,
            ),
            Self::LocalNodesImport { .. } => command_spec(
                "local_nodes_import",
                "local_nodes_import",
                Slow,
                30_000,
                true,
                Action,
                Subscription,
                Unreachable,
            ),
            Self::SubscriptionSelect { .. } => command_spec(
                "subscription_select",
                "subscription_select",
                Slow,
                30_000,
                true,
                Action,
                Subscription,
                Unreachable,
            ),
            Self::SubscriptionRefresh { .. } => command_spec(
                "subscription_refresh",
                "subscription_refresh",
                Slow,
                4_000,
                true,
                Action,
                Subscription,
                Unreachable,
            ),
            Self::SubscriptionDelete { .. } => command_spec(
                "subscription_delete",
                "subscription_delete",
                Slow,
                30_000,
                true,
                Action,
                Subscription,
                Unreachable,
            ),
            Self::SubscriptionSetSchedule { .. } => command_spec(
                "subscription_set_auto",
                "subscription_set_auto",
                Slow,
                4_000,
                true,
                Action,
                Subscription,
                Unreachable,
            ),
            Self::SubscriptionEdit { .. } => command_spec(
                "subscription_edit",
                "subscription_edit",
                Slow,
                8_000,
                true,
                Action,
                Subscription,
                Unreachable,
            ),
            Self::SetAppWhitelist { .. } => command_spec(
                "app_whitelist_set",
                "app_whitelist_set",
                Slow,
                30_000,
                true,
                Action,
                Whitelist,
                Unreachable,
            ),
            Self::NodeDetail { .. } => command_spec(
                "node_detail",
                "node_detail",
                Slow,
                5_000,
                false,
                Data,
                NodeDetail,
                Unreachable,
            ),
            Self::UwpList => command_spec(
                "uwp_list",
                "uwp_list",
                Slow,
                25_000,
                false,
                Data,
                Uwp,
                Unreachable,
            ),
            Self::UwpExempt { .. } => command_spec(
                "uwp_exempt",
                "uwp_exempt",
                Slow,
                180_000,
                true,
                Data,
                Uwp,
                Unreachable,
            ),
            Self::UwpClear => command_spec(
                "uwp_clear",
                "uwp_clear",
                Slow,
                90_000,
                true,
                Data,
                Uwp,
                Unreachable,
            ),
        }
    }

    pub(crate) fn lane(&self) -> BridgeLane {
        self.spec().lane
    }

    pub(crate) fn request_seq(&self) -> Option<u64> {
        match self {
            Self::SetPreferredMixedPort { request_seq, .. }
            | Self::SetMode { request_seq, .. }
            | Self::SetSystemProxy { request_seq, .. }
            | Self::SetCoreEnabled { request_seq, .. }
            | Self::SelectProxy { request_seq, .. }
            | Self::TestDelays { request_seq, .. }
            | Self::SetTunEnabled { request_seq, .. }
            | Self::InstallTunService { request_seq }
            | Self::UninstallTunService { request_seq }
            | Self::UpdateTunService { request_seq }
            | Self::SubscriptionAdd { request_seq, .. }
            | Self::SubscriptionImportYaml { request_seq, .. }
            | Self::LocalNodesImport { request_seq, .. }
            | Self::SubscriptionSelect { request_seq, .. }
            | Self::SubscriptionRefresh { request_seq, .. }
            | Self::SubscriptionDelete { request_seq, .. }
            | Self::SubscriptionSetSchedule { request_seq, .. }
            | Self::SubscriptionEdit { request_seq, .. }
            | Self::SetAppWhitelist { request_seq, .. } => Some(*request_seq),
            _ => None,
        }
    }

    pub(crate) fn into_params(self) -> serde_json::Value {
        match self {
            Self::RevalidateConfig
            | Self::SetDataNeeds { .. }
            | Self::InstallTunService { .. }
            | Self::UninstallTunService { .. }
            | Self::UpdateTunService { .. }
            | Self::ClearPausedTakeover
            | Self::UwpList
            | Self::UwpClear => json!({}),
            Self::SetPreferredMixedPort { port, .. } => json!({ "port": port }),
            Self::SetMode { mode, .. } => json!({ "mode": mode }),
            Self::SetSystemProxy { enabled, .. } => json!({ "enabled": enabled }),
            Self::SetCoreEnabled { enabled, .. } => json!({ "enabled": enabled }),
            Self::SelectProxy { group, name, .. } => json!({ "group": group, "name": name }),
            Self::TestDelays { names, .. } => json!({ "names": names }),
            Self::CloseConnection(id) => json!({ "id": id }),
            Self::SetTunEnabled { enabled, .. } => json!({ "enabled": enabled }),
            Self::SubscriptionAdd { url, name, .. } => json!({ "url": url, "name": name }),
            Self::SubscriptionImportYaml { name, yaml, .. } => {
                json!({ "name": name, "yaml": yaml })
            }
            Self::LocalNodesImport { text, .. } => json!({ "text": text }),
            Self::SubscriptionSelect { id, .. } => json!({ "id": id }),
            Self::SubscriptionRefresh { id, .. } => json!({ "id": id }),
            Self::SubscriptionDelete { id, .. } => json!({ "id": id }),
            Self::SubscriptionSetSchedule { id, hours, .. } => json!({
                "id": id,
                "auto_update": hours > 0,
                "auto_interval_hours": hours,
            }),
            Self::SubscriptionEdit {
                id, remark, url, ..
            } => {
                json!({ "id": id, "remark": remark, "url": url })
            }
            Self::SetAppWhitelist {
                enabled,
                target_group,
                apps,
                ..
            } => {
                let apps: Vec<serde_json::Value> = apps
                    .into_iter()
                    .map(|(kind, value)| json!({ "kind": kind, "value": value }))
                    .collect();
                json!({
                    "enabled": enabled,
                    "target_group": target_group,
                    "apps": apps,
                })
            }
            Self::NodeDetail { name, group } => json!({ "name": name, "group": group }),
            Self::UwpExempt {
                target,
                all,
                exempt,
            } => json!({ "target": target, "all": all, "exempt": exempt }),
        }
    }
}

fn offline_action_message() -> String {
    weir_contract::weir_text!(
        "后台核心离线，操作未执行，请稍后重试",
        "The background core is offline; the action was not applied. Please retry."
    )
    .to_string()
}

#[derive(Clone, Debug)]
pub enum BridgeEvent {
    Snapshot(Box<SupervisorSnapshot>),
    Offline(String),
    HandshakeNotice(String),
    ActionResult {
        request_seq: u64,
        op: &'static str,
        category: ActionCategory,
        ok: bool,
        message: String,
        code: Option<String>,
    },
    Data {
        op: &'static str,
        ok: bool,
        data: serde_json::Value,
        message: String,
    },
    PortApplyResult {
        request_seq: u64,
        ok: bool,
        message: String,
        conflict: Option<u16>,
        actual_port: Option<u16>,
    },
}

pub struct BridgeHandle {
    pub rx: Receiver<BridgeEvent>,
    fast_tx: SyncSender<BridgeCommand>,
    slow_tx: SyncSender<BridgeCommand>,
    visible: Arc<(Mutex<bool>, Condvar)>,
}

impl BridgeHandle {
    pub fn send(&self, command: BridgeCommand) {
        let lane = command.lane();
        let result = match lane {
            BridgeLane::Fast => self.fast_tx.try_send(command),
            BridgeLane::Slow => self.slow_tx.try_send(command),
        };
        match result {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => {
                tracing::warn!(
                    target: "weir::bridge",
                    ?lane,
                    "bounded command queue is full; dropping command to keep the UI responsive"
                );
            }
            Err(TrySendError::Disconnected(_)) => {}
        }
    }

    /// Declares which heavy snapshot sections the active page needs. Switching
    /// to a section resets its revision cursor so the next snapshot includes it.
    pub fn set_data_needs(&self, proxies: bool, connections: bool) {
        self.send(BridgeCommand::SetDataNeeds {
            proxies,
            connections,
        });
    }

    /// Pauses the 5 Hz UI snapshot poller while hidden. The bridge still wakes
    /// on a low-frequency timer to supervise the L1 daemon independently of
    /// window visibility.
    pub fn set_visible(&self, visible: bool) {
        let (lock, cv) = &*self.visible;
        if let Ok(mut guard) = lock.lock() {
            *guard = visible;
            if visible {
                cv.notify_all();
            }
        }
    }
}

fn wait_for_visibility(visible: &Arc<(Mutex<bool>, Condvar)>, hidden_wait: Duration) -> bool {
    let (lock, cv) = &**visible;
    let mut guard = match lock.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    if *guard {
        return true;
    }
    let deadline = Instant::now() + hidden_wait;
    loop {
        let now = Instant::now();
        if now >= deadline {
            return false;
        }
        let (next, timeout) = match cv.wait_timeout(guard, deadline.saturating_duration_since(now))
        {
            Ok(result) => result,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard = next;
        if *guard {
            return true;
        }
        if timeout.timed_out() {
            return false;
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct DataNeeds {
    proxies: bool,
    connections: bool,
}

struct BridgeSharedState {
    control: Option<ControlInfo>,
    ui_token: String,
}

struct BridgeShared {
    state: Mutex<BridgeSharedState>,
    seq: AtomicU64,
}

impl BridgeShared {
    fn new(ui_token: String) -> Self {
        Self {
            state: Mutex::new(BridgeSharedState {
                control: None,
                ui_token,
            }),
            seq: AtomicU64::new(0),
        }
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, BridgeSharedState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn publish_control(&self, control: Option<&ControlInfo>) {
        self.lock_state().control = control.cloned();
    }

    fn next_seq(&self) -> u64 {
        self.seq.fetch_add(1, Ordering::Relaxed).wrapping_add(1)
    }
}

#[allow(clippy::too_many_arguments)]
fn call_ui_shared(
    info: &ControlInfo,
    shared: &Arc<BridgeShared>,
    paths: &RuntimePaths,
    expected_exe: Option<&str>,
    seq: u64,
    op: &str,
    params: serde_json::Value,
    timeout: Duration,
) -> Result<RpcResponse, String> {
    let mut token = shared.lock_state().ui_token.clone();
    let result = call_ui(
        info,
        &mut token,
        paths,
        expected_exe,
        seq,
        op,
        params,
        timeout,
    );
    let mut state = shared.lock_state();
    if state.ui_token != token {
        state.ui_token = token;
    }
    result
}

fn dispatch_bridge_command_outcome(
    spec: BridgeCommandSpec,
    request_seq: Option<u64>,
    outcome: Result<RpcResponse, String>,
    event_tx: &SyncSender<BridgeEvent>,
) {
    if spec.receipt == BridgeReceipt::Port {
        let request_seq = request_seq.unwrap_or(0);
        match outcome {
            Ok(response) if response.ok => {
                let snapshot = serde_json::from_value::<SupervisorSnapshot>(response.data).ok();
                let conflict = snapshot
                    .as_ref()
                    .and_then(|value| value.mixed_port_conflict);
                let actual_port = snapshot.as_ref().map(|value| value.mixed_port);
                let _ = event_tx.try_send(BridgeEvent::PortApplyResult {
                    request_seq,
                    ok: true,
                    message: String::new(),
                    conflict,
                    actual_port,
                });
            }
            Ok(response) => {
                let message = response
                    .error
                    .map(|error| error.message)
                    .unwrap_or_else(|| "rejected".to_string());
                tracing::warn!(
                    target: "weir::bridge",
                    op = spec.op,
                    "port command rejected"
                );
                let _ = event_tx.try_send(BridgeEvent::PortApplyResult {
                    request_seq,
                    ok: false,
                    message,
                    conflict: None,
                    actual_port: None,
                });
            }
            Err(_) => {
                tracing::warn!(
                    target: "weir::bridge",
                    op = spec.op,
                    "port command transport failed"
                );
                let _ = event_tx.try_send(BridgeEvent::PortApplyResult {
                    request_seq,
                    ok: false,
                    message: weir_contract::weir_text!(
                        "与后台核心通信失败，请重试",
                        "Could not reach the background core. Please retry."
                    )
                    .to_string(),
                    conflict: None,
                    actual_port: None,
                });
            }
        }
        return;
    }
    match outcome {
        Ok(response) if response.ok => {
            tracing::info!(target: "weir::bridge", op = spec.op, mutating = spec.mutating, "command accepted");
            match spec.receipt {
                BridgeReceipt::Data => {
                    let _ = event_tx.try_send(BridgeEvent::Data {
                        op: spec.op,
                        ok: true,
                        data: response.data,
                        message: String::new(),
                    });
                }
                BridgeReceipt::Action => {
                    let message = response
                        .data
                        .get("resume_warning")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let _ = event_tx.try_send(BridgeEvent::ActionResult {
                        request_seq: request_seq.unwrap_or(0),
                        op: spec.report_op,
                        category: spec.category,
                        ok: true,
                        message,
                        code: None,
                    });
                }
                BridgeReceipt::None | BridgeReceipt::Port => {}
            }
        }
        Ok(response) => {
            let (message, code) = response
                .error
                .map(|error| (error.message, Some(error.code)))
                .unwrap_or_else(|| ("rejected".to_string(), Some("REJECTED".to_string())));
            tracing::warn!(target: "weir::bridge", op = spec.op, %message, "command rejected");
            match spec.receipt {
                BridgeReceipt::Data => {
                    let _ = event_tx.try_send(BridgeEvent::Data {
                        op: spec.op,
                        ok: false,
                        data: serde_json::Value::Null,
                        message,
                    });
                }
                BridgeReceipt::Action => {
                    let _ = event_tx.try_send(BridgeEvent::ActionResult {
                        request_seq: request_seq.unwrap_or(0),
                        op: spec.op,
                        category: spec.category,
                        ok: false,
                        message,
                        code,
                    });
                }
                BridgeReceipt::None | BridgeReceipt::Port => {}
            }
        }
        Err(err) => {
            tracing::warn!(target: "weir::bridge", op = spec.op, %err, "command transport failed");
            match spec.receipt {
                BridgeReceipt::Data => {
                    let _ = event_tx.try_send(BridgeEvent::Data {
                        op: spec.op,
                        ok: false,
                        data: serde_json::Value::Null,
                        message: spec.transport_error.message().to_string(),
                    });
                }
                BridgeReceipt::Action => {
                    let _ = event_tx.try_send(BridgeEvent::ActionResult {
                        request_seq: request_seq.unwrap_or(0),
                        op: spec.op,
                        category: spec.category,
                        ok: false,
                        message: spec.transport_error.message().to_string(),
                        code: Some(spec.transport_error.code().to_string()),
                    });
                }
                BridgeReceipt::None | BridgeReceipt::Port => {}
            }
        }
    }
}

fn execute_bridge_command(
    command: BridgeCommand,
    _rpc_seq: u64,
    event_tx: &SyncSender<BridgeEvent>,
    call: impl FnOnce(&'static str, serde_json::Value, Duration) -> Result<RpcResponse, String>,
) {
    if matches!(command, BridgeCommand::SetDataNeeds { .. }) {
        return;
    }
    let spec = command.spec();
    let request_seq = command.request_seq();
    let params = command.into_params();
    let outcome = call(spec.op, params, Duration::from_millis(spec.timeout_ms));
    dispatch_bridge_command_outcome(spec, request_seq, outcome, event_tx);
}

fn report_offline_command(
    command: &BridgeCommand,
    handshake_blocked: bool,
    event_tx: &SyncSender<BridgeEvent>,
) {
    let spec = command.spec();
    match spec.receipt {
        BridgeReceipt::Port => {
            let request_seq = command.request_seq().unwrap_or(0);
            let message = if handshake_blocked {
                weir_contract::weir_text!(
                    "后台核心版本不兼容，无法应用本地代理端口，请覆盖安装一次",
                    "Background core version mismatch; cannot apply the local proxy port. Reinstall the package once."
                )
            } else {
                weir_contract::weir_text!(
                    "后台核心离线，无法应用本地代理端口",
                    "Background core is offline; cannot apply the local proxy port"
                )
            };
            let _ = event_tx.try_send(BridgeEvent::PortApplyResult {
                request_seq,
                ok: false,
                message: message.to_string(),
                conflict: None,
                actual_port: None,
            });
        }
        BridgeReceipt::Action => {
            let _ = event_tx.try_send(BridgeEvent::ActionResult {
                request_seq: command.request_seq().unwrap_or(0),
                op: spec.op,
                category: spec.category,
                ok: false,
                message: offline_action_message(),
                code: Some("SUPERVISOR_OFFLINE".to_string()),
            });
        }
        BridgeReceipt::Data | BridgeReceipt::None => {}
    }
}

fn snapshot_params(
    needs: DataNeeds,
    sent_proxies_rev: Option<u64>,
    sent_connections_rev: Option<u64>,
) -> serde_json::Value {
    let mut params = serde_json::Map::new();
    params.insert("include_proxies".to_string(), json!(needs.proxies));
    params.insert("include_connections".to_string(), json!(needs.connections));
    if needs.proxies
        && let Some(rev) = sent_proxies_rev
    {
        params.insert("proxies_since".to_string(), json!(rev));
    }
    if needs.connections
        && let Some(rev) = sent_connections_rev
    {
        params.insert("connections_since".to_string(), json!(rev));
    }
    serde_json::Value::Object(params)
}

pub fn spawn_bridge() -> BridgeHandle {
    let (event_tx, event_rx) = sync_channel::<BridgeEvent>(16);
    let (cmd_tx, cmd_rx) = sync_channel::<BridgeCommand>(FAST_COMMAND_QUEUE);
    let (slow_tx, slow_rx) = sync_channel::<BridgeCommand>(SLOW_COMMAND_QUEUE);
    let visible = Arc::new((Mutex::new(true), Condvar::new()));
    let thread_visible = visible.clone();

    std::thread::Builder::new()
        .name("weir-bridge".into())
        .spawn(move || {
            let paths = RuntimePaths::new(resolve_home());
            let expected_exe = expected_control_exe();
            let mut control: Option<ControlInfo> = None;
            let mut rejected_control: Option<(u16, String)> = None;
            let mut seq = 1u64;
            let mut consecutive_failures = 0u32;
            let mut slow_failures = 0u32;
            let mut offline_announced = false;
            let mut next_spawn = Instant::now();
            let mut last_error = String::new();
            let mut ui_token = match initial_ui_token(&paths) {
                Ok(token) => token,
                Err(error) => {
                    tracing::error!(
                        target: "weir::bridge",
                        "cannot initialize the UI token: {error}"
                    );
                    return;
                }
            };
            let shared = Arc::new(BridgeShared::new(ui_token.clone()));
            let slow_shared = shared.clone();
            let slow_paths = paths.clone();
            let slow_expected = expected_exe.clone();
            let slow_event_tx = event_tx.clone();
            std::thread::Builder::new()
                .name("weir-bridge-slow".into())
                .spawn(move || {
                    while let Ok(command) = slow_rx.recv() {
                        let control = slow_shared.lock_state().control.clone();
                        let Some(info) = control else {
                            tracing::warn!(
                                target: "weir::bridge",
                                "dropping queued bridge command while supervisor is offline"
                            );
                            report_offline_command(&command, false, &slow_event_tx);
                            continue;
                        };
                        let seq = slow_shared.next_seq();
                        execute_bridge_command(command, seq, &slow_event_tx, |op, params, timeout| {
                            call_ui_shared(
                                &info,
                                &slow_shared,
                                &slow_paths,
                                slow_expected.as_deref(),
                                seq,
                                op,
                                params,
                                timeout,
                            )
                        });
                    }
                })
                .expect("failed to spawn weir slow bridge thread");
            let mut data_needs = DataNeeds {
                proxies: true,
                connections: false,
            };
            let mut sent_proxies_rev: Option<u64> = None;
            let mut sent_connections_rev: Option<u64> = None;
            let mut respawn_backoff = RESPAWN_BACKOFF;
            let ui_version = weir_contract::build_info::DISPLAY_VERSION;
            let install_root = std::env::current_exe()
                .ok()
                .and_then(|exe| exe.parent().map(std::path::Path::to_path_buf));
            let disk_core_version = install_root
                .as_deref()
                .and_then(crate::runtime::probe_disk_core_version);
            let mut handshake_restart_attempted = false;
            let mut handshake_blocked = false;
            let mut handshake_notice = String::new();

            loop {
                if handle_shell_quit(&paths) {
                    return;
                }
                let visible = wait_for_visibility(&thread_visible, HIDDEN_WATCHDOG_INTERVAL);
                if handle_shell_quit(&paths) {
                    return;
                }
                if !visible {
                    if control.is_none() {
                        control = read_fresh_control(
                            &paths,
                            rejected_control.as_ref(),
                            expected_exe.as_deref(),
                        );
                        if control.is_some() {
                            rejected_control = None;
                        }
                    }
                    if control.is_none()
                        && !shell_quit_pending(&paths)
                        && Instant::now() >= next_spawn
                    {
                        let known_port = trusted_control_port(&paths, expected_exe.as_deref())
                            .filter(|port| control_port_accepts(*port));
                        if known_port.is_some() {
                            let _ = reload_ui_token(&paths, &mut ui_token);
                            next_spawn = Instant::now() + respawn_backoff;
                            respawn_backoff = (respawn_backoff * 2).min(RESPAWN_BACKOFF_MAX);
                        } else {
                            next_spawn = Instant::now() + respawn_backoff;
                            respawn_backoff = (respawn_backoff * 2).min(RESPAWN_BACKOFF_MAX);
                            if spawn_supervisor(&ui_token) {
                                tracing::info!(
                                    target: "weir::bridge",
                                    "hidden watchdog spawned detached Weir supervisor"
                                );
                            }
                        }
                        control = read_fresh_control(
                            &paths,
                            rejected_control.as_ref(),
                            expected_exe.as_deref(),
                        );
                        if control.is_some() {
                            rejected_control = None;
                        }
                    }
                    if let Some(info) = control.as_ref() {
                        seq = seq.wrapping_add(1);
                        let outcome = call_ui(
                            info,
                            &mut ui_token,
                            &paths,
                            expected_exe.as_deref(),
                            seq,
                            "status",
                            json!({}),
                            Duration::from_millis(450),
                        );
                        match outcome {
                            Ok(response) if response.ok => {
                                consecutive_failures = 0;
                                slow_failures = 0;
                                rejected_control = None;
                                offline_announced = false;
                                respawn_backoff = RESPAWN_BACKOFF;
                                last_error.clear();
                            }
                            Ok(response) => {
                                let code = response
                                    .error
                                    .as_ref()
                                    .map(|error| error.code.clone())
                                    .unwrap_or_default();
                                if code == "UNAUTHORIZED" {
                                    let _ = reload_ui_token(&paths, &mut ui_token);
                                    control = None;
                                    rejected_control = None;
                                    consecutive_failures = 0;
                                } else {
                                    consecutive_failures += 1;
                                    last_error = response
                                        .error
                                        .map(|error| error.message)
                                        .unwrap_or_else(|| "status rejected".to_string());
                                }
                            }
                            Err(err) if err.starts_with(CONTROL_VERIFY_ERROR_PREFIX) => {
                                control = None;
                                rejected_control = None;
                                consecutive_failures = 0;
                                last_error = err;
                            }
                            Err(err) => {
                                consecutive_failures += 1;
                                last_error = err;
                            }
                        }
                    }
                    if consecutive_failures >= SNAPSHOT_FAILURE_LIMIT {
                        let action = loss_recovery_action(
                            crate::runtime::shell_exit_requested(),
                            quit_marker_present(&paths),
                            SNAPSHOT_FAILURE_LIMIT,
                            Instant::now() >= next_spawn,
                        );
                        consecutive_failures = 0;
                        slow_failures = 0;
                        rejected_control = control.take().map(|info| (info.port, info.token));
                        match action {
                            LossRecovery::QuitNow => {
                                if handle_shell_quit(&paths) {
                                    return;
                                }
                            }
                            LossRecovery::RespawnNow => {
                                next_spawn = Instant::now() + respawn_backoff;
                                respawn_backoff = (respawn_backoff * 2).min(RESPAWN_BACKOFF_MAX);
                                let live_port =
                                    trusted_control_port(&paths, expected_exe.as_deref())
                                        .filter(|port| control_port_accepts(*port));
                                if live_port.is_some() {
                                    let _ = reload_ui_token(&paths, &mut ui_token);
                                } else if spawn_supervisor(&ui_token) {
                                    tracing::info!(
                                        target: "weir::bridge",
                                        "hidden watchdog respawned detached Weir supervisor"
                                    );
                                }
                                control = read_fresh_control(
                                    &paths,
                                    rejected_control.as_ref(),
                                    expected_exe.as_deref(),
                                );
                                if control.is_some() {
                                    rejected_control = None;
                                }
                            }
                            LossRecovery::Wait | LossRecovery::WaitBackoff => {}
                        }
                    }
                    shared.publish_control(control.as_ref());
                    std::thread::sleep(BRIDGE_INTERVAL);
                    continue;
                }
                // Commands are fire-and-forget from the UI thread; the next
                // snapshot reflects the supervisor's authoritative state.
                while let Ok(command) = cmd_rx.try_recv() {
                    if matches!(&command, BridgeCommand::SetDataNeeds { .. }) {
                        let BridgeCommand::SetDataNeeds {
                            proxies,
                            connections,
                        } = command
                        else {
                            unreachable!();
                        };
                        // Page transitions force one fresh copy of every
                        // newly needed section so cached UI groups/tables can
                        // be rebuilt even if the supervisor revision is equal.
                        sent_proxies_rev = None;
                        sent_connections_rev = None;
                        data_needs = DataNeeds {
                            proxies,
                            connections,
                        };
                        continue;
                    }
                    if control.is_none() {
                        control = read_fresh_control(
                            &paths,
                            rejected_control.as_ref(),
                            expected_exe.as_deref(),
                        );
                        if control.is_some() {
                            rejected_control = None;
                        }
                    }
                    let Some(info) = control.as_ref() else {
                        tracing::warn!(
                            target: "weir::bridge",
                            "dropping command while supervisor is offline"
                        );
                        report_offline_command(&command, handshake_blocked, &event_tx);
                        continue;
                    };
                    seq = seq.wrapping_add(1);
                    execute_bridge_command(command, seq, &event_tx, |op, params, timeout| {
                        call_ui(
                            info,
                            &mut ui_token,
                            &paths,
                            expected_exe.as_deref(),
                            seq,
                            op,
                            params,
                            timeout,
                        )
                    });
                }

                if control.is_none() {
                    control = read_fresh_control(
                        &paths,
                        rejected_control.as_ref(),
                        expected_exe.as_deref(),
                    );
                    if control.is_some() {
                        rejected_control = None;
                    }
                }
                if control.is_none() && !shell_quit_pending(&paths) && Instant::now() >= next_spawn
                {
                    let known_port = trusted_control_port(&paths, expected_exe.as_deref())
                        .filter(|port| control_port_accepts(*port));
                    if known_port.is_some() {
                        let _ = reload_ui_token(&paths, &mut ui_token);
                        next_spawn = Instant::now() + respawn_backoff;
                        respawn_backoff = (respawn_backoff * 2).min(RESPAWN_BACKOFF_MAX);
                    } else {
                        next_spawn = Instant::now() + respawn_backoff;
                        respawn_backoff = (respawn_backoff * 2).min(RESPAWN_BACKOFF_MAX);
                        if spawn_supervisor(&ui_token) {
                            tracing::info!(target: "weir::bridge", "spawned detached Weir supervisor (bin/weir.exe supervise)");
                        }
                    }
                    control = read_fresh_control(
                        &paths,
                        rejected_control.as_ref(),
                        expected_exe.as_deref(),
                    );
                    if control.is_some() {
                        rejected_control = None;
                    }
                }

                if let Some(info) = control.as_ref() {
                    seq = seq.wrapping_add(1);
                    let snapshot_request =
                        snapshot_params(data_needs, sent_proxies_rev, sent_connections_rev);
                    match call_ui(
                        info,
                        &mut ui_token,
                        &paths,
                        expected_exe.as_deref(),
                        seq,
                        "snapshot",
                        snapshot_request,
                        Duration::from_millis(450),
                    ) {
                        Ok(response) if response.ok => {
                            if let Ok(snapshot) =
                                serde_json::from_value::<SupervisorSnapshot>(response.data)
                            {
                                consecutive_failures = 0;
                                slow_failures = 0;
                                rejected_control = None;
                                offline_announced = false;
                                respawn_backoff = RESPAWN_BACKOFF;
                                last_error.clear();
                                let handshake =
                                    crate::runtime::evaluate_supervisor_handshake(
                                        ui_version,
                                        disk_core_version.as_deref(),
                                        Some(snapshot.supervisor_version.as_str()),
                                    );
                                match handshake {
                                    crate::runtime::SupervisorHandshake::Compatible => {
                                        handshake_blocked = false;
                                        if !handshake_notice.is_empty() {
                                            let _ = event_tx.try_send(
                                                BridgeEvent::HandshakeNotice(String::new()),
                                            );
                                            handshake_notice.clear();
                                        }
                                        let nodes_revision = snapshot.data.nodes_revision;
                                        let connections_rev = snapshot.data.connections_rev;
                                        let proxies_included = snapshot.data.proxies_included;
                                        let connections_included =
                                            snapshot.data.connections_included;
                                        if event_tx
                                            .try_send(BridgeEvent::Snapshot(Box::new(snapshot)))
                                            .is_ok()
                                        {
                                            if proxies_included {
                                                sent_proxies_rev = Some(nodes_revision);
                                            }
                                            if connections_included {
                                                sent_connections_rev = Some(connections_rev);
                                            }
                                        }
                                    }
                                    crate::runtime::SupervisorHandshake::RestartSupervisor {
                                        supervisor_version,
                                        disk_version,
                                    } if !handshake_restart_attempted => {
                                        handshake_restart_attempted = true;
                                        tracing::info!(
                                            target: "weir::bridge",
                                            running = %supervisor_version,
                                            disk = %disk_version,
                                            "stale supervisor version detected; gracefully restarting from disk binary"
                                        );
                                        let _ = call_ui(
                                            info,
                                            &mut ui_token,
                                            &paths,
                                            expected_exe.as_deref(),
                                            seq,
                                            "shutdown",
                                            json!({}),
                                            Duration::from_millis(2500),
                                        );
                                        let deadline = Instant::now() + Duration::from_secs(3);
                                        while Instant::now() < deadline
                                            && control_port_accepts(info.port)
                                        {
                                            std::thread::sleep(Duration::from_millis(80));
                                        }
                                        control = None;
                                        shared.publish_control(None);
                                        rejected_control = None;
                                        consecutive_failures = 0;
                                        slow_failures = 0;
                                        next_spawn = Instant::now();
                                        continue;
                                    }
                                    crate::runtime::SupervisorHandshake::RestartSupervisor {
                                        ..
                                    }
                                    | crate::runtime::SupervisorHandshake::SplitBrain { .. } => {
                                        handshake_blocked = true;
                                        let notice = version_mismatch_notice(
                                            ui_version,
                                            disk_core_version.as_deref(),
                                            Some(snapshot.supervisor_version.as_str()),
                                        );
                                        if handshake_notice != notice {
                                            handshake_notice = notice.clone();
                                            let _ = event_tx.try_send(
                                                BridgeEvent::HandshakeNotice(notice),
                                            );
                                        }
                                        tracing::warn!(
                                            target: "weir::bridge",
                                            "supervisor/disk version mismatch blocks incompatible RPCs"
                                        );
                                        control = None;
                                        shared.publish_control(None);
                                        rejected_control = None;
                                        next_spawn =
                                            Instant::now() + Duration::from_secs(3600);
                                        continue;
                                    }
                                }
                            }
                        }
                        Ok(response) => {
                            let code = response
                                .error
                                .as_ref()
                                .map(|error| error.code.clone())
                                .unwrap_or_default();
                            if code == "UNAUTHORIZED" {
                                let _ = reload_ui_token(&paths, &mut ui_token);
                                control = None;
                                rejected_control = None;
                                consecutive_failures = 0;
                                slow_failures = 0;
                                last_error.clear();
                            } else {
                                consecutive_failures += 1;
                                last_error = response
                                    .error
                                    .map(|e| e.message)
                                    .unwrap_or_else(|| "snapshot rejected".to_string());
                            }
                        }
                        Err(err) if err.starts_with(CONTROL_VERIFY_ERROR_PREFIX) => {
                            // The endpoint no longer belongs to the recorded
                            // supervisor: drop it so the next loop re-reads the
                            // control file or respawns a genuine supervisor.
                            control = None;
                            rejected_control = None;
                            consecutive_failures = 0;
                            slow_failures = 0;
                            last_error = err;
                        }
                        Err(err) => match classify_transport_failure(&err, info.port) {
                            TransportFailure::Slow => {
                                slow_failures = slow_failures.saturating_add(1);
                                last_error = err;
                                if slow_failures >= SLOW_FAILURE_LIMIT && !offline_announced {
                                    offline_announced = true;
                                    let _ = event_tx.try_send(BridgeEvent::Offline(
                                        last_error.clone(),
                                    ));
                                }
                            }
                            TransportFailure::Dead => {
                                consecutive_failures += 1;
                                slow_failures = 0;
                                last_error = err;
                            }
                        },
                    }
                }

                if consecutive_failures >= SNAPSHOT_FAILURE_LIMIT {
                    let action = loss_recovery_action(
                        crate::runtime::shell_exit_requested(),
                        quit_marker_present(&paths),
                        SNAPSHOT_FAILURE_LIMIT,
                        Instant::now() >= next_spawn,
                    );
                    consecutive_failures = 0;
                    slow_failures = 0;
                    rejected_control = control.take().map(|info| (info.port, info.token));
                    if !offline_announced {
                        offline_announced = true;
                        let _ = event_tx.try_send(BridgeEvent::Offline(if last_error.is_empty() {
                            "supervisor unreachable".to_string()
                        } else {
                            last_error.clone()
                        }));
                    }
                    match action {
                        LossRecovery::QuitNow => {
                            if handle_shell_quit(&paths) {
                                return;
                            }
                        }
                        LossRecovery::RespawnNow => {
                            next_spawn = Instant::now() + respawn_backoff;
                            respawn_backoff = (respawn_backoff * 2).min(RESPAWN_BACKOFF_MAX);
                            let live_port = trusted_control_port(&paths, expected_exe.as_deref())
                                .filter(|port| control_port_accepts(*port));
                            if live_port.is_some() {
                                let _ = reload_ui_token(&paths, &mut ui_token);
                                tracing::info!(
                                    target: "weir::bridge",
                                    "control port is alive; skipping respawn and retrying the existing supervisor"
                                );
                            } else if spawn_supervisor(&ui_token) {
                                tracing::info!(
                                    target: "weir::bridge",
                                    "respawning detached Weir supervisor after unexpected loss"
                                );
                            }
                            control = read_fresh_control(
                                &paths,
                                rejected_control.as_ref(),
                                expected_exe.as_deref(),
                            );
                            if control.is_some() {
                                rejected_control = None;
                            }
                        }
                        LossRecovery::Wait | LossRecovery::WaitBackoff => {}
                    }
                }

                shared.publish_control(control.as_ref());
                std::thread::sleep(BRIDGE_INTERVAL);
            }
        })
        .expect("failed to spawn weir bridge thread");

    BridgeHandle {
        rx: event_rx,
        fast_tx: cmd_tx,
        slow_tx,
        visible,
    }
}

fn spawn_supervisor(ui_token: &str) -> bool {
    // One console binary carries both CLI/MCP and the L1 daemon (`supervise`).
    // Portable layout: resolved as `<root>/bin/weir.exe`; flat dev builds
    // resolve to the sibling binary next to the shell.
    let Some(core) = resolve_bin_tool(CORE_EXE_NAME) else {
        return false;
    };
    let mut cmd = Command::new(core);
    cmd.arg("supervise")
        .env(UI_TOKEN_ENV, ui_token)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        // DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW
        cmd.creation_flags(0x0000_0008 | 0x0000_0200 | 0x0800_0000);
    }
    cmd.spawn().is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "windows")]
    #[test]
    fn generated_ui_token_uses_the_os_csprng() {
        let token = random_ui_token().expect("OS CSPRNG must produce a token");
        assert_eq!(token.len(), 64);
        assert!(valid_hex64(&token));
    }

    #[test]
    fn subscription_and_proxy_actions_report_failures() {
        for command in [
            BridgeCommand::SelectProxy {
                group: "Proxy".into(),
                name: "node".into(),
                request_seq: 1,
            },
            BridgeCommand::SubscriptionRefresh {
                id: "sub-1".into(),
                request_seq: 2,
            },
            BridgeCommand::SubscriptionDelete {
                id: "sub-1".into(),
                request_seq: 3,
            },
            BridgeCommand::SubscriptionSetSchedule {
                id: "sub-1".into(),
                hours: 24,
                request_seq: 4,
            },
            BridgeCommand::SubscriptionEdit {
                id: "sub-1".into(),
                remark: Some("remark".into()),
                url: None,
                request_seq: 5,
            },
        ] {
            let spec = command.spec();
            assert_eq!(
                spec.receipt,
                BridgeReceipt::Action,
                "{command:?} must deliver a failure receipt"
            );
            assert!(spec.mutating, "{command:?} must be marked mutating");
        }
    }

    #[test]
    fn intentional_quit_wins_over_unexpected_loss_respawn() {
        // Pipe signal and/or marker always mean quit, even at max failures.
        assert_eq!(
            loss_recovery_action(true, false, SNAPSHOT_FAILURE_LIMIT, true),
            LossRecovery::QuitNow
        );
        assert_eq!(
            loss_recovery_action(false, true, SNAPSHOT_FAILURE_LIMIT, true),
            LossRecovery::QuitNow
        );
        // Unexpected loss without marker waits for the failure threshold, then respawns.
        assert_eq!(
            loss_recovery_action(false, false, SNAPSHOT_FAILURE_LIMIT - 1, true),
            LossRecovery::Wait
        );
        assert_eq!(
            loss_recovery_action(false, false, SNAPSHOT_FAILURE_LIMIT, true),
            LossRecovery::RespawnNow
        );
        assert_eq!(
            loss_recovery_action(false, false, SNAPSHOT_FAILURE_LIMIT, false),
            LossRecovery::WaitBackoff
        );
    }

    #[test]
    fn hidden_bridge_wakes_for_low_frequency_watchdog_and_visible_wakes_immediately() {
        let visible = Arc::new((Mutex::new(false), Condvar::new()));
        let started = Instant::now();
        assert!(
            !wait_for_visibility(&visible, Duration::from_millis(40)),
            "hidden bridge must wake on the watchdog cadence instead of parking forever"
        );
        assert!(
            started.elapsed() >= Duration::from_millis(25),
            "hidden watchdog wait must stay low-frequency"
        );

        let thread_visible = visible.clone();
        let resumed = std::thread::spawn(move || {
            wait_for_visibility(&thread_visible, Duration::from_secs(5))
        });
        std::thread::sleep(Duration::from_millis(20));
        {
            let (lock, cv) = &*visible;
            let mut guard = lock.lock().unwrap();
            *guard = true;
            cv.notify_all();
        }
        assert!(
            resumed.join().expect("bridge visibility thread"),
            "visible transition must wake the watchdog wait immediately"
        );
    }

    #[test]
    fn transport_failures_distinguish_timeouts_from_dead_ports() {
        assert_eq!(
            classify_transport_failure("operation timed out", 1),
            TransportFailure::Slow
        );
        assert_eq!(
            classify_transport_failure("timed out waiting for response", 1),
            TransportFailure::Slow
        );
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        assert_eq!(
            classify_transport_failure("connection refused", port),
            TransportFailure::Dead,
            "explicit refusal must win even while a probe could connect"
        );
        assert_eq!(
            classify_transport_failure(
                "No connection could be made because the target machine actively refused it. (os error 10061)",
                port
            ),
            TransportFailure::Dead
        );
        drop(listener);
        assert_eq!(
            classify_transport_failure("connection refused", port),
            TransportFailure::Dead
        );
    }

    #[test]
    fn ui_token_round_trips_from_private_file() {
        let dir = std::env::temp_dir().join(format!(
            "weir-bridge-token-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let paths = RuntimePaths::new(&dir);
        std::fs::create_dir_all(&paths.run).unwrap();
        let token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        std::fs::write(paths.run.join(UI_TOKEN_FILE), token).unwrap();
        let mut current = "f".repeat(64);
        assert!(reload_ui_token(&paths, &mut current));
        assert_eq!(current, token);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stale_control_is_rejected_until_new_supervisor_token_appears() {
        let dir = std::env::temp_dir().join(format!(
            "weir-bridge-control-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let paths = RuntimePaths::new(&dir);
        std::fs::create_dir_all(&paths.run).unwrap();
        let rejected = (47811u16, "old-token".to_string());
        let old = ControlInfo {
            contract: weir_contract::CONTRACT_VERSION,
            port: 47811,
            token: "old-token".to_string(),
            pid: 4242,
            exe_path: r"C:\Apps\Weir\bin\weir.exe".to_string(),
        };
        weir_contract::write_control_info(&paths.control_file, &old).unwrap();
        assert!(read_fresh_control_with_verifier(&paths, Some(&rejected), |_| true).is_none());
        let fresh = ControlInfo {
            contract: weir_contract::CONTRACT_VERSION,
            port: 47811,
            token: "new-token".to_string(),
            pid: 4242,
            exe_path: r"C:\Apps\Weir\bin\weir.exe".to_string(),
        };
        weir_contract::write_control_info(&paths.control_file, &fresh).unwrap();
        let adopted = read_fresh_control_with_verifier(&paths, Some(&rejected), |_| true)
            .expect("fresh control");
        assert_eq!(adopted.token, "new-token");
        assert_eq!(adopted.pid, 4242);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn untrusted_control_record_is_never_adopted_for_token_delivery() {
        let dir = std::env::temp_dir().join(format!(
            "weir-bridge-untrusted-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let paths = RuntimePaths::new(&dir);
        std::fs::create_dir_all(&paths.run).unwrap();
        let fake = ControlInfo {
            contract: weir_contract::CONTRACT_VERSION,
            port: 47811,
            token: "new-token".to_string(),
            pid: 4242,
            exe_path: r"C:\Apps\Weir\bin\weir.exe".to_string(),
        };
        weir_contract::write_control_info(&paths.control_file, &fake).unwrap();
        assert!(
            read_fresh_control_with_verifier(&paths, None, |_| false).is_none(),
            "failed owner verification must discard the control record"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bridge_routes_slow_rpcs_and_keeps_test_delays_off_the_slow_lane() {
        assert_eq!(
            BridgeCommand::TestDelays {
                names: vec!["node-a".to_string()],
                request_seq: 1,
            }
            .lane(),
            BridgeLane::Fast,
            "test_delays only accepts work; probes run in the supervisor worker pool"
        );
        assert_eq!(
            BridgeCommand::SetMode {
                mode: "rule".into(),
                request_seq: 2,
            }
            .lane(),
            BridgeLane::Fast
        );
        assert_eq!(
            BridgeCommand::SetPreferredMixedPort {
                port: Some(17890),
                request_seq: 1
            }
            .lane(),
            BridgeLane::Fast
        );
        assert_eq!(
            BridgeCommand::UwpExempt {
                target: None,
                all: true,
                exempt: true
            }
            .lane(),
            BridgeLane::Slow
        );
        assert_eq!(
            BridgeCommand::SubscriptionRefresh {
                id: "sub-1".into(),
                request_seq: 3,
            }
            .lane(),
            BridgeLane::Slow
        );
        assert_eq!(
            BridgeCommand::InstallTunService { request_seq: 4 }.lane(),
            BridgeLane::Slow
        );
        assert_eq!(
            BridgeCommand::NodeDetail {
                name: "node-a".into(),
                group: "PROXY".into()
            }
            .lane(),
            BridgeLane::Slow
        );
    }

    #[test]
    fn snapshot_params_carry_revision_cursors_only_for_needed_sections() {
        let light = snapshot_params(
            DataNeeds {
                proxies: false,
                connections: false,
            },
            Some(3),
            Some(7),
        );
        assert_eq!(light["include_proxies"], json!(false));
        assert_eq!(light["include_connections"], json!(false));
        assert!(light.get("proxies_since").is_none());
        assert!(light.get("connections_since").is_none());

        let proxies = snapshot_params(
            DataNeeds {
                proxies: true,
                connections: false,
            },
            Some(3),
            Some(7),
        );
        assert_eq!(proxies["include_proxies"], json!(true));
        assert_eq!(proxies["proxies_since"], json!(3));
        assert!(proxies.get("connections_since").is_none());

        let traffic = snapshot_params(
            DataNeeds {
                proxies: false,
                connections: true,
            },
            Some(3),
            Some(7),
        );
        assert_eq!(traffic["include_connections"], json!(true));
        assert_eq!(traffic["connections_since"], json!(7));
        assert!(traffic.get("proxies_since").is_none());
    }

    #[test]
    fn bounded_command_channels_reject_when_full() {
        let (tx, rx) = sync_channel::<BridgeCommand>(1);
        tx.try_send(BridgeCommand::TestDelays {
            names: vec!["node-a".to_string()],
            request_seq: 1,
        })
        .expect("first command fits");
        assert!(matches!(
            tx.try_send(BridgeCommand::TestDelays {
                names: vec!["node-b".to_string()],
                request_seq: 2,
            }),
            Err(TrySendError::Full(_))
        ));
        drop(rx);
        assert!(matches!(
            tx.try_send(BridgeCommand::SetMode {
                mode: "rule".into(),
                request_seq: 3,
            }),
            Err(TrySendError::Disconnected(_))
        ));
    }

    #[test]
    fn call_ui_refuses_unverified_endpoint_before_sending_token() {
        let dir = std::env::temp_dir().join(format!(
            "weir-bridge-call-verify-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let paths = RuntimePaths::new(&dir);
        std::fs::create_dir_all(&paths.run).unwrap();
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let mut token = "f".repeat(64);
        let info = ControlInfo {
            contract: weir_contract::CONTRACT_VERSION,
            port,
            token: "legacy".to_string(),
            pid: std::process::id(),
            exe_path: r"C:\Program Files\Evil\server.exe".to_string(),
        };
        let error = call_ui(
            &info,
            &mut token,
            &paths,
            Some(r"C:\Apps\Weir\bin\weir.exe"),
            1,
            "snapshot",
            json!({}),
            Duration::from_millis(200),
        )
        .expect_err("unverified endpoint must be refused");
        assert!(
            error.contains("verification failed"),
            "unexpected error: {error}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn sample_commands() -> Vec<BridgeCommand> {
        vec![
            BridgeCommand::RevalidateConfig,
            BridgeCommand::SetDataNeeds {
                proxies: true,
                connections: false,
            },
            BridgeCommand::SetPreferredMixedPort {
                port: Some(7890),
                request_seq: 1,
            },
            BridgeCommand::SetMode {
                mode: "rule".into(),
                request_seq: 2,
            },
            BridgeCommand::SetSystemProxy {
                enabled: true,
                request_seq: 3,
            },
            BridgeCommand::SetCoreEnabled {
                enabled: true,
                request_seq: 4,
            },
            BridgeCommand::SelectProxy {
                group: "PROXY".into(),
                name: "node".into(),
                request_seq: 5,
            },
            BridgeCommand::TestDelays {
                names: vec!["node".into()],
                request_seq: 6,
            },
            BridgeCommand::CloseConnection("conn-1".into()),
            BridgeCommand::SetTunEnabled {
                enabled: true,
                request_seq: 7,
            },
            BridgeCommand::InstallTunService { request_seq: 8 },
            BridgeCommand::UninstallTunService { request_seq: 9 },
            BridgeCommand::UpdateTunService { request_seq: 10 },
            BridgeCommand::ClearPausedTakeover,
            BridgeCommand::SubscriptionAdd {
                url: "https://example.test/sub".into(),
                name: None,
                request_seq: 11,
            },
            BridgeCommand::SubscriptionImportYaml {
                name: "Local".into(),
                yaml: "proxies: []".into(),
                request_seq: 12,
            },
            BridgeCommand::LocalNodesImport {
                text: "trojan://x".into(),
                request_seq: 13,
            },
            BridgeCommand::SubscriptionSelect {
                id: "sub-1".into(),
                request_seq: 14,
            },
            BridgeCommand::SubscriptionRefresh {
                id: "sub-1".into(),
                request_seq: 15,
            },
            BridgeCommand::SubscriptionDelete {
                id: "sub-1".into(),
                request_seq: 16,
            },
            BridgeCommand::SubscriptionSetSchedule {
                id: "sub-1".into(),
                hours: 24,
                request_seq: 17,
            },
            BridgeCommand::SubscriptionEdit {
                id: "sub-1".into(),
                remark: Some("remark".into()),
                url: None,
                request_seq: 18,
            },
            BridgeCommand::SetAppWhitelist {
                enabled: true,
                target_group: "PROXY".into(),
                apps: vec![("name".into(), "app.exe".into())],
                request_seq: 19,
            },
            BridgeCommand::NodeDetail {
                name: "node".into(),
                group: "PROXY".into(),
            },
            BridgeCommand::UwpList,
            BridgeCommand::UwpExempt {
                target: None,
                all: true,
                exempt: true,
            },
            BridgeCommand::UwpClear,
        ]
    }

    #[test]
    fn command_spec_table_covers_every_command_and_derives_failures_once() {
        let commands = sample_commands();
        let mut ops = std::collections::BTreeSet::new();
        for command in &commands {
            let spec = command.spec();
            assert!(!spec.op.is_empty());
            assert!(
                ops.insert(spec.op),
                "duplicate op {} in {command:?}",
                spec.op
            );
            assert_eq!(command.lane(), spec.lane);
            match spec.receipt {
                BridgeReceipt::Action | BridgeReceipt::Port => {
                    assert!(spec.mutating);
                    assert!(
                        command.request_seq().is_some(),
                        "{command:?} must carry request_seq"
                    );
                }
                BridgeReceipt::Data | BridgeReceipt::None => {
                    assert!(command.request_seq().is_none());
                }
            }
            if spec.op == "set_tun_enabled" {
                assert_eq!(spec.transport_error, BridgeTransportError::TunTimeout);
                assert_eq!(spec.transport_error.code(), "TUN_START_FAILED");
            } else if matches!(spec.receipt, BridgeReceipt::Action | BridgeReceipt::Port) {
                assert_eq!(spec.transport_error, BridgeTransportError::Unreachable);
                assert_eq!(spec.transport_error.code(), "BRIDGE_TRANSPORT_FAILED");
            }
        }
        assert_eq!(commands.len(), ops.len());
        let mode = BridgeCommand::SetMode {
            mode: "rule".into(),
            request_seq: 9,
        };
        let spec = mode.spec();
        assert_eq!(spec.op, "set_mode");
        assert_eq!(spec.report_op, "set_mode");
        assert_eq!(spec.category, ActionCategory::Mode);
        assert_eq!(spec.timeout_ms, 4_000);
        assert_eq!(spec.receipt, BridgeReceipt::Action);
        let delays = BridgeCommand::TestDelays {
            names: vec!["node".into()],
            request_seq: 10,
        };
        assert_eq!(delays.spec().report_op, "test_delays_accepted");
        let whitelist = BridgeCommand::SetAppWhitelist {
            enabled: true,
            target_group: "PROXY".into(),
            apps: vec![("name".into(), "app.exe".into())],
            request_seq: 11,
        };
        assert_eq!(whitelist.spec().category, ActionCategory::Whitelist);
        assert_eq!(
            whitelist.into_params(),
            json!({
                "enabled": true,
                "target_group": "PROXY",
                "apps": [{"kind": "name", "value": "app.exe"}],
            })
        );
    }

    #[test]
    fn single_dispatch_derives_transport_errors_and_action_events_from_spec() {
        let (tx, rx) = sync_channel(4);
        let tun = BridgeCommand::SetTunEnabled {
            enabled: true,
            request_seq: 21,
        };
        dispatch_bridge_command_outcome(
            tun.spec(),
            tun.request_seq(),
            Err("timed out".into()),
            &tx,
        );
        match rx.try_recv().expect("tun event") {
            BridgeEvent::ActionResult {
                request_seq,
                op,
                category,
                ok,
                message,
                code,
            } => {
                assert_eq!(request_seq, 21);
                assert_eq!(op, "set_tun_enabled");
                assert_eq!(category, ActionCategory::Tun);
                assert!(!ok);
                assert_eq!(code.as_deref(), Some("TUN_START_FAILED"));
                assert_eq!(
                    message,
                    weir_contract::weir_text!(
                        "操作超时：请稍后在界面确认虚拟网卡状态",
                        "Operation timed out. Check the virtual adapter status in the app later."
                    )
                );
            }
            other => panic!("unexpected event {other:?}"),
        }
        let mode = BridgeCommand::SetMode {
            mode: "global".into(),
            request_seq: 22,
        };
        dispatch_bridge_command_outcome(
            mode.spec(),
            mode.request_seq(),
            Err("connection refused".into()),
            &tx,
        );
        match rx.try_recv().expect("mode event") {
            BridgeEvent::ActionResult {
                request_seq,
                op,
                category,
                ok,
                message,
                code,
            } => {
                assert_eq!(request_seq, 22);
                assert_eq!(op, "set_mode");
                assert_eq!(category, ActionCategory::Mode);
                assert!(!ok);
                assert_eq!(code.as_deref(), Some("BRIDGE_TRANSPORT_FAILED"));
                assert_eq!(
                    message,
                    weir_contract::weir_text!(
                        "与后台核心通信失败，请重试",
                        "Could not reach the background core. Please retry."
                    )
                );
            }
            other => panic!("unexpected event {other:?}"),
        }
        let proxy = BridgeCommand::SetSystemProxy {
            enabled: true,
            request_seq: 23,
        };
        let response = RpcResponse::ok(5, json!({"resume_warning": "warn"}));
        dispatch_bridge_command_outcome(proxy.spec(), proxy.request_seq(), Ok(response), &tx);
        match rx.try_recv().expect("ok event") {
            BridgeEvent::ActionResult {
                request_seq,
                op,
                ok,
                message,
                ..
            } => {
                assert_eq!(request_seq, 23);
                assert_eq!(op, "set_system_proxy");
                assert!(ok);
                assert_eq!(message, "warn");
            }
            other => panic!("unexpected event {other:?}"),
        }
    }
}
