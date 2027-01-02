use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

use gpui_kit::component::{
    Icon, IconName, IndexPath, Sizable as _, Theme, TitleBar, WindowExt as _,
    button::{Button, ButtonVariants as _},
    command::CommandState,
    h_flex,
    input::{InputEvent, InputState},
    list::{ListEvent, ListState},
    notification::Notification,
    table::TableState,
    v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

use crate::bridge::{ActionCategory, BridgeCommand, BridgeEvent, BridgeHandle, spawn_bridge};
use crate::config::{ConfigIssue, ConfigUiState};
use crate::dot_matrix_loader::{DotMatrixEntity, DotMatrixMode};
use crate::live_rates::{RateReadout, TrafficChart};
use crate::mock::{
    HISTORY_POINTS, MockState, NodeInfo, ProxyMode, Snapshot, TrafficPoint, build_nodes, spawn_mock,
};
use crate::os_integration::RunningApp;
use crate::prefs::StoredPrefs;
use crate::proxies::{NodeSort, ProxiesDelegate, region_breakdown};
use crate::radial::RadialEntity;
use crate::theme::{SANS_FAMILY, SERIF_FAMILY, TITLEBAR_H, palette};
use crate::traffic::ConnectionsDelegate;
use crate::ui_diff::{UiDiff, overview_fp, root_notify_needed, traffic_fp};
use crate::update::{UpdaterEvent, spawn_update_loop};
use crate::update_ui::{UpdateCardState, UpdateUiState, update_card_should_float};
use crate::widgets::{RadialPulseKind, radial_base_state, tip};
use weir_contract::{
    DataPlaneSnapshot, ProxyNodeSnapshot, SubscriptionSnapshot, SupervisorSnapshot, infer_region,
    is_informational_node, normalize_region, weir_text,
};

gpui_kit::actions!(
    weir,
    [
        OpenCommandPalette,
        GoOverview,
        GoProxies,
        GoTraffic,
        GoSettings
    ]
);
mod actions;
mod lifecycle;
mod settings;
mod snapshot;
mod state;
#[cfg(test)]
mod tests;
mod view;

#[cfg(test)]
pub(crate) use lifecycle::{
    PresentationWindowAction, console_loader_plan, presentation_window_action,
    update_card_loader_mode,
};
pub(crate) use lifecycle::{
    WindowCloseAction, is_compact, on_app_quit_should_notify_l1, window_close_action,
};
pub(crate) use state::*;

pub(crate) const MAX_VISIBLE_TOASTS: usize = 1;

pub(crate) fn apply_notification_bounds(theme: &mut Theme) {
    theme.notification.max_items = MAX_VISIBLE_TOASTS;
}

use settings::PortApplyTracker as PortApplyTrackerState;
#[cfg(test)]
pub(crate) use settings::autostart_failure_toast_payload;
#[cfg(test)]
pub(crate) use settings::parse_preferred_port_input;
#[cfg(test)]
pub(crate) use settings::{
    DEFAULT_PORT_APPLY_TIMEOUT, PortApplyOutcome, PortApplyTracker, TUN_PORT_APPLY_TIMEOUT,
    apply_update_channel_selection, port_apply_notice, sync_prefs_from_settings,
};
pub use settings::{LaunchOptions, SettingsState};

pub struct WeirApp {
    pub(crate) focus_handle: FocusHandle,
    pub(crate) page: Page,
    pub(crate) dark: bool,
    pub(crate) snapshot: Snapshot,
    pub(crate) proxy_on: bool,
    pub(crate) mode: ProxyMode,
    /// Nodes of the primary strategy group (drives overview + CLI active node).
    pub(crate) nodes: Vec<NodeInfo>,
    pub(crate) active_node_id: usize,
    /// All Selector strategy groups from the live controller.
    pub(crate) groups: Vec<GroupUi>,
    pub(crate) selected_group: usize,
    pub(crate) testing_active: bool,
    pub(crate) testing_all: bool,
    pub(crate) radial: Entity<RadialEntity>,
    pub(crate) dot_matrix_update: Entity<DotMatrixEntity>,
    pub(crate) dot_matrix_console: Entity<DotMatrixEntity>,
    pub(crate) drawer_motion_seq: u64,
    capsule_motion_seq: u64,
    capsule_last_visible: bool,
    diff: UiDiff,
    mode_pending: Option<ModePending>,
    node_selection_pending: Option<NodeSelectionPending>,
    pub(crate) subscription_edit_pending: Option<SubscriptionEditPending>,
    pub(crate) subscription_delete_pending: Option<u64>,
    system_proxy_pending: Option<SystemProxyPending>,
    tun_optimistic: Option<bool>,
    tun_toggle_pending: Option<TunTogglePending>,
    tun_service_pending_seq: Option<u64>,
    core_pending_action: Option<CorePending>,
    pub(crate) action_seq: u64,
    pub(crate) in_flight_actions: InFlightActions,
    pub(crate) test_delays_pending_seq: Option<u64>,
    synced_nodes_revision: u64,
    synced_groups_revision: u64,
    synced_connections_rev: u64,
    synced_traffic_history: bool,
    history_rev: u64,
    pub(crate) proxies_regions: Arc<[(&'static str, usize)]>,
    proxies_group_summary: Arc<[(String, usize)]>,
    delay_generation_seen: u64,
    delay_batch_seq_seen: u64,
    delay_results_cache: std::collections::BTreeMap<String, Option<u16>>,
    delay_testing_names: std::collections::BTreeSet<String>,
    pub(crate) testing_generation: Option<u64>,
    pub(crate) autostart_pending: bool,
    pub(crate) autostart_probe_requested: bool,
    pub(crate) autostart_status: Option<weir_contract::autostart::AutostartStatus>,
    main_window_gate: weir_contract::instance::MainWindowGate,
    last_valid_window_size: Option<(f32, f32)>,
    seen_visible: bool,
    first_frame_rendered: bool,
    first_frame_at: Option<Instant>,
    first_snapshot_at: Option<Instant>,
    page_fade_seq: u64,
    stats_enabled: bool,
    stats_root_renders: u64,
    stats_snapshots: u64,
    stats_last_log: Instant,
    pub(crate) update_ready: Option<String>,
    pub(crate) update_available: Option<String>,
    pub(crate) update_status: String,
    pub(crate) update_last_check: String,
    pub(crate) update_checking: bool,
    pub(crate) rollback_notice: Option<String>,
    pub(crate) update_ui: UpdateUiState,
    updater_rx: Receiver<UpdaterEvent>,
    pub(crate) updater_tx: std::sync::mpsc::Sender<UpdaterEvent>,
    pub(crate) test_start_tick: u64,
    pub(crate) test_nonce: u32,
    pub(crate) proxy_region: Option<&'static str>,
    pub(crate) proxy_sort: NodeSort,
    pub(crate) settings: SettingsState,
    system_reduce_motion: bool,
    pub(crate) qa_mock_subscription: Option<SubscriptionSnapshot>,
    pub(crate) qa_mock_subscription_error: Option<String>,
    pub(crate) proxies_list: Entity<ListState<ProxiesDelegate>>,
    pub(crate) proxies_search: Entity<InputState>,
    pub(crate) traffic_table: Entity<TableState<ConnectionsDelegate>>,
    pub(crate) traffic_filter: Entity<InputState>,
    pub(crate) rate_readout: Entity<RateReadout>,
    pub(crate) traffic_chart: Entity<TrafficChart>,
    pub(crate) command_state: Entity<CommandState>,
    pub(crate) config: ConfigUiState,
    pub(crate) runtime_read_only: bool,
    pub(crate) supervisor: Option<SupervisorSnapshot>,
    pub(crate) validate_base_seq: u64,
    pub(crate) bridge: BridgeHandle,
    pub(crate) mock_mode: bool,
    pub(crate) prefs: StoredPrefs,
    mock_rx: Option<Receiver<Snapshot>>,
    /// True while the window is minimized/occluded: polling, WS processing and
    /// the radial matrix animation are all suspended (0 Hz idle).
    pub(crate) window_paused: bool,
    paused_flag: Arc<AtomicBool>,
    resume_tx: smol::channel::Sender<()>,
    pub(crate) tun_pending: bool,
    pub(crate) core_pending: bool,
    pub(crate) tun_notice: Option<String>,
    pub(crate) takeover_notice: Option<String>,
    pub(crate) tun_error: Option<StatusCapsuleError>,
    pub(crate) external_notice: Option<String>,
    external_notice_fp: Option<String>,
    dismissed_external_notice_fp: Option<String>,
    pub(crate) version_notice: Option<String>,
    pub(crate) notice_copy: crate::error_copy::CopyFeedbackState,
    pub(crate) console: Option<crate::console::ConsoleState>,
    pub(crate) console_sandbox: Option<String>,
    pub(crate) about_copied: bool,
    pub(crate) feedback_category: Option<String>,
    pub(crate) feedback_summary: Entity<InputState>,
    pub(crate) feedback_steps: Entity<InputState>,
    pub(crate) feedback_include_diag: bool,
    pub(crate) feedback_copied: bool,
    pub(crate) feedback_status: Option<String>,
    pub(crate) onboarding_url_input: Entity<InputState>,
    pub(crate) subscription_url_input: Entity<InputState>,
    pub(crate) subscription_edit_id: Option<String>,
    pub(crate) subscription_edit_remark_input: Entity<InputState>,
    pub(crate) subscription_edit_url_input: Entity<InputState>,
    pub(crate) subscription_sheet_open: bool,
    pub(crate) mixed_port_input: Entity<InputState>,
    pub(crate) whitelist_path_input: Entity<InputState>,
    pub(crate) pending_import: Option<crate::local_import::PendingImport>,
    pub(crate) import_notice: Option<String>,
    pub(crate) file_dialog_busy: bool,
    pub(crate) running_apps: Vec<RunningApp>,
    pub(crate) whitelist_pending: Option<WhitelistPending>,
    pub(crate) node_detail: Option<weir_contract::node_detail::NodeDetail>,
    pub(crate) node_detail_revealed: bool,
    pub(crate) node_detail_loading: bool,
    pub(crate) node_detail_error: Option<String>,
    pub(crate) node_detail_target: Option<(String, String)>,
    pub(crate) node_detail_copied: bool,
    pub(crate) uwp: crate::uwp_ui::UwpUiState,
    pub(crate) uwp_search: Entity<InputState>,
    last_subscription_notice: String,
    last_subscription_notice_seq: Option<u64>,
    port_conflict_notice_fp: Option<u16>,
    port_apply: PortApplyTrackerState,
    last_subscription_busy: bool,
    pub(crate) pending_profile_notice_seq: Option<u64>,
    _subscriptions: Vec<Subscription>,
}

#[allow(dead_code)]
pub(crate) fn _assert_theme_is_installed(cx: &App) -> bool {
    Theme::global(cx).font_family == SANS_FAMILY
}
