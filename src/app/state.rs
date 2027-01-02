use std::time::{Duration, Instant};

use gpui_kit::component::IconName;
use weir_contract::{AppWhitelistSnapshot, weir_text};

use crate::bridge::ActionCategory;
use crate::mock::{NodeInfo, ProxyMode};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum VisibilityEffect {
    IgnoreWarmup,
    Pause,
    Resume,
    Unchanged,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TakeoverMemory {
    SystemProxy,
    Tun,
}

impl TakeoverMemory {
    pub fn from_snapshot(raw: Option<&str>) -> Option<Self> {
        match raw {
            Some("system_proxy") => Some(Self::SystemProxy),
            Some("tun") => Some(Self::Tun),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StatusCapsuleError {
    pub(crate) category: ActionCategory,
    pub(crate) title: String,
    pub(crate) message: String,
    pub(crate) code: String,
    pub(crate) detail: Option<String>,
}

impl StatusCapsuleError {
    pub(crate) fn new(
        category: ActionCategory,
        code: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            category,
            title: category.title().to_string(),
            message: message.into(),
            code: code.into(),
            detail: None,
        }
    }

    pub(crate) fn action_failure(
        category: ActionCategory,
        code: Option<String>,
        message: String,
    ) -> Self {
        let code = code
            .filter(|value| !value.trim().is_empty())
            .unwrap_or_else(|| category.default_code().to_string());
        Self::new(category, code, message)
    }
}

pub(crate) fn capsule_error_code(error: Option<&StatusCapsuleError>) -> &str {
    error
        .map(|error| error.code.as_str())
        .unwrap_or("TUN_OPERATION_FAILED")
}

pub(crate) const IN_FLIGHT_ACTION_TIMEOUT: Duration = Duration::from_secs(35);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct InFlightEntry {
    request_seq: u64,
    started: Instant,
    timeout: Duration,
}

#[derive(Default)]
pub(crate) struct InFlightActions {
    entries: std::collections::BTreeMap<&'static str, InFlightEntry>,
}

impl InFlightActions {
    pub(crate) fn try_begin(
        &mut self,
        op: &'static str,
        request_seq: u64,
        now: Instant,
        timeout: Duration,
    ) -> bool {
        self.expire(now);
        if self.entries.contains_key(op) {
            return false;
        }
        self.entries.insert(
            op,
            InFlightEntry {
                request_seq,
                started: now,
                timeout,
            },
        );
        true
    }

    pub(crate) fn finish(&mut self, op: &'static str, request_seq: u64) -> bool {
        if self
            .entries
            .get(op)
            .is_some_and(|entry| entry.request_seq == request_seq)
        {
            self.entries.remove(op);
            true
        } else {
            false
        }
    }

    #[cfg(test)]
    pub(crate) fn is_busy(&mut self, op: &str, now: Instant) -> bool {
        self.expire(now);
        self.entries.contains_key(op)
    }

    pub(crate) fn current_seq(&self, op: &str) -> Option<u64> {
        self.entries.get(op).map(|entry| entry.request_seq)
    }

    pub(crate) fn expire(&mut self, now: Instant) -> bool {
        let before = self.entries.len();
        self.entries
            .retain(|_, entry| now.saturating_duration_since(entry.started) < entry.timeout);
        self.entries.len() != before
    }
}

pub(crate) fn take_matching_pending<T>(
    pending: &mut Option<T>,
    request_seq: u64,
    seq_of: impl Fn(&T) -> u64,
) -> Option<T> {
    if pending
        .as_ref()
        .is_some_and(|slot| seq_of(slot) == request_seq)
    {
        pending.take()
    } else {
        None
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct ModePending {
    pub(crate) request_seq: u64,
    pub(crate) previous: ProxyMode,
    pub(crate) target: ProxyMode,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct NodeSelectionPending {
    pub(crate) request_seq: u64,
    pub(crate) group_index: usize,
    pub(crate) previous_node_id: usize,
    pub(crate) previous_active_node_id: usize,
    pub(crate) target_node_id: usize,
}

#[derive(Clone, Debug)]
pub(crate) struct SubscriptionEditPending {
    pub(crate) request_seq: u64,
    pub(crate) id: String,
}

#[derive(Clone, Debug)]
pub(crate) struct WhitelistPending {
    pub(crate) request_seq: u64,
    pub(crate) baseline: AppWhitelistSnapshot,
    pub(crate) view: AppWhitelistSnapshot,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct CorePending {
    pub(crate) request_seq: u64,
    pub(crate) previous_proxy_on: bool,
    pub(crate) previous_system_proxy_on: bool,
    pub(crate) previous_tun_optimistic: Option<bool>,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct TunTogglePending {
    pub(crate) request_seq: u64,
    pub(crate) previous: bool,
    pub(crate) target: bool,
}

pub(crate) fn rollback_node_selection_state(
    groups: &mut [GroupUi],
    active_node_id: &mut usize,
    pending: NodeSelectionPending,
) {
    if let Some(group) = groups.get_mut(pending.group_index)
        && let Some(previous) = group.nodes.get(pending.previous_node_id)
    {
        group.active_node_id = pending.previous_node_id;
        group.now = previous.name.clone();
    }
    if pending.group_index == 0 {
        *active_node_id = pending.previous_active_node_id;
    }
}

pub(crate) fn restore_subscription_edit_after_failure(
    edit_id: &mut Option<String>,
    pending: Option<SubscriptionEditPending>,
) {
    if let Some(pending) = pending {
        *edit_id = Some(pending.id);
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct SystemProxyPending {
    pub(crate) request_seq: u64,
    pub(crate) previous: bool,
    pub(crate) target: bool,
}

/// Overview master-switch pill copy for every core/takeover/pause combination.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum SubscriptionNoticeAction {
    Baseline(u64),
    Consume(u64),
    Show {
        seq: u64,
        message: String,
        error: bool,
    },
}

/// Pure cursor transition for one-shot subscription notices. A fresh mount
/// baselines the supervisor cursor without replaying history; an increasing
/// cursor emits exactly once unless the notice is empty.
pub(crate) fn subscription_notice_action(
    previous: Option<u64>,
    seq: u64,
    message: &str,
    error: bool,
) -> SubscriptionNoticeAction {
    match previous {
        None => SubscriptionNoticeAction::Baseline(seq),
        Some(prev) if seq < prev => SubscriptionNoticeAction::Baseline(seq),
        Some(prev) if seq > prev => {
            if message.is_empty() {
                SubscriptionNoticeAction::Consume(seq)
            } else {
                SubscriptionNoticeAction::Show {
                    seq,
                    message: message.to_string(),
                    error,
                }
            }
        }
        Some(_) => SubscriptionNoticeAction::Consume(seq),
    }
}
pub(crate) fn master_pill_text(
    testing_active: bool,
    core_ready: bool,
    tun_enabled: bool,
    system_proxy_on: bool,
    remembered: Option<TakeoverMemory>,
) -> &'static str {
    if testing_active {
        return weir_text!("测试延迟中", "Testing latency");
    }
    if core_ready {
        if tun_enabled {
            weir_text!(
                "已通过 TUN 接管流量 · 点击暂停",
                "TUN takeover active · click to pause"
            )
        } else if system_proxy_on {
            weir_text!(
                "已通过系统代理接管流量 · 点击暂停",
                "System proxy takeover active · click to pause"
            )
        } else {
            weir_text!(
                "核心已就绪 · 未接管流量",
                "Core ready · not taking over traffic"
            )
        }
    } else {
        match remembered {
            Some(TakeoverMemory::Tun) => {
                weir_text!("已暂停 · 点击恢复虚拟网卡", "Paused · click to resume TUN")
            }
            Some(TakeoverMemory::SystemProxy) => weir_text!(
                "已暂停 · 点击恢复系统代理",
                "Paused · click to resume system proxy"
            ),
            None => weir_text!("已暂停 · 点击恢复核心", "Paused · click to resume core"),
        }
    }
}

/// Ctrl+K command-palette copy for the master switch row, derived from the
/// same state as the overview pill and tray.
pub(crate) fn master_command_row(
    core_ready: bool,
    tun_enabled: bool,
    system_proxy_on: bool,
    remembered: Option<TakeoverMemory>,
) -> (&'static str, &'static str) {
    if core_ready {
        if tun_enabled {
            (
                weir_text!(
                    "暂停核心与虚拟网卡 (TUN)",
                    "Pause core & virtual adapter (TUN)"
                ),
                weir_text!(
                    "先安全回收虚拟网卡，再暂停核心并记住该方式",
                    "Safely release the virtual adapter, then pause the core and remember this mode"
                ),
            )
        } else if system_proxy_on {
            (
                weir_text!("暂停核心与系统代理", "Pause core & system proxy"),
                weir_text!(
                    "先还原系统代理，再暂停核心并记住该方式",
                    "Restore the system proxy, then pause the core and remember this mode"
                ),
            )
        } else {
            (
                weir_text!("暂停核心", "Pause core"),
                weir_text!(
                    "停止本地核心；主机保持直连，不改变接管方式",
                    "Stop the local core; host stays direct, takeover mode unchanged"
                ),
            )
        }
    } else {
        match remembered {
            Some(TakeoverMemory::Tun) => (
                weir_text!(
                    "恢复核心与虚拟网卡 (TUN)",
                    "Resume core & virtual adapter (TUN)"
                ),
                weir_text!(
                    "一键恢复后台核心与暂停前的虚拟网卡接管",
                    "Restore the background core and the paused virtual adapter takeover in one click"
                ),
            ),
            Some(TakeoverMemory::SystemProxy) => (
                weir_text!("恢复核心与系统代理", "Resume core & system proxy"),
                weir_text!(
                    "一键恢复后台核心与暂停前的系统代理接管",
                    "Restore the background core and the paused system proxy takeover in one click"
                ),
            ),
            None => (
                weir_text!("恢复核心", "Resume core"),
                weir_text!(
                    "重新启动本地核心；保持未接管",
                    "Restart the local core; stay in direct mode"
                ),
            ),
        }
    }
}

pub(crate) fn latency_test_allowed(testing_active: bool, has_active_node: bool) -> bool {
    !testing_active && has_active_node
}

/// Heavy snapshot sections required by each page. Nodes are needed by the
/// overview and node list; the full connection table only by Traffic.
pub(crate) fn page_data_needs(page: Page) -> (bool, bool) {
    match page {
        Page::Overview | Page::Proxies => (true, false),
        Page::Traffic => (false, true),
        Page::Settings => (false, false),
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Page {
    #[default]
    Overview,
    Proxies,
    Traffic,
    Settings,
}

impl Page {
    pub const ALL: [Self; 4] = [Self::Overview, Self::Proxies, Self::Traffic, Self::Settings];

    pub fn label(self) -> &'static str {
        match self {
            Self::Overview => weir_text!("概览", "Overview"),
            Self::Proxies => weir_text!("节点", "Nodes"),
            Self::Traffic => weir_text!("流量", "Traffic"),
            Self::Settings => weir_text!("设置", "Settings"),
        }
    }

    pub fn icon(self) -> IconName {
        match self {
            Self::Overview => IconName::LayoutDashboard,
            Self::Proxies => IconName::Network,
            Self::Traffic => IconName::ChartPie,
            Self::Settings => IconName::Settings,
        }
    }
}
#[derive(Clone)]
pub struct GroupUi {
    pub name: String,
    pub now: String,
    pub nodes: Vec<NodeInfo>,
    pub active_node_id: usize,
}

pub(crate) fn mixed_port_placeholder() -> &'static str {
    weir_text!("如 17890", "e.g. 17890")
}

/// Applies external proxy or adapter conflict state while remembering a
/// dismissed fingerprint. Returns true only when a new notice becomes visible.
pub(crate) fn update_external_conflict_notice(
    external_notice: &mut Option<String>,
    external_notice_fp: &mut Option<String>,
    dismissed_external_notice_fp: &mut Option<String>,
    conflict: Option<(String, String)>,
    ignore_external_tun_conflict: bool,
) -> bool {
    if ignore_external_tun_conflict {
        *external_notice = None;
        *external_notice_fp = None;
        *dismissed_external_notice_fp = None;
        return false;
    }
    match conflict {
        Some((fingerprint, message)) => {
            if dismissed_external_notice_fp.as_deref() == Some(fingerprint.as_str()) {
                *external_notice = None;
                *external_notice_fp = None;
                false
            } else if external_notice_fp.as_deref() != Some(fingerprint.as_str()) {
                *external_notice = Some(message);
                *external_notice_fp = Some(fingerprint);
                *dismissed_external_notice_fp = None;
                true
            } else {
                false
            }
        }
        None => {
            *external_notice = None;
            *external_notice_fp = None;
            *dismissed_external_notice_fp = None;
            false
        }
    }
}

/// Dismisses the currently visible external conflict notice and remembers its
/// fingerprint so the next snapshots with the same state stay silent.
pub(crate) fn dismiss_external_conflict_notice(
    external_notice: &mut Option<String>,
    external_notice_fp: &mut Option<String>,
    dismissed_external_notice_fp: &mut Option<String>,
) {
    let was_visible = external_notice.take().is_some();
    let current_fp = external_notice_fp.take();
    if was_visible && let Some(fingerprint) = current_fp {
        *dismissed_external_notice_fp = Some(fingerprint);
    }
}

/// Builds a gentle, read-only coexistence reminder for external proxies or
/// third-party TUN adapters. The fingerprint prevents dismissed notices from
/// reappearing until the external state actually changes.
pub(crate) fn external_conflict_notice(
    snapshot: &weir_contract::SupervisorSnapshot,
) -> Option<(String, String)> {
    let mut fingerprint = Vec::new();
    let mut parts = Vec::new();
    if snapshot.system_proxy.external_proxy_detected {
        let endpoint = snapshot.system_proxy.external_proxy_endpoint.trim();
        let detail = if endpoint.is_empty() {
            String::new()
        } else {
            format!(" ({endpoint})")
        };
        parts.push(format!(
            weir_text!(
                "检测到其他网络代理正在接管系统代理{}。建议先关闭对方代理后再切换到 Weir，避免互相抢占",
                "Another network proxy is controlling the system proxy{}. Close it before switching to Weir to avoid contention"
            ),
            detail
        ));
        fingerprint.push(format!("proxy:{endpoint}"));
    }
    if snapshot.tun.external_tun_detected {
        let detail = snapshot.tun.external_tun_detail.trim();
        let suffix = if detail.is_empty() {
            String::new()
        } else {
            format!(" ({detail})")
        };
        parts.push(format!(
            weir_text!(
                "检测到其他代理的虚拟网卡正在运行{}。为避免抢占路由表，请先关闭对方的 TUN/虚拟网卡后再开启 Weir 虚拟网卡",
                "Another proxy's virtual adapter is active{}. Close its TUN or virtual adapter before enabling Weir TUN so route tables are not contested"
            ),
            suffix
        ));
        fingerprint.push(format!("tun:{detail}"));
    }
    if parts.is_empty() {
        None
    } else {
        Some((fingerprint.join("|"), parts.join(" · ")))
    }
}
