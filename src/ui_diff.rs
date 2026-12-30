//! Field-level visibility fingerprints used to gate root page re-renders.

use std::sync::Arc;

use crate::mock::NodeInfo;
use weir_contract::{AppWhitelistEntry, SubscriptionEntry, SupervisorSnapshot};

/// Immutable shared slice paired with a monotonic revision. Observations that
/// leave the content unchanged keep the same allocation and revision.
#[derive(Debug)]
pub(crate) struct VersionedSlice<T> {
    revision: u64,
    items: Arc<[T]>,
}

impl<T> Default for VersionedSlice<T> {
    fn default() -> Self {
        Self {
            revision: 0,
            items: Arc::from([]),
        }
    }
}

impl<T: PartialEq + Clone> VersionedSlice<T> {
    pub(crate) fn observe_slice(&mut self, next: &[T]) -> u64 {
        if self.items.as_ref() != next {
            self.items = next.to_vec().into();
            self.revision = self.revision.wrapping_add(1);
        }
        self.revision
    }

    pub(crate) fn observe_shared(&mut self, next: Arc<[T]>) -> u64 {
        if Arc::ptr_eq(&self.items, &next) {
            return self.revision;
        }
        if self.items.as_ref() != next.as_ref() {
            self.items = next;
            self.revision = self.revision.wrapping_add(1);
        }
        self.revision
    }

    #[cfg(test)]
    pub(crate) fn revision(&self) -> u64 {
        self.revision
    }

    #[cfg(test)]
    pub(crate) fn shared(&self) -> Arc<[T]> {
        Arc::clone(&self.items)
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct ShellFp {
    pub core_running: bool,
    pub healthy: bool,
    pub meta: bool,
    pub version: String,
    pub slot: String,
    pub last_known_good: String,
    pub mode: String,
    pub mixed_port: u16,
    pub mixed_port_fallback: bool,
    pub preferred_mixed_port: Option<u16>,
    pub mixed_port_conflict: Option<u16>,
    pub security_degraded: bool,
    pub api_port: u16,
    pub override_path: String,
    pub effective_path: String,
    pub profile_path: String,
    pub config_verified: bool,
    pub config_checked_at: String,
    pub config_duration_ms: u32,
    pub config_last_good_at: String,
    pub config_seq: u64,
    pub config_reload_count: u64,
    pub config_error: Option<String>,
    pub system_proxy_enabled: bool,
    pub system_proxy_endpoint: String,
    pub system_proxy_receipt_present: bool,
    pub system_proxy_recovered: bool,
    pub system_proxy_external_detected: bool,
    pub system_proxy_external_endpoint: String,
    pub tun_installed: bool,
    pub tun_service_running: bool,
    pub tun_enabled: bool,
    pub tun_service_version: String,
    pub tun_service_upgrade_required: bool,
    pub tun_service_epoch: u16,
    pub tun_bundled_service_version: String,
    pub tun_service_alignment: String,
    pub tun_core_pid: Option<u32>,
    pub tun_active_owner: bool,
    pub tun_wintun_ready: bool,
    pub tun_wintun_detail: String,
    pub tun_last_error: String,
    pub tun_external_detected: bool,
    pub tun_external_detail: String,
    pub paused_takeover: Option<String>,
    pub last_failover: Option<String>,
    pub subscriptions_rev: u64,
    pub subscriptions_active_id: String,
    pub subscriptions_has_profile: bool,
    pub subscriptions_busy: bool,
    pub subscriptions_busy_action: String,
    pub subscriptions_last_notice: String,
    pub subscriptions_last_notice_error: bool,
    pub subscriptions_notice_seq: u64,
    pub app_whitelist_rev: u64,
    pub app_whitelist_enabled: bool,
    pub app_whitelist_target_group: String,
    pub app_whitelist_tun_only: bool,
}

pub(crate) fn shell_fp(
    snapshot: &SupervisorSnapshot,
    subscriptions_rev: u64,
    app_whitelist_rev: u64,
) -> ShellFp {
    let error = snapshot.config.error.as_ref().map(|issue| {
        format!(
            "{}:{}:{}:{}:{}",
            issue.file, issue.line, issue.column, issue.summary, issue.detail
        )
    });
    let failover = snapshot.last_failover.as_ref().map(|event| {
        format!(
            "{}:{}:{}:{}:{}:{}",
            event.at, event.from_slot, event.to_slot, event.reason, event.probe_ms, event.attempts
        )
    });
    ShellFp {
        core_running: snapshot.core_running,
        healthy: snapshot.healthy,
        meta: snapshot.meta,
        version: snapshot.version.clone(),
        slot: snapshot.slot.clone(),
        last_known_good: snapshot.last_known_good.clone(),
        mode: snapshot.mode.clone(),
        mixed_port: snapshot.mixed_port,
        mixed_port_fallback: snapshot.mixed_port_fallback,
        preferred_mixed_port: snapshot.preferred_mixed_port,
        mixed_port_conflict: snapshot.mixed_port_conflict,
        security_degraded: snapshot.security_degraded,
        api_port: snapshot.api_port,
        override_path: snapshot.override_path.clone(),
        effective_path: snapshot.effective_path.clone(),
        profile_path: snapshot.profile_path.clone(),
        config_verified: snapshot.config.verified,
        config_checked_at: snapshot.config.checked_at.clone(),
        config_duration_ms: snapshot.config.duration_ms,
        config_last_good_at: snapshot.config.last_good_at.clone(),
        config_seq: snapshot.config.seq,
        config_reload_count: snapshot.config.reload_count,
        config_error: error,
        system_proxy_enabled: snapshot.system_proxy.owned_by_weir,
        system_proxy_endpoint: snapshot.system_proxy.endpoint.clone(),
        system_proxy_receipt_present: snapshot.system_proxy.receipt_present,
        system_proxy_recovered: snapshot.system_proxy.recovered_on_startup,
        system_proxy_external_detected: snapshot.system_proxy.external_proxy_detected,
        system_proxy_external_endpoint: snapshot.system_proxy.external_proxy_endpoint.clone(),
        tun_installed: snapshot.tun.installed,
        tun_service_running: snapshot.tun.service_running,
        tun_enabled: snapshot.tun.enabled,
        tun_service_version: snapshot.tun.service_version.clone(),
        tun_service_upgrade_required: snapshot.tun.service_upgrade_required,
        tun_service_epoch: snapshot.tun.service_epoch,
        tun_bundled_service_version: snapshot.tun.bundled_service_version.clone(),
        tun_service_alignment: snapshot.tun.service_alignment.clone(),
        tun_core_pid: snapshot.tun.core_pid,
        tun_active_owner: snapshot.tun.active_owner,
        tun_wintun_ready: snapshot.tun.wintun_ready,
        tun_wintun_detail: snapshot.tun.wintun_detail.clone(),
        tun_last_error: snapshot.tun.last_error.clone(),
        tun_external_detected: snapshot.tun.external_tun_detected,
        tun_external_detail: snapshot.tun.external_tun_detail.clone(),
        paused_takeover: snapshot.paused_takeover.clone(),
        last_failover: failover,
        subscriptions_rev,
        subscriptions_active_id: snapshot.subscriptions.active_id.clone(),
        subscriptions_has_profile: snapshot.subscriptions.has_profile,
        subscriptions_busy: snapshot.subscriptions.busy,
        subscriptions_busy_action: snapshot.subscriptions.busy_action.clone(),
        subscriptions_last_notice: snapshot.subscriptions.last_notice.clone(),
        subscriptions_last_notice_error: snapshot.subscriptions.last_notice_error,
        subscriptions_notice_seq: snapshot.subscriptions.notice_seq,
        app_whitelist_rev,
        app_whitelist_enabled: snapshot.app_whitelist.enabled,
        app_whitelist_target_group: snapshot.app_whitelist.target_group.clone(),
        app_whitelist_tun_only: snapshot.app_whitelist.tun_only,
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct OverviewFp {
    pub active_name: String,
    pub active_protocol: String,
    pub active_group: String,
    pub active_latency: Option<u16>,
    pub active_tested: bool,
    pub node_count: usize,
    pub testing_active: bool,
}

pub(crate) fn overview_fp(
    nodes: &[NodeInfo],
    active_node_id: usize,
    testing_active: bool,
    jitter: i32,
    test_shift: i32,
) -> OverviewFp {
    let node = nodes.get(active_node_id);
    let (latency, tested) = node
        .map(|node| node.latency_state(jitter, test_shift))
        .unwrap_or((None, false));
    OverviewFp {
        active_name: node.map(|node| node.name.clone()).unwrap_or_default(),
        active_protocol: node.map(|node| node.protocol.clone()).unwrap_or_default(),
        active_group: node.map(|node| node.group.clone()).unwrap_or_default(),
        active_latency: latency,
        active_tested: tested,
        node_count: nodes.len(),
        testing_active,
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ProxiesHeaderFp {
    pub groups_rev: u64,
    pub selected_group: usize,
    pub regions_rev: u64,
    pub proxy_region: Option<&'static str>,
    pub testing_all: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct TrafficFp {
    pub total_count: usize,
    pub visible_count: usize,
}

pub(crate) fn traffic_fp(total_count: usize, visible_count: usize) -> TrafficFp {
    TrafficFp {
        total_count,
        visible_count,
    }
}

#[derive(Default)]
pub(crate) struct UiDiff {
    shell: Option<ShellFp>,
    overview: Option<OverviewFp>,
    proxies: Option<ProxiesHeaderFp>,
    traffic: Option<TrafficFp>,
    subscriptions: VersionedSlice<SubscriptionEntry>,
    app_whitelist: VersionedSlice<AppWhitelistEntry>,
    proxy_groups: VersionedSlice<(String, usize)>,
    proxy_regions: VersionedSlice<(&'static str, usize)>,
}

impl UiDiff {
    pub(crate) fn reset(&mut self) {
        *self = Self::default();
    }

    pub(crate) fn observe_shell(&mut self, snapshot: &SupervisorSnapshot) -> bool {
        let subscriptions_rev = self
            .subscriptions
            .observe_slice(&snapshot.subscriptions.entries);
        let app_whitelist_rev = self
            .app_whitelist
            .observe_slice(&snapshot.app_whitelist.apps);
        let next = shell_fp(snapshot, subscriptions_rev, app_whitelist_rev);
        let changed = self.shell.as_ref() != Some(&next);
        self.shell = Some(next);
        changed
    }

    pub(crate) fn observe_overview(&mut self, next: OverviewFp) -> bool {
        let changed = self.overview.as_ref() != Some(&next);
        self.overview = Some(next);
        changed
    }

    pub(crate) fn observe_proxies(
        &mut self,
        groups: Arc<[(String, usize)]>,
        selected_group: usize,
        regions: Arc<[(&'static str, usize)]>,
        proxy_region: Option<&'static str>,
        testing_all: bool,
    ) -> bool {
        let groups_rev = self.proxy_groups.observe_shared(groups);
        let regions_rev = self.proxy_regions.observe_shared(regions);
        let next = ProxiesHeaderFp {
            groups_rev,
            selected_group,
            regions_rev,
            proxy_region,
            testing_all,
        };
        let changed = self.proxies.as_ref() != Some(&next);
        self.proxies = Some(next);
        changed
    }

    pub(crate) fn observe_traffic(&mut self, next: TrafficFp) -> bool {
        let changed = self.traffic.as_ref() != Some(&next);
        self.traffic = Some(next);
        changed
    }

    #[cfg(test)]
    pub(crate) fn invalidate_proxies(&mut self) {
        self.proxies = None;
    }

    #[cfg(test)]
    pub(crate) fn invalidate_traffic(&mut self) {
        self.traffic = None;
    }

    #[cfg(test)]
    pub(crate) fn collection_revisions(&self) -> (u64, u64) {
        (self.subscriptions.revision(), self.app_whitelist.revision())
    }

    #[cfg(test)]
    pub(crate) fn proxy_collection_revisions(&self) -> (u64, u64) {
        (self.proxy_groups.revision(), self.proxy_regions.revision())
    }

    #[cfg(test)]
    pub(crate) fn subscriptions_shared(&self) -> Arc<[SubscriptionEntry]> {
        self.subscriptions.shared()
    }

    #[cfg(test)]
    pub(crate) fn app_whitelist_shared(&self) -> Arc<[AppWhitelistEntry]> {
        self.app_whitelist.shared()
    }

    #[cfg(test)]
    pub(crate) fn proxy_groups_shared(&self) -> Arc<[(String, usize)]> {
        self.proxy_groups.shared()
    }

    #[cfg(test)]
    pub(crate) fn proxy_regions_shared(&self) -> Arc<[(&'static str, usize)]> {
        self.proxy_regions.shared()
    }
}

pub(crate) fn root_notify_needed(
    shell_changed: bool,
    active_page_visible_changed: bool,
    testing_flags_changed: bool,
) -> bool {
    shell_changed || active_page_visible_changed || testing_flags_changed
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use weir_contract::{AppWhitelistEntry, SubscriptionEntry};

    fn base_snapshot() -> SupervisorSnapshot {
        serde_json::from_value(json!({
            "contract": 1,
            "supervisor_pid": 1,
            "core_running": true,
            "healthy": true,
            "meta": true,
            "version": "v1.19.35",
            "slot": "slot-a",
            "last_known_good": "slot-a",
            "mixed_port": 7890,
            "api_port": 9090,
            "mode": "rule",
            "override_path": "runtime/override.json",
            "effective_path": "runtime/run/config.json",
            "config": {
                "verified": true,
                "checked_at": "t0",
                "duration_ms": 5,
                "error": null,
                "last_good_at": "t0",
                "seq": 1,
                "reload_count": 0
            },
            "system_proxy": {
                "enabled": false,
                "endpoint": "",
                "receipt_present": false,
                "recovered_on_startup": false
            },
            "last_failover": null,
            "started_at": "s",
            "updated_at": "u0",
            "data": {
                "traffic_down": 0.0,
                "traffic_up": 0.0,
                "connections": [],
                "proxies": [],
                "groups": [],
                "group": "",
                "profile_path": "",
                "ws_traffic": true,
                "ws_connections": true
            }
        }))
        .expect("snapshot fixture")
    }

    fn node(name: &str, latency: Option<u16>) -> NodeInfo {
        NodeInfo {
            id: 0,
            region: "JP".to_string(),
            group: "PROXY".to_string(),
            code: "01".to_string(),
            name: name.to_string(),
            protocol: "HTTP".to_string(),
            multiplier: "live".to_string(),
            base_latency: 0,
            timeout: false,
            real: true,
            tested: latency.is_some(),
            testing: false,
            latency,
        }
    }

    #[test]
    fn shell_fingerprint_ignores_volatile_data_and_timestamps() {
        let mut first = base_snapshot();
        first.revision = 1;
        first.updated_at = "u1".to_string();
        let mut second = first.clone();
        second.revision = 99;
        second.updated_at = "u2".to_string();
        second.data.traffic_down = 4096.0;
        second.data.nodes_revision = 42;
        let mut diff = UiDiff::default();
        assert!(diff.observe_shell(&first));
        assert!(
            !diff.observe_shell(&second),
            "identical visible shell state must not notify"
        );
        let mut third = second.clone();
        third.mode = "direct".to_string();
        assert!(diff.observe_shell(&third));
        let mut fourth = third.clone();
        fourth.tun.enabled = true;
        assert!(diff.observe_shell(&fourth));
    }

    #[test]
    fn unchanged_snapshots_never_require_a_root_notify() {
        let mut data = base_snapshot().data;
        data.traffic_down = 0.0;
        data.traffic_up = 0.0;
        let nodes = vec![node("Tokyo-01", Some(42))];
        let mut diff = UiDiff::default();
        let first = overview_fp(&nodes, 0, false, 0, 0);
        assert!(diff.observe_overview(first.clone()));
        let shell_changed = false;
        let page_changed = diff.observe_overview(first);
        assert!(!page_changed);
        assert!(!root_notify_needed(shell_changed, page_changed, false));

        // A new tick/revision or connection churn is invisible on Overview.
        data.connections_rev += 7;
        data.nodes_revision += 3;
        let page_changed = diff.observe_overview(overview_fp(&nodes, 0, false, 0, 0));
        assert!(!page_changed);
        assert!(!root_notify_needed(false, page_changed, false));

        // Live traffic rates are rendered by the isolated rate entity, so the
        // static overview shell must not be rebuilt for rate-only changes.
        data.traffic_down = 3000.0;
        let page_changed = diff.observe_overview(overview_fp(&nodes, 0, false, 0, 0));
        assert!(!page_changed);
        assert!(!root_notify_needed(false, page_changed, false));

        // Latency change on the active node is visible on Overview.
        let slow = vec![node("Tokyo-01", Some(180))];
        let page_changed = diff.observe_overview(overview_fp(&slow, 0, false, 0, 0));
        assert!(page_changed);
    }

    #[test]
    fn proxies_header_ignores_latency_only_updates() {
        let mut diff = UiDiff::default();
        let groups: Arc<[(String, usize)]> = Arc::from(vec![("PROXY".to_string(), 300usize)]);
        let regions: Arc<[(&'static str, usize)]> =
            Arc::from(vec![("JP", 120usize), ("US", 180usize)]);
        // Only the ListDelegate latency cells changed: header fingerprint stays equal.
        assert!(diff.observe_proxies(groups.clone(), 0, regions.clone(), None, false));
        assert!(!diff.observe_proxies(groups.clone(), 0, regions.clone(), None, false));
        // Group counts or testing state are visible in the header.
        assert!(diff.observe_proxies(groups.clone(), 0, regions.clone(), None, true));
        let other: Arc<[(String, usize)]> = Arc::from(vec![("PROXY".to_string(), 301usize)]);
        assert!(diff.observe_proxies(other.clone(), 0, regions.clone(), None, false));
        diff.invalidate_proxies();
        assert!(diff.observe_proxies(other, 0, regions, None, false));
    }

    #[test]
    fn traffic_fingerprint_tracks_counts_and_isolation_keeps_rates_out() {
        let mut diff = UiDiff::default();
        assert!(diff.observe_traffic(traffic_fp(0, 0)));
        assert!(!diff.observe_traffic(traffic_fp(0, 0)));
        // Connection count changes still update the static page counters.
        assert!(diff.observe_traffic(traffic_fp(4, 3)));
        assert!(!diff.observe_traffic(traffic_fp(4, 3)));
        diff.invalidate_traffic();
        assert!(diff.observe_traffic(traffic_fp(4, 3)));
    }

    #[test]
    fn versioned_slice_reuses_arc_and_bumps_revision_only_on_change() {
        let mut cached: VersionedSlice<u32> = VersionedSlice::default();
        assert_eq!(cached.observe_slice(&[1, 2, 3]), 1);
        let first = cached.shared();
        assert_eq!(cached.observe_slice(&[1, 2, 3]), 1);
        assert!(
            Arc::ptr_eq(&first, &cached.shared()),
            "unchanged observations must keep the shared slice allocation"
        );
        assert_eq!(cached.observe_slice(&[1, 2, 4]), 2);
        assert!(!Arc::ptr_eq(&first, &cached.shared()));
        let second = cached.shared();
        let incoming: Arc<[u32]> = Arc::from([1, 2, 4]);
        assert_eq!(cached.observe_shared(incoming.clone()), 2);
        assert!(Arc::ptr_eq(&second, &cached.shared()));
        let replacement: Arc<[u32]> = Arc::from([9]);
        assert_eq!(cached.observe_shared(replacement), 3);
        assert!(!Arc::ptr_eq(&second, &cached.shared()));
    }

    #[test]
    fn shell_observation_reuses_cached_collections_until_snapshot_changes() {
        let mut snapshot = base_snapshot();
        snapshot.subscriptions.entries.push(SubscriptionEntry {
            id: "sub-1".into(),
            name: "Airport".into(),
            ..SubscriptionEntry::default()
        });
        snapshot.app_whitelist.apps.push(AppWhitelistEntry {
            kind: "name".into(),
            value: "browser.exe".into(),
        });
        let mut diff = UiDiff::default();
        assert!(diff.observe_shell(&snapshot));
        assert_eq!(diff.collection_revisions(), (1, 1));
        let subscriptions = diff.subscriptions_shared();
        let whitelist = diff.app_whitelist_shared();

        let mut unchanged = snapshot.clone();
        unchanged.updated_at = "u-next".into();
        unchanged.revision += 1;
        unchanged.data.traffic_down = 1234.0;
        assert!(!diff.observe_shell(&unchanged));
        assert_eq!(diff.collection_revisions(), (1, 1));
        assert!(Arc::ptr_eq(&subscriptions, &diff.subscriptions_shared()));
        assert!(Arc::ptr_eq(&whitelist, &diff.app_whitelist_shared()));

        let mut changed_entries = unchanged.clone();
        changed_entries.subscriptions.entries[0].name = "Airport-B".into();
        assert!(diff.observe_shell(&changed_entries));
        assert_eq!(diff.collection_revisions(), (2, 1));
        assert!(!Arc::ptr_eq(&subscriptions, &diff.subscriptions_shared()));

        let mut changed_whitelist = changed_entries.clone();
        changed_whitelist.app_whitelist.apps[0].value = "other.exe".into();
        assert!(diff.observe_shell(&changed_whitelist));
        assert_eq!(diff.collection_revisions(), (2, 2));

        let mut changed_flag = changed_whitelist.clone();
        changed_flag.subscriptions.busy = true;
        assert!(diff.observe_shell(&changed_flag));
        assert_eq!(
            diff.collection_revisions(),
            (2, 2),
            "non-collection fields must still trigger the shell fingerprint"
        );
    }

    #[test]
    fn proxies_header_observation_reuses_shared_group_and_region_slices() {
        let mut diff = UiDiff::default();
        let groups: Arc<[(String, usize)]> = Arc::from(vec![("PROXY".to_string(), 300usize)]);
        let regions: Arc<[(&'static str, usize)]> = Arc::from(vec![("JP", 120usize), ("US", 180)]);
        assert!(diff.observe_proxies(groups.clone(), 0, regions.clone(), None, false));
        assert_eq!(diff.proxy_collection_revisions(), (1, 1));
        let cached_groups = diff.proxy_groups_shared();
        let cached_regions = diff.proxy_regions_shared();
        assert!(!diff.observe_proxies(groups.clone(), 0, regions.clone(), None, false));
        assert_eq!(diff.proxy_collection_revisions(), (1, 1));
        assert!(Arc::ptr_eq(&cached_groups, &diff.proxy_groups_shared()));
        assert!(Arc::ptr_eq(&cached_regions, &diff.proxy_regions_shared()));
        assert!(diff.observe_proxies(groups.clone(), 0, regions.clone(), None, true));
        assert_eq!(diff.proxy_collection_revisions(), (1, 1));

        let next_groups: Arc<[(String, usize)]> = Arc::from(vec![("PROXY".to_string(), 301usize)]);
        assert!(diff.observe_proxies(next_groups.clone(), 0, regions.clone(), None, true));
        assert_eq!(diff.proxy_collection_revisions(), (2, 1));
        assert!(!Arc::ptr_eq(&cached_groups, &diff.proxy_groups_shared()));
        assert!(Arc::ptr_eq(&cached_regions, &diff.proxy_regions_shared()));

        let next_regions: Arc<[(&'static str, usize)]> = Arc::from(vec![("JP", 121usize)]);
        assert!(diff.observe_proxies(next_groups.clone(), 0, next_regions, None, true));
        assert_eq!(diff.proxy_collection_revisions(), (2, 2));
        assert!(!Arc::ptr_eq(&cached_regions, &diff.proxy_regions_shared()));
    }
}
