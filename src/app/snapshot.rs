use super::*;

fn node_info_from_proxy(ix: usize, proxy: &ProxyNodeSnapshot, group_name: &str) -> NodeInfo {
    let region = if proxy.region.trim().is_empty() {
        infer_region(&proxy.name).to_string()
    } else {
        normalize_region(&proxy.region).to_string()
    };
    NodeInfo {
        id: ix,
        region,
        group: group_name.to_string(),
        code: format!("{:02}", ix + 1),
        name: proxy.name.clone(),
        protocol: proxy.kind.to_uppercase(),
        multiplier: "live".to_string(),
        base_latency: 0,
        timeout: false,
        real: true,
        tested: proxy.tested,
        testing: false,
        latency: proxy.latency_ms,
    }
}

fn primary_nodes_from_data(data: &DataPlaneSnapshot) -> (Vec<NodeInfo>, usize) {
    if let Some(group) = data.groups.first() {
        let mut nodes = Vec::with_capacity(group.nodes.len());
        let mut active = 0usize;
        for (ix, proxy) in group.nodes.iter().enumerate() {
            if proxy.active || (!group.now.is_empty() && proxy.name == group.now) {
                active = ix;
            }
            nodes.push(node_info_from_proxy(ix, proxy, &group.name));
        }
        return (nodes, active);
    }
    let mut nodes = Vec::with_capacity(data.proxies.len());
    let mut active = 0usize;
    for (ix, proxy) in data.proxies.iter().enumerate() {
        if proxy.active {
            active = ix;
        }
        nodes.push(node_info_from_proxy(ix, proxy, &proxy.group));
    }
    (nodes, active)
}

fn overlay_delay_results(
    cache: &std::collections::BTreeMap<String, Option<u16>>,
    testing_names: &std::collections::BTreeSet<String>,
    nodes: &mut [NodeInfo],
) {
    for node in nodes.iter_mut() {
        if let Some(value) = cache.get(&node.name) {
            node.tested = true;
            node.testing = false;
            node.latency = value.filter(|ms| *ms > 0);
        } else if testing_names.contains(&node.name) {
            node.tested = false;
            node.testing = true;
            node.latency = None;
        }
    }
}

impl WeirApp {
    pub(super) fn apply_bridge_data(
        &mut self,
        op: &'static str,
        ok: bool,
        data: serde_json::Value,
        message: String,
        cx: &mut Context<Self>,
    ) {
        if op == "node_detail" {
            self.apply_node_detail_event(ok, data, message, cx);
        } else {
            self.apply_uwp_event(op, ok, data, message, cx);
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn apply_bridge_action(
        &mut self,
        request_seq: u64,
        op: &'static str,
        category: ActionCategory,
        ok: bool,
        message: String,
        code: Option<String>,
        cx: &mut Context<Self>,
    ) {
        if let Some(current_seq) = self.in_flight_actions.current_seq(op) {
            if current_seq != request_seq {
                return;
            }
            self.in_flight_actions.finish(op, request_seq);
        }
        match op {
            "set_core_enabled" => {
                let Some(pending) =
                    take_matching_pending(&mut self.core_pending_action, request_seq, |slot| {
                        slot.request_seq
                    })
                else {
                    return;
                };
                self.core_pending = false;
                self.tun_notice = None;
                if ok {
                    self.tun_error = None;
                    if message.trim().is_empty() {
                        self.takeover_notice = None;
                    } else {
                        tracing::warn!(target: "weir::core", "core resumed with takeover warning");
                        self.takeover_notice = Some(message);
                    }
                    tracing::info!(target: "weir::core", "master switch action completed");
                } else {
                    tracing::warn!(target: "weir::core", "master switch action failed");
                    self.tun_optimistic = pending.previous_tun_optimistic;
                    if let Some(supervisor) = self.supervisor.as_ref() {
                        self.proxy_on = supervisor.core_running && supervisor.healthy;
                        self.config.system_proxy_on = supervisor.system_proxy.owned_by_weir;
                    } else {
                        self.proxy_on = pending.previous_proxy_on;
                        self.config.system_proxy_on = pending.previous_system_proxy_on;
                    }
                    self.takeover_notice = None;
                    self.tun_error =
                        Some(StatusCapsuleError::action_failure(category, code, message));
                }
                self.sync_radial(cx);
                cx.notify();
            }
            "set_mode" => {
                let Some(pending) =
                    take_matching_pending(&mut self.mode_pending, request_seq, |slot| {
                        slot.request_seq
                    })
                else {
                    return;
                };
                if !ok {
                    self.mode = pending.previous;
                    let pulse = match pending.previous {
                        ProxyMode::Rule => RadialPulseKind::ModeRule,
                        ProxyMode::Global => RadialPulseKind::ModeGlobal,
                        ProxyMode::Direct => RadialPulseKind::ModeDirect,
                    };
                    self.trigger_radial_pulse(pulse, cx);
                    self.takeover_notice = None;
                    self.tun_error = Some(StatusCapsuleError::action_failure(
                        category,
                        code,
                        format!(
                            weir_text!("模式切换失败：{}", "Mode switch failed: {}"),
                            message
                        ),
                    ));
                    tracing::warn!(target: "weir::core", "mode switch failed: {message}");
                }
                self.sync_radial(cx);
                cx.notify();
            }
            "set_system_proxy" => {
                let Some(pending) =
                    take_matching_pending(&mut self.system_proxy_pending, request_seq, |slot| {
                        slot.request_seq
                    })
                else {
                    return;
                };
                self.tun_notice = None;
                if ok {
                    self.tun_error = None;
                } else {
                    self.config.system_proxy_on = pending.previous;
                    self.takeover_notice = None;
                    self.tun_error = Some(StatusCapsuleError::action_failure(
                        category,
                        code,
                        format!(
                            weir_text!("系统代理切换失败：{}", "System proxy switch failed: {}"),
                            message
                        ),
                    ));
                    tracing::warn!(target: "weir::core", "system proxy switch failed: {message}");
                    self.trigger_radial_pulse(
                        if pending.previous {
                            RadialPulseKind::TakeoverOn
                        } else {
                            RadialPulseKind::TakeoverOff
                        },
                        cx,
                    );
                }
                self.sync_radial(cx);
                cx.notify();
            }
            "test_delays" => {
                if self
                    .test_delays_pending_seq
                    .is_some_and(|seq| seq != request_seq)
                {
                    return;
                }
                self.test_delays_pending_seq = None;
                if !ok {
                    let was_testing = self.testing_active;
                    self.testing_active = false;
                    self.testing_all = false;
                    self.testing_generation = None;
                    self.clear_delay_testing_flags(cx);
                    self.proxies_list.update(cx, |_list, cx| cx.notify());
                    if !message.trim().is_empty() {
                        self.tun_error = Some(StatusCapsuleError::action_failure(
                            category,
                            code,
                            format!(
                                weir_text!("测速未完成：{}", "Speed test incomplete: {}"),
                                message
                            ),
                        ));
                    }
                    if was_testing {
                        self.trigger_radial_pulse(RadialPulseKind::SonarSettle, cx);
                    }
                    self.sync_radial(cx);
                    cx.notify();
                }
            }
            "test_delays_accepted" => {
                if self.test_delays_pending_seq == Some(request_seq) {
                    self.test_delays_pending_seq = None;
                }
            }
            "set_tun_enabled" => {
                let Some(pending) =
                    take_matching_pending(&mut self.tun_toggle_pending, request_seq, |slot| {
                        slot.request_seq
                    })
                else {
                    return;
                };
                self.tun_pending = false;
                self.tun_notice = None;
                if ok {
                    self.tun_optimistic = Some(pending.target);
                    self.tun_error = None;
                    self.takeover_notice = None;
                    tracing::info!(target: "weir::tun", op, "UI action completed");
                } else {
                    tracing::warn!(target: "weir::tun", op, "UI action failed");
                    self.tun_optimistic = Some(pending.previous);
                    self.takeover_notice = None;
                    self.tun_error =
                        Some(StatusCapsuleError::action_failure(category, code, message));
                }
                self.sync_radial(cx);
                cx.notify();
            }
            "install_tun_service" | "uninstall_tun_service" | "update_tun_service" => {
                if self.tun_service_pending_seq != Some(request_seq) {
                    return;
                }
                self.tun_service_pending_seq = None;
                self.tun_pending = false;
                self.tun_notice = None;
                if ok {
                    self.tun_error = None;
                    self.takeover_notice = None;
                    tracing::info!(target: "weir::tun", op, "UI action completed");
                } else {
                    tracing::warn!(target: "weir::tun", op, "UI action failed");
                    self.tun_error =
                        Some(StatusCapsuleError::action_failure(category, code, message));
                }
                self.sync_radial(cx);
                cx.notify();
            }
            "subscription_add"
            | "subscription_import_yaml"
            | "subscription_select"
            | "local_nodes_import" => {
                if !ok {
                    self.pending_profile_notice_seq = None;
                    self.tun_notice = None;
                    self.tun_error =
                        Some(StatusCapsuleError::action_failure(category, code, message));
                    cx.notify();
                }
            }
            "subscription_delete" => {
                let Some(_pending) = take_matching_pending(
                    &mut self.subscription_delete_pending,
                    request_seq,
                    |slot| *slot,
                ) else {
                    return;
                };
                self.pending_profile_notice_seq = None;
                self.tun_notice = None;
                if ok {
                    self.tun_error = None;
                } else {
                    self.tun_error =
                        Some(StatusCapsuleError::action_failure(category, code, message));
                }
                cx.notify();
            }
            "subscription_refresh" | "subscription_set_auto" => {
                if ok {
                    self.tun_error = None;
                    self.tun_notice = None;
                } else {
                    self.tun_notice = None;
                    self.tun_error =
                        Some(StatusCapsuleError::action_failure(category, code, message));
                }
                cx.notify();
            }
            "subscription_edit" => {
                let Some(pending) = take_matching_pending(
                    &mut self.subscription_edit_pending,
                    request_seq,
                    |slot| slot.request_seq,
                ) else {
                    return;
                };
                if ok {
                    self.tun_error = None;
                    self.tun_notice = None;
                } else {
                    restore_subscription_edit_after_failure(
                        &mut self.subscription_edit_id,
                        Some(pending),
                    );
                    self.tun_notice = None;
                    self.tun_error =
                        Some(StatusCapsuleError::action_failure(category, code, message));
                }
                cx.notify();
            }
            "select_proxy" => {
                let Some(pending) =
                    take_matching_pending(&mut self.node_selection_pending, request_seq, |slot| {
                        slot.request_seq
                    })
                else {
                    return;
                };
                if ok {
                    self.tun_error = None;
                } else {
                    self.rollback_pending_node_selection(pending, cx);
                    let detail = if message.trim().is_empty() {
                        weir_text!("节点切换失败", "Node switch failed").to_string()
                    } else {
                        format!(
                            weir_text!("节点切换失败：{}", "Node switch failed: {}"),
                            message
                        )
                    };
                    self.tun_notice = None;
                    self.tun_error =
                        Some(StatusCapsuleError::action_failure(category, code, detail));
                    tracing::warn!(target: "weir::bridge", "proxy selection failed");
                }
                cx.notify();
            }
            "subscription_clear_notice" => {}
            "set_preferred_mixed_port" => {
                if ok {
                    self.tun_error = None;
                    self.tun_notice = None;
                    self.config.validating = false;
                } else {
                    self.tun_notice = None;
                    self.tun_error =
                        Some(StatusCapsuleError::action_failure(category, code, message));
                }
                cx.notify();
            }
            "set_app_whitelist" => {
                let Some(pending) =
                    take_matching_pending(&mut self.whitelist_pending, request_seq, |slot| {
                        slot.request_seq
                    })
                else {
                    return;
                };
                if ok {
                    self.tun_error = None;
                } else {
                    self.tun_notice = None;
                    self.tun_error =
                        Some(StatusCapsuleError::action_failure(category, code, message));
                    self.whitelist_pending = Some(WhitelistPending {
                        request_seq: pending.request_seq,
                        baseline: pending.baseline.clone(),
                        view: pending.baseline,
                    });
                }
                cx.notify();
            }
            _ => {}
        }
    }

    pub(super) fn apply_supervisor_snapshot(
        &mut self,
        snapshot: SupervisorSnapshot,
        cx: &mut Context<Self>,
    ) {
        self.stats_snapshots = self.stats_snapshots.wrapping_add(1);
        let first_contact = self.supervisor.is_none();
        let previous_error_seq = self.config.error_seq;
        let had_issue = self.config.issue.is_some();
        let next_issue = snapshot.config.error.as_ref().map(|issue| ConfigIssue {
            file: issue.file.clone(),
            line: issue.line,
            column: issue.column,
            summary: issue.summary.clone(),
            detail: issue.detail.clone(),
        });
        let next_seq = snapshot.config.seq;
        let config_recovered = had_issue && next_issue.is_none();
        if next_issue.is_some() && (!had_issue || previous_error_seq != next_seq) {
            self.config.dismissed_seq = None;
        }
        if next_issue.is_none() {
            self.config.dismissed_seq = None;
        }
        self.config.override_path = snapshot.override_path.clone();
        self.config.effective_path = snapshot.effective_path.clone();
        self.config.core_label = snapshot.core_label();
        self.config.local_proxy = snapshot.local_proxy();
        self.config.checked_at = snapshot.config.checked_at.clone();
        self.config.duration_ms = snapshot.config.duration_ms;
        self.config.issue = next_issue;
        self.config.error_seq = next_seq;
        self.config.core_running = snapshot.core_running && snapshot.healthy;
        self.config.slot = snapshot.slot.clone();
        self.config.last_good_at = snapshot.config.last_good_at.clone();
        if self.config.validating && next_seq != self.validate_base_seq {
            self.config.validating = false;
        }

        // Optimistic values stay visible until the snapshot confirms them or an
        // action result rolls them back.
        if let Some(pending) = self.system_proxy_pending {
            if !self.core_pending && snapshot.system_proxy.owned_by_weir == pending.target {
                self.system_proxy_pending = None;
                self.config.system_proxy_on = pending.target;
            }
        } else if !self.core_pending {
            self.config.system_proxy_on = snapshot.system_proxy.owned_by_weir;
        }
        if let Some(target) = self.tun_optimistic
            && !self.core_pending
            && snapshot.tun.enabled == target
        {
            self.tun_optimistic = None;
        }
        let mut testing_flags_changed = false;
        if !self.core_pending {
            let ready = snapshot.core_running && snapshot.healthy;
            self.proxy_on = ready;
            if !ready && (self.testing_active || self.testing_all) {
                self.testing_active = false;
                self.testing_all = false;
                self.testing_generation = None;
                testing_flags_changed = true;
            }
        }
        if let Some(pending) = self.mode_pending {
            if let Some(mode) = ProxyMode::from_api(&snapshot.mode)
                && mode == pending.target
            {
                self.mode = mode;
                self.mode_pending = None;
            }
        } else if let Some(mode) = ProxyMode::from_api(&snapshot.mode) {
            self.mode = mode;
        }
        if first_contact {
            tracing::info!(
                target: "weir::bridge",
                supervisor_pid = snapshot.supervisor_pid,
                slot = %snapshot.slot,
                mixed_port = snapshot.mixed_port,
                proxies = snapshot.data.proxies.len(),
                groups = snapshot.data.groups.len(),
                ws_traffic = snapshot.data.ws_traffic,
                ws_connections = snapshot.data.ws_connections,
                elapsed_ms = crate::start_elapsed_ms(),
                "shell connected to L1 supervisor"
            );
        }
        let external_conflict = external_conflict_notice(&snapshot);
        let newly_shown = update_external_conflict_notice(
            &mut self.external_notice,
            &mut self.external_notice_fp,
            &mut self.dismissed_external_notice_fp,
            external_conflict,
            self.settings.ignore_external_tun_conflict,
        );
        if newly_shown {
            tracing::info!(
                target: "weir::conflict",
                "external proxy or virtual adapter conflict detected"
            );
        }
        if let Some(outcome) = self.port_apply.on_snapshot(&snapshot) {
            self.apply_port_apply_outcome(outcome, cx);
        }
        if let Some(conflict) = snapshot.mixed_port_conflict {
            if self.port_conflict_notice_fp != Some(conflict) {
                self.port_conflict_notice_fp = Some(conflict);
                self.tun_error = None;
                self.tun_notice = Some(format!(
                    weir_text!(
                        "指定端口 {} 已被占用，当前本地代理已回退到 127.0.0.1:{}；请释放该端口或改设其他固定端口",
                        "Requested port {} is occupied; local proxy fell back to 127.0.0.1:{}. Free the port or choose another fixed port"
                    ),
                    conflict, snapshot.mixed_port
                ));
            }
        } else {
            self.port_conflict_notice_fp = None;
        }
        self.supervisor = Some(snapshot);
        if let Some(supervisor) = self.supervisor.as_ref() {
            let subs = &supervisor.subscriptions;
            self.last_subscription_busy = subs.busy;
            match subscription_notice_action(
                self.last_subscription_notice_seq,
                subs.notice_seq,
                &subs.last_notice,
                subs.last_notice_error,
            ) {
                SubscriptionNoticeAction::Baseline(seq)
                | SubscriptionNoticeAction::Consume(seq) => {
                    self.last_subscription_notice_seq = Some(seq);
                    self.last_subscription_notice = subs.last_notice.clone();
                }
                SubscriptionNoticeAction::Show {
                    seq,
                    message,
                    error,
                } => {
                    self.last_subscription_notice_seq = Some(seq);
                    self.last_subscription_notice = message.clone();
                    if error {
                        self.tun_notice = None;
                        self.tun_error = Some(StatusCapsuleError::new(
                            ActionCategory::Subscription,
                            "SUBSCRIPTION_FAILED",
                            message,
                        ));
                    } else {
                        self.tun_error = None;
                        self.tun_notice = Some(message);
                    }
                }
            }
            if let Some(base_seq) = self.pending_profile_notice_seq
                && supervisor.config.seq != base_seq
            {
                self.pending_profile_notice_seq = None;
            }
            if self
                .whitelist_pending
                .as_ref()
                .is_some_and(|pending| pending.view == supervisor.app_whitelist)
            {
                self.whitelist_pending = None;
            }
        }
        if self.first_snapshot_at.is_none() {
            self.first_snapshot_at = Some(Instant::now());
            tracing::info!(
                target: "weir::shell",
                elapsed_ms = crate::start_elapsed_ms(),
                "shell first snapshot ready"
            );
        }
        let shell_changed = self
            .supervisor
            .as_ref()
            .map(|supervisor| self.diff.observe_shell(supervisor))
            .unwrap_or(false);
        self.snapshot.tick = self.snapshot.tick.wrapping_add(1);
        self.snapshot.ring_phase = (self.snapshot.tick % 360) as u32;
        self.snapshot.jitter = 0;
        if let Some(supervisor) = self.supervisor.as_ref() {
            self.snapshot.traffic_down = supervisor.data.traffic_down.max(0.0);
            self.snapshot.traffic_up = supervisor.data.traffic_up.max(0.0);
        }
        let mut page_changed = false;
        if !self.mock_mode {
            if self.sync_delay_test_from_snapshot(cx) {
                testing_flags_changed = true;
            }
            page_changed = match self.page {
                Page::Overview => self.sync_overview_visible(),
                Page::Proxies => self.sync_proxies_visible(cx),
                Page::Traffic => self.sync_traffic_visible(cx),
                Page::Settings => false,
            };
        }
        self.sync_live_rate_entities(cx);
        self.sync_radial(cx);
        if config_recovered {
            self.trigger_radial_pulse(RadialPulseKind::Recover, cx);
        }
        if root_notify_needed(shell_changed, page_changed, testing_flags_changed) {
            cx.notify();
        }
    }
}

impl WeirApp {
    pub(super) fn build_group_views(&self, data: &DataPlaneSnapshot) -> Vec<GroupUi> {
        let mut views: Vec<GroupUi> = Vec::new();
        for group in &data.groups {
            let mut nodes = Vec::with_capacity(group.nodes.len());
            let mut active = 0usize;
            for (ix, proxy) in group.nodes.iter().enumerate() {
                let region = if proxy.region.trim().is_empty() {
                    infer_region(&proxy.name).to_string()
                } else {
                    normalize_region(&proxy.region).to_string()
                };
                let is_active = proxy.active || (!group.now.is_empty() && proxy.name == group.now);
                if is_active {
                    active = ix;
                }
                nodes.push(NodeInfo {
                    id: ix,
                    region,
                    group: group.name.clone(),
                    code: format!("{:02}", ix + 1),
                    name: proxy.name.clone(),
                    protocol: proxy.kind.to_uppercase(),
                    multiplier: "live".to_string(),
                    base_latency: 0,
                    timeout: false,
                    real: true,
                    tested: proxy.tested,
                    testing: false,
                    latency: proxy.latency_ms,
                });
            }
            views.push(GroupUi {
                name: group.name.clone(),
                now: group.now.clone(),
                nodes,
                active_node_id: active,
            });
        }
        if views.is_empty() && !data.proxies.is_empty() {
            let mut nodes = Vec::with_capacity(data.proxies.len());
            let mut active = 0usize;
            for (ix, proxy) in data.proxies.iter().enumerate() {
                let region = if proxy.region.trim().is_empty() {
                    infer_region(&proxy.name).to_string()
                } else {
                    normalize_region(&proxy.region).to_string()
                };
                if proxy.active {
                    active = ix;
                }
                nodes.push(NodeInfo {
                    id: ix,
                    region,
                    group: proxy.group.clone(),
                    code: format!("{:02}", ix + 1),
                    name: proxy.name.clone(),
                    protocol: proxy.kind.to_uppercase(),
                    multiplier: "live".to_string(),
                    base_latency: 0,
                    timeout: false,
                    real: true,
                    tested: proxy.tested,
                    testing: false,
                    latency: proxy.latency_ms,
                });
            }
            let name = if data.group.is_empty() {
                weir_text!("策略组", "Proxy group").to_string()
            } else {
                data.group.clone()
            };
            views.push(GroupUi {
                name,
                now: nodes
                    .get(active)
                    .map(|node| node.name.clone())
                    .unwrap_or_default(),
                nodes,
                active_node_id: active,
            });
        }
        views
    }
}

impl WeirApp {
    pub(super) fn sync_overview_visible(&mut self) -> bool {
        let Some(supervisor) = self.supervisor.take() else {
            return false;
        };
        let nodes_revision = supervisor.data.nodes_revision;
        if supervisor.data.proxies_included && self.synced_nodes_revision != nodes_revision {
            let (mut nodes, active) = primary_nodes_from_data(&supervisor.data);
            overlay_delay_results(
                &self.delay_results_cache,
                &self.delay_testing_names,
                &mut nodes,
            );
            self.nodes = nodes;
            self.active_node_id = active;
            let mut views = self.build_group_views(&supervisor.data);
            for view in &mut views {
                overlay_delay_results(
                    &self.delay_results_cache,
                    &self.delay_testing_names,
                    &mut view.nodes,
                );
            }
            let previous_name = self
                .groups
                .get(self.selected_group)
                .map(|group| group.name.clone());
            let next_selected = previous_name
                .and_then(|name| views.iter().position(|group| group.name == name))
                .unwrap_or(0)
                .min(views.len().saturating_sub(1));
            self.groups = views;
            self.selected_group = next_selected;
            self.synced_groups_revision = nodes_revision;
            self.proxies_regions = self
                .groups
                .get(self.selected_group)
                .map(|group| region_breakdown(&group.nodes))
                .unwrap_or_default()
                .into();
            self.proxies_group_summary = self
                .groups
                .iter()
                .map(|group| (group.name.clone(), group.nodes.len()))
                .collect::<Vec<_>>()
                .into();
            self.synced_nodes_revision = nodes_revision;
        }
        let fp = overview_fp(
            &self.nodes,
            self.active_node_id,
            self.testing_active,
            self.snapshot.jitter as i32,
            self.test_shift(),
        );
        self.supervisor = Some(supervisor);
        self.diff.observe_overview(fp)
    }

    pub(super) fn sync_proxies_visible(&mut self, cx: &mut Context<Self>) -> bool {
        let Some(supervisor) = self.supervisor.take() else {
            return false;
        };
        let nodes_revision = supervisor.data.nodes_revision;
        if supervisor.data.proxies_included && self.synced_groups_revision != nodes_revision {
            let mut views = self.build_group_views(&supervisor.data);
            for view in &mut views {
                overlay_delay_results(
                    &self.delay_results_cache,
                    &self.delay_testing_names,
                    &mut view.nodes,
                );
            }
            let previous_name = self
                .groups
                .get(self.selected_group)
                .map(|group| group.name.clone());
            let next_selected = previous_name
                .and_then(|name| views.iter().position(|group| group.name == name))
                .unwrap_or(0)
                .min(views.len().saturating_sub(1));
            self.groups = views;
            self.selected_group = next_selected;
            self.synced_groups_revision = nodes_revision;
            self.proxies_group_summary = self
                .groups
                .iter()
                .map(|group| (group.name.clone(), group.nodes.len()))
                .collect::<Vec<_>>()
                .into();
            if let Some(primary) = self.groups.first() {
                self.nodes = primary.nodes.clone();
                self.active_node_id = primary.active_node_id;
            } else {
                self.nodes.clear();
                self.active_node_id = 0;
            }
            self.synced_nodes_revision = nodes_revision;
            self.push_selected_group_to_delegate(cx);
        }
        let changed = self.diff.observe_proxies(
            Arc::clone(&self.proxies_group_summary),
            self.selected_group,
            Arc::clone(&self.proxies_regions),
            self.proxy_region,
            self.testing_all,
        );
        self.supervisor = Some(supervisor);
        changed
    }

    pub(super) fn sync_traffic_visible(&mut self, cx: &mut Context<Self>) -> bool {
        let Some(supervisor) = self.supervisor.take() else {
            return false;
        };
        let connections_rev = supervisor.data.connections_rev;
        let mut connections_changed = false;
        if supervisor.data.connections_included && self.synced_connections_rev != connections_rev {
            self.synced_connections_rev = connections_rev;
            connections_changed = true;
            let table = self.traffic_table.clone();
            let connections = &supervisor.data.connections;
            table.update(cx, |table, cx| {
                table.delegate_mut().apply_live(connections);
                cx.notify();
            });
        }
        if !self.synced_traffic_history {
            self.synced_traffic_history = true;
            self.ensure_history_shape();
        }
        self.append_traffic_history_sample(&supervisor.data);
        let (total, visible) = {
            let table = self.traffic_table.read(cx);
            let delegate = table.delegate();
            (delegate.total_count(), delegate.visible_count())
        };
        let fp = traffic_fp(total, visible);
        self.supervisor = Some(supervisor);
        let fp_changed = self.diff.observe_traffic(fp);
        fp_changed || connections_changed
    }

    pub(super) fn ensure_history_shape(&mut self) {
        if self.snapshot.history.len() != HISTORY_POINTS {
            self.snapshot.history = (0..HISTORY_POINTS)
                .map(|_| TrafficPoint {
                    label: String::new(),
                    down: 0.0,
                    up: 0.0,
                })
                .collect();
        }
    }

    pub(super) fn append_traffic_history_sample(&mut self, data: &DataPlaneSnapshot) {
        let down = data.traffic_down.max(0.0);
        let up = data.traffic_up.max(0.0);
        let any_activity = down > 0.0
            || up > 0.0
            || self
                .snapshot
                .history
                .iter()
                .any(|point| point.down > 0.0 || point.up > 0.0);
        if !any_activity {
            return;
        }
        self.ensure_history_shape();
        if !self.snapshot.history.is_empty() {
            self.snapshot.history.remove(0);
        }
        self.snapshot.history.push(TrafficPoint {
            label: format!("t{}", self.snapshot.tick),
            down,
            up,
        });
        self.history_rev = self.history_rev.wrapping_add(1);
    }

    pub(crate) fn push_selected_group_to_delegate(&mut self, cx: &mut Context<Self>) {
        let nodes = self
            .groups
            .get(self.selected_group)
            .map(|group| group.nodes.clone())
            .unwrap_or_default();
        self.proxies_regions = region_breakdown(&nodes).into();
        let active = self
            .groups
            .get(self.selected_group)
            .map(|group| group.active_node_id)
            .unwrap_or(0);
        if let Some(region) = self.proxy_region
            && !nodes.iter().any(|node| node.region == region)
        {
            self.proxy_region = None;
        }
        let region = self.proxy_region;
        let sort = self.proxy_sort;
        self.proxies_list.update(cx, |list, cx| {
            let delegate = list.delegate_mut();
            delegate.region = region;
            delegate.sort = sort;
            delegate.set_nodes(nodes, active);
            cx.notify();
        });
    }

    pub(super) fn apply_supervisor_offline(&mut self, reason: &str, cx: &mut Context<Self>) {
        if self.supervisor.is_some() {
            tracing::warn!(target: "weir::bridge", %reason, "L1 supervisor unreachable; shell keeps last UI state");
        }
        self.supervisor = None;
        self.config.core_running = false;
        self.config.validating = false;
        self.proxy_on = false;
        self.testing_active = false;
        self.testing_all = false;
        self.testing_generation = None;
        self.tun_pending = false;
        self.core_pending = false;
        self.mode_pending = None;
        self.node_selection_pending = None;
        self.system_proxy_pending = None;
        self.tun_optimistic = None;
        self.tun_toggle_pending = None;
        self.tun_service_pending_seq = None;
        self.core_pending_action = None;
        self.test_delays_pending_seq = None;
        self.in_flight_actions = InFlightActions::default();
        self.whitelist_pending = None;
        self.tun_notice = None;
        self.diff.reset();
        if !self.mock_mode {
            self.nodes.clear();
            self.active_node_id = 0;
            self.proxy_region = None;
            self.groups.clear();
            self.proxies_regions = Vec::new().into();
            self.proxies_group_summary = Vec::new().into();
            self.selected_group = 0;
            self.snapshot = Snapshot::empty();
            self.history_rev = self.history_rev.wrapping_add(1);
            self.synced_nodes_revision = 0;
            self.synced_groups_revision = 0;
            self.synced_connections_rev = 0;
            self.synced_traffic_history = false;
            self.delay_generation_seen = 0;
            self.delay_batch_seq_seen = 0;
            self.delay_results_cache.clear();
            self.delay_testing_names.clear();
            let table = self.traffic_table.clone();
            let snapshot = &self.snapshot;
            table.update(cx, |table, cx| {
                table.delegate_mut().apply_snapshot(snapshot);
                cx.notify();
            });
            self.proxies_list.update(cx, |list, cx| {
                let delegate = list.delegate_mut();
                delegate.region = None;
                delegate.set_nodes(Vec::new(), 0);
                cx.notify();
            });
        }
        self.sync_live_rate_entities(cx);
        self.sync_radial(cx);
        cx.notify();
    }
}

impl WeirApp {
    pub(super) fn apply_snapshot(&mut self, snapshot: Snapshot, cx: &mut Context<Self>) {
        self.snapshot = snapshot;
        self.history_rev = self.history_rev.wrapping_add(1);
        let jitter = self.snapshot.jitter as i32;

        if self.page == Page::Proxies {
            let shift = self.test_shift();
            self.proxies_list.update(cx, |list, cx| {
                let delegate = list.delegate_mut();
                delegate.jitter = jitter;
                delegate.test_shift = shift;
                delegate.apply_filter();
                cx.notify();
            });
        }
        if self.page == Page::Traffic {
            let table = self.traffic_table.clone();
            let snapshot = &self.snapshot;
            table.update(cx, |table, cx| {
                table.delegate_mut().apply_snapshot(snapshot);
                cx.notify();
            });
        }
        self.sync_live_rate_entities(cx);
        self.sync_radial(cx);
        cx.notify();
    }
}
