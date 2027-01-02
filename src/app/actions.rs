use super::*;

impl WeirApp {
    pub(crate) fn dismiss_status_capsule(&mut self, cx: &mut Context<Self>) {
        self.tun_error = None;
        self.tun_notice = None;
        self.takeover_notice = None;
        dismiss_external_conflict_notice(
            &mut self.external_notice,
            &mut self.external_notice_fp,
            &mut self.dismissed_external_notice_fp,
        );
        self.version_notice = None;
        self.port_conflict_notice_fp = None;
        cx.notify();
    }

    pub(crate) fn copy_capsule_error(
        &mut self,
        key: &'static str,
        title: &str,
        message: &str,
        detail: Option<&str>,
        code: &str,
        cx: &mut Context<Self>,
    ) {
        let text = crate::error_copy::format_error_copy(title, message, detail, code);
        cx.write_to_clipboard(ClipboardItem::new_string(text));
        let generation = self.notice_copy.mark(key, Instant::now());
        cx.notify();
        cx.spawn(async move |this, cx| {
            cx.background_executor()
                .timer(Duration::from_millis(crate::error_copy::COPIED_FEEDBACK_MS))
                .await;
            let _ = this.update(cx, |app, cx| {
                if app.notice_copy.clear_if(key, generation) {
                    cx.notify();
                }
            });
        })
        .detach();
    }

    pub(crate) fn capsule_copied(&self, key: &str) -> bool {
        self.notice_copy.is_copied(key, Instant::now())
    }

    pub(crate) fn tun_error_code_text(&self) -> &str {
        capsule_error_code(self.tun_error.as_ref())
    }

    pub(crate) fn next_action_seq(&mut self) -> u64 {
        self.action_seq = self.action_seq.wrapping_add(1);
        self.action_seq
    }

    pub(crate) fn begin_in_flight_action(&mut self, op: &'static str) -> Option<u64> {
        let request_seq = self.next_action_seq();
        self.in_flight_actions
            .try_begin(op, request_seq, Instant::now(), IN_FLIGHT_ACTION_TIMEOUT)
            .then_some(request_seq)
    }

    pub(crate) fn palette_nodes_caption(&self) -> String {
        let node_count = self.nodes.len();
        let groups_fresh = self
            .supervisor
            .as_ref()
            .is_none_or(|snapshot| snapshot.data.nodes_revision == self.synced_groups_revision);
        let group_count = (groups_fresh && !self.groups.is_empty()).then_some(self.groups.len());
        crate::command::command_nodes_caption(node_count, group_count)
    }

    pub(crate) fn test_shift(&self) -> i32 {
        ((self.test_nonce as i32 * 7) % 9) - 4
    }

    pub(crate) fn testing_progress(&self) -> Option<f32> {
        if !self.testing_active {
            return None;
        }
        if !self.mock_mode {
            if let Some(supervisor) = self.supervisor.as_ref() {
                let delay = &supervisor.data.delay_test;
                if delay.running && delay.total > 0 {
                    return Some((delay.done as f32 / delay.total as f32).clamp(0.04, 1.0));
                }
            }
            return Some(0.04);
        }
        let ticks = self.snapshot.tick.saturating_sub(self.test_start_tick) as f32;
        Some((0.12 + ticks * 0.24).min(0.92))
    }
}

impl WeirApp {
    pub(crate) fn start_tun_enable(&mut self, enabled: bool, cx: &mut Context<Self>) {
        if self.runtime_read_only {
            cx.notify();
            return;
        }
        if self.tun_pending || self.core_pending {
            return;
        }
        if self.supervisor.is_none() {
            self.tun_error = Some(StatusCapsuleError::new(
                ActionCategory::Tun,
                "SUPERVISOR_OFFLINE",
                weir_text!(
                    "后台核心离线，无法切换虚拟网卡",
                    "Background core offline; cannot toggle the virtual adapter"
                ),
            ));
            cx.notify();
            return;
        }
        let previous = self.tun_enabled();
        let request_seq = self.next_action_seq();
        self.tun_pending = true;
        self.tun_toggle_pending = Some(TunTogglePending {
            request_seq,
            previous,
            target: enabled,
        });
        self.tun_optimistic = Some(enabled);
        self.tun_error = None;
        self.takeover_notice = None;
        self.tun_notice = Some(if enabled {
            weir_text!(
                "正在开启虚拟网卡并交接后台核心…",
                "Enabling the virtual adapter and handing over the core…"
            )
            .to_string()
        } else {
            weir_text!(
                "正在关闭虚拟网卡并恢复普通模式…",
                "Disabling the virtual adapter and restoring normal mode…"
            )
            .to_string()
        });
        self.bridge.send(BridgeCommand::SetTunEnabled {
            enabled,
            request_seq,
        });
        self.trigger_radial_pulse(
            if enabled {
                RadialPulseKind::TakeoverOn
            } else {
                RadialPulseKind::TakeoverOff
            },
            cx,
        );
        self.sync_radial(cx);
        cx.notify();
    }

    pub(crate) fn begin_install_tun(&mut self, cx: &mut Context<Self>) {
        if self.tun_pending || self.supervisor.is_none() {
            return;
        }
        let request_seq = self.next_action_seq();
        self.tun_pending = true;
        self.tun_service_pending_seq = Some(request_seq);
        self.tun_error = None;
        self.tun_notice = Some(
            weir_text!(
                "已请求管理员授权：请在“用户账户控制”窗口核对“Weir TUN Service”并点击“是”…",
                "Admin authorization requested: verify \"Weir TUN Service\" in the User Account Control prompt and click Yes…"
            )
            .to_string(),
        );
        self.bridge
            .send(BridgeCommand::InstallTunService { request_seq });
        cx.notify();
    }

    pub(crate) fn begin_update_tun(&mut self, cx: &mut Context<Self>) {
        if self.tun_pending || self.supervisor.is_none() {
            return;
        }
        let request_seq = self.next_action_seq();
        self.tun_pending = true;
        self.tun_service_pending_seq = Some(request_seq);
        self.tun_error = None;
        self.tun_notice = Some(
            weir_text!(
                "已请求管理员授权：请在“用户账户控制”窗口核对“Weir TUN Service”并点击“是”…",
                "Admin authorization requested: verify \"Weir TUN Service\" in the User Account Control prompt and click Yes…"
            )
            .to_string(),
        );
        self.bridge
            .send(BridgeCommand::UpdateTunService { request_seq });
        cx.notify();
    }

    pub(crate) fn begin_uninstall_tun(&mut self, cx: &mut Context<Self>) {
        if self.tun_pending || self.supervisor.is_none() {
            return;
        }
        let request_seq = self.next_action_seq();
        self.tun_pending = true;
        self.tun_service_pending_seq = Some(request_seq);
        self.tun_error = None;
        self.tun_notice = Some(
            weir_text!(
                "正在关闭虚拟网卡；随后会弹出管理员授权窗口（卸载 Weir TUN Service，请点击“是”）…",
                "Disabling the virtual adapter; an admin prompt will follow to remove Weir TUN Service (click Yes)…"
            )
            .to_string(),
        );
        self.bridge
            .send(BridgeCommand::UninstallTunService { request_seq });
        cx.notify();
    }
}

impl WeirApp {
    pub(crate) fn begin_delay_testing(&mut self, names: Vec<String>, cx: &mut Context<Self>) {
        self.delay_testing_names = names.into_iter().collect();
        self.delay_results_cache.clear();
        self.delay_batch_seq_seen = 0;
        self.apply_delay_testing_flags(cx);
    }

    pub(crate) fn clear_delay_testing_flags(&mut self, cx: &mut Context<Self>) {
        self.delay_testing_names.clear();
        self.apply_delay_testing_flags(cx);
    }

    pub(super) fn apply_delay_testing_flags(&mut self, cx: &mut Context<Self>) {
        let names = self.delay_testing_names.clone();
        let apply = |nodes: &mut Vec<NodeInfo>| {
            for node in nodes.iter_mut() {
                if names.contains(&node.name) {
                    node.tested = false;
                    node.testing = true;
                    node.latency = None;
                } else if node.testing {
                    node.testing = false;
                }
            }
        };
        apply(&mut self.nodes);
        for group in &mut self.groups {
            apply(&mut group.nodes);
        }
        let list = self.proxies_list.clone();
        list.update(cx, |list, cx| {
            let delegate = list.delegate_mut();
            for node in delegate.nodes.iter_mut() {
                if names.contains(&node.name) {
                    node.tested = false;
                    node.testing = true;
                    node.latency = None;
                } else if node.testing {
                    node.testing = false;
                }
            }
            delegate.apply_filter();
            cx.notify();
        });
    }

    pub(super) fn sync_delay_test_from_snapshot(&mut self, cx: &mut Context<Self>) -> bool {
        let Some(delay) = self
            .supervisor
            .as_ref()
            .map(|supervisor| supervisor.data.delay_test.clone())
        else {
            return false;
        };
        let generation_changed = delay.generation != self.delay_generation_seen;
        if generation_changed {
            self.delay_generation_seen = delay.generation;
            self.delay_batch_seq_seen = 0;
            self.delay_results_cache.clear();
            if !self.delay_testing_names.is_empty() {
                self.apply_delay_testing_flags(cx);
            }
            if self.testing_active && self.testing_generation.is_none() {
                self.testing_generation = Some(delay.generation);
            }
        }
        let batch_is_new = !delay.results.is_empty()
            && (generation_changed || delay.batch_seq != self.delay_batch_seq_seen);
        if batch_is_new {
            self.delay_batch_seq_seen = delay.batch_seq;
            self.apply_delay_batch(&delay.results, cx);
        }
        let bound =
            self.testing_generation.is_some() && self.testing_generation == Some(delay.generation);
        if bound && !delay.running && (self.testing_active || self.testing_all) {
            let was_testing = self.testing_active;
            self.testing_active = false;
            self.testing_all = false;
            self.testing_generation = None;
            self.clear_delay_testing_flags(cx);
            if was_testing {
                self.trigger_radial_pulse(RadialPulseKind::SonarSettle, cx);
            }
            return true;
        }
        false
    }

    pub(super) fn apply_delay_batch(
        &mut self,
        results: &std::collections::BTreeMap<String, Option<u16>>,
        cx: &mut Context<Self>,
    ) {
        for (name, value) in results {
            self.delay_testing_names.remove(name);
            self.delay_results_cache
                .insert(name.clone(), value.filter(|ms| *ms > 0));
        }
        let apply = |nodes: &mut Vec<NodeInfo>| {
            for node in nodes.iter_mut() {
                if let Some(value) = results.get(&node.name) {
                    node.tested = true;
                    node.testing = false;
                    node.latency = value.filter(|ms| *ms > 0);
                }
            }
        };
        apply(&mut self.nodes);
        for group in &mut self.groups {
            apply(&mut group.nodes);
        }
        if self.page == Page::Proxies {
            let list = self.proxies_list.clone();
            list.update(cx, |list, cx| {
                let delegate = list.delegate_mut();
                for node in delegate.nodes.iter_mut() {
                    if let Some(value) = results.get(&node.name) {
                        node.tested = true;
                        node.testing = false;
                        node.latency = value.filter(|ms| *ms > 0);
                    }
                }
                delegate.apply_filter();
                cx.notify();
            });
        }
    }
}

impl WeirApp {
    pub(crate) fn dismiss_rollback_notice(&mut self, cx: &mut Context<Self>) {
        self.rollback_notice = None;
        cx.notify();
    }
}

impl WeirApp {
    pub(crate) fn apply_active_node(&mut self, node_id: usize, cx: &mut Context<Self>) {
        if let Some(group) = self.groups.get_mut(self.selected_group) {
            if node_id >= group.nodes.len() {
                return;
            }
            group.active_node_id = node_id;
            group.now = group.nodes[node_id].name.clone();
        }
        if self.selected_group == 0 {
            if node_id >= self.nodes.len() {
                return;
            }
            self.active_node_id = node_id;
        }
        if self.mock_mode {
            self.testing_active = false;
        }
        let shift = self.test_shift();
        self.proxies_list.update(cx, |list, cx| {
            let delegate = list.delegate_mut();
            delegate.active_node_id = node_id;
            delegate.test_shift = shift;
            cx.notify();
        });
        cx.notify();
    }

    pub(super) fn rollback_pending_node_selection(
        &mut self,
        pending: NodeSelectionPending,
        cx: &mut Context<Self>,
    ) {
        rollback_node_selection_state(&mut self.groups, &mut self.active_node_id, pending);
        if self.selected_group == pending.group_index {
            let active = self
                .groups
                .get(pending.group_index)
                .map(|group| group.active_node_id)
                .unwrap_or(pending.previous_node_id);
            let shift = self.test_shift();
            self.proxies_list.update(cx, |list, cx| {
                let delegate = list.delegate_mut();
                delegate.active_node_id = active;
                delegate.test_shift = shift;
                cx.notify();
            });
        }
        let _ = pending.target_node_id;
        cx.notify();
    }

    pub(crate) fn select_node(
        &mut self,
        node_id: usize,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let changed = self.active_node_id != node_id
            || self
                .groups
                .get(self.selected_group)
                .map(|group| group.active_node_id != node_id)
                .unwrap_or(false);
        if self.mock_mode {
            self.apply_active_node(node_id, cx);
        } else if let Some(group) = self.groups.get(self.selected_group) {
            let Some(node) = group.nodes.get(node_id).cloned() else {
                return;
            };
            let group_name = group.name.clone();
            let previous_node_id = group.active_node_id;
            let previous_active_node_id = self.active_node_id;
            let group_index = self.selected_group;
            let request_seq = self.next_action_seq();
            self.node_selection_pending = Some(NodeSelectionPending {
                request_seq,
                group_index,
                previous_node_id,
                previous_active_node_id,
                target_node_id: node_id,
            });
            self.bridge.send(BridgeCommand::SelectProxy {
                group: group_name,
                name: node.name.clone(),
                request_seq,
            });
            self.apply_active_node(node_id, cx);
        }
        if changed {
            self.trigger_radial_pulse(RadialPulseKind::NodeSwitch, cx);
        }
        self.sync_proxy_list_selection(window, cx);
    }

    pub(crate) fn set_selected_group(
        &mut self,
        index: usize,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if index >= self.groups.len() || index == self.selected_group {
            return;
        }
        self.selected_group = index;
        self.proxy_region = None;
        self.push_selected_group_to_delegate(cx);
        self.sync_proxy_list_selection(window, cx);
        cx.notify();
    }

    pub(crate) fn close_connection(&mut self, conn_id: String, cx: &mut Context<Self>) {
        if !self.mock_mode {
            self.bridge.send(BridgeCommand::CloseConnection(conn_id));
        }
        cx.notify();
    }

    pub(crate) fn set_mode(&mut self, mode: ProxyMode, cx: &mut Context<Self>) {
        if self.mode == mode {
            return;
        }
        let previous = self.mode;
        self.mode = mode;
        if self.supervisor.is_some() && !self.mock_mode {
            let request_seq = self.next_action_seq();
            self.mode_pending = Some(ModePending {
                request_seq,
                previous,
                target: mode,
            });
            self.bridge.send(BridgeCommand::SetMode {
                mode: mode.api().to_string(),
                request_seq,
            });
        }
        let pulse = match mode {
            ProxyMode::Rule => RadialPulseKind::ModeRule,
            ProxyMode::Global => RadialPulseKind::ModeGlobal,
            ProxyMode::Direct => RadialPulseKind::ModeDirect,
        };
        self.trigger_radial_pulse(pulse, cx);
        self.sync_radial(cx);
        cx.notify();
    }

    pub(crate) fn set_system_proxy_enabled(
        &mut self,
        on: bool,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.runtime_read_only {
            cx.notify();
            return;
        }
        if self.core_pending || self.tun_pending {
            return;
        }
        self.takeover_notice = None;
        self.tun_error = None;
        let previous = self.config.system_proxy_on;
        self.config.system_proxy_on = on;
        if self.supervisor.is_some() && !self.mock_mode {
            let request_seq = self.next_action_seq();
            self.system_proxy_pending = Some(SystemProxyPending {
                request_seq,
                previous,
                target: on,
            });
            self.tun_notice = Some(
                if on {
                    weir_text!("正在开启系统代理…", "Enabling the system proxy…")
                } else {
                    weir_text!("正在还原系统代理…", "Restoring the system proxy…")
                }
                .to_string(),
            );
            self.bridge.send(BridgeCommand::SetSystemProxy {
                enabled: on,
                request_seq,
            });
        }
        self.trigger_radial_pulse(
            if on {
                RadialPulseKind::TakeoverOn
            } else {
                RadialPulseKind::TakeoverOff
            },
            cx,
        );
        self.sync_radial(cx);
        cx.notify();
    }

    pub(crate) fn set_proxy(&mut self, on: bool, _window: &mut Window, cx: &mut Context<Self>) {
        if self.runtime_read_only {
            cx.notify();
            return;
        }
        if self.proxy_on != on {
            self.proxy_on = on;
            self.config.system_proxy_on = on;
            if !on {
                self.testing_active = false;
            }
            cx.notify();
        }
    }

    /// Master switch: pauses/resumes the local core and, via L1 memory,
    /// restores the previous takeover mode in one click.
    pub(crate) fn toggle_core(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.runtime_read_only {
            cx.notify();
            return;
        }
        if self.core_pending || self.tun_pending {
            return;
        }
        let resuming = !self.proxy_on;
        if self.supervisor.is_some() && !self.mock_mode {
            let previous_proxy_on = self.proxy_on;
            let previous_system_proxy_on = self.config.system_proxy_on;
            let previous_tun_optimistic = self.tun_optimistic;
            let request_seq = self.next_action_seq();
            self.core_pending = true;
            self.core_pending_action = Some(CorePending {
                request_seq,
                previous_proxy_on,
                previous_system_proxy_on,
                previous_tun_optimistic,
            });
            self.takeover_notice = None;
            self.tun_error = None;
            let tun_on = self.tun_enabled();
            let system_proxy_on = self.config.system_proxy_on;
            let message = if resuming {
                match self.takeover_memory() {
                    Some(TakeoverMemory::Tun) => {
                        weir_text!(
                            "正在恢复核心与虚拟网卡…",
                            "Resuming the core and virtual adapter…"
                        )
                    }
                    Some(TakeoverMemory::SystemProxy) => {
                        weir_text!(
                            "正在恢复核心与系统代理…",
                            "Resuming the core and system proxy…"
                        )
                    }
                    None => weir_text!("正在恢复本地核心…", "Resuming the local core…"),
                }
            } else if tun_on {
                weir_text!(
                    "正在安全回收虚拟网卡并暂停核心…",
                    "Safely releasing the virtual adapter and pausing the core…"
                )
            } else if system_proxy_on {
                weir_text!(
                    "正在还原系统代理并暂停核心…",
                    "Restoring the system proxy and pausing the core…"
                )
            } else {
                weir_text!("正在暂停本地核心…", "Pausing the local core…")
            };
            self.tun_notice = Some(message.to_string());
            self.proxy_on = resuming;
            if !resuming {
                self.config.system_proxy_on = false;
                if tun_on {
                    self.tun_optimistic = Some(false);
                }
            }
            self.bridge.send(BridgeCommand::SetCoreEnabled {
                enabled: resuming,
                request_seq,
            });
            self.trigger_radial_pulse(
                if resuming {
                    RadialPulseKind::TakeoverOn
                } else {
                    RadialPulseKind::TakeoverOff
                },
                cx,
            );
            self.sync_radial(cx);
            cx.notify();
        } else {
            self.set_proxy(!self.proxy_on, window, cx);
            self.trigger_radial_pulse(
                if resuming {
                    RadialPulseKind::TakeoverOn
                } else {
                    RadialPulseKind::TakeoverOff
                },
                cx,
            );
            self.sync_radial(cx);
        }
    }

    pub(crate) fn go_to_page(&mut self, page: Page, window: &mut Window, cx: &mut Context<Self>) {
        if self.page == page {
            return;
        }
        self.page = page;
        self.page_fade_seq = self.page_fade_seq.wrapping_add(1);
        let (need_proxies, need_connections) = page_data_needs(page);
        self.bridge.set_data_needs(need_proxies, need_connections);
        match page {
            Page::Proxies => {
                let jitter = self.snapshot.jitter as i32;
                let shift = self.test_shift();
                let list = self.proxies_list.clone();
                list.update(cx, |list, cx| {
                    let delegate = list.delegate_mut();
                    delegate.jitter = jitter;
                    delegate.test_shift = shift;
                    cx.notify();
                });
                if self.mock_mode {
                    self.push_selected_group_to_delegate(cx);
                } else {
                    let _ = self.sync_proxies_visible(cx);
                    // Entering the node page must reflect latency/testing state
                    // that changed while another page was active. On a first
                    // visit groups are empty until the forced snapshot lands.
                    if !self.groups.is_empty() {
                        self.push_selected_group_to_delegate(cx);
                    }
                }
                let list = self.proxies_list.clone();
                list.update(cx, |list, cx| {
                    list.delegate_mut().ensure_view();
                    cx.notify();
                });
                self.sync_proxy_list_selection(window, cx);
            }
            Page::Traffic => {
                if self.mock_mode {
                    let table = self.traffic_table.clone();
                    let snapshot = &self.snapshot;
                    table.update(cx, |table, cx| {
                        table.delegate_mut().apply_snapshot(snapshot);
                        table.refresh(cx);
                        cx.notify();
                    });
                } else {
                    self.synced_traffic_history = false;
                    let _ = self.sync_traffic_visible(cx);
                    let table = self.traffic_table.clone();
                    table.update(cx, |table, cx| {
                        table.delegate_mut().ensure_view();
                        table.refresh(cx);
                        cx.notify();
                    });
                }
            }
            Page::Overview => {
                if !self.mock_mode {
                    let _ = self.sync_overview_visible();
                }
            }
            Page::Settings => self.ensure_autostart_probe(cx),
        }
        self.sync_live_rate_entities(cx);
        self.sync_radial(cx);
        cx.notify();
    }

    pub(crate) fn test_active_node(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !latency_test_allowed(self.testing_active, !self.nodes.is_empty()) {
            return;
        }
        if !self.mock_mode {
            let Some(node) = self
                .nodes
                .get(self.active_node_id)
                .filter(|node| !is_informational_node(&node.name))
                .cloned()
            else {
                return;
            };
            self.testing_active = true;
            self.testing_all = false;
            self.testing_generation = None;
            self.test_start_tick = self.snapshot.tick;
            self.begin_delay_testing(vec![node.name.clone()], cx);
            let request_seq = self.next_action_seq();
            self.test_delays_pending_seq = Some(request_seq);
            self.bridge.send(BridgeCommand::TestDelays {
                names: vec![node.name.clone()],
                request_seq,
            });
            self.trigger_radial_pulse(RadialPulseKind::Sonar, cx);
            self.sync_radial(cx);
            cx.notify();
            return;
        }
        self.testing_active = true;
        self.test_start_tick = self.snapshot.tick;
        self.trigger_radial_pulse(RadialPulseKind::Sonar, cx);
        self.sync_radial(cx);
        cx.notify();

        cx.spawn_in(window, async move |this, cx| {
            smol::Timer::after(Duration::from_millis(900)).await;
            let _ = this.update_in(cx, |app, window, cx| {
                if !app.testing_active {
                    return;
                }
                app.testing_active = false;
                app.test_nonce = app.test_nonce.wrapping_add(1);
                let shift = app.test_shift();
                app.proxies_list.update(cx, |list, cx| {
                    list.delegate_mut().test_shift = shift;
                    cx.notify();
                });
                let node = app.nodes.get(app.active_node_id);
                let latency = node.and_then(|node| {
                    node.latency_ms(app.snapshot.jitter as i32, shift)
                        .map(|ms| format!("{} ms", ms))
                        .or_else(|| Some(weir_text!("超时", "Timeout").to_string()))
                });
                if let (Some(node), Some(latency)) = (node, latency) {
                    window.push_notification(
                        Notification::new()
                            .title(weir_text!("延迟已刷新", "Latency refreshed"))
                            .message(format!("{} · {}", node.code, latency))
                            .autohide(true),
                        cx,
                    );
                }
                app.trigger_radial_pulse(RadialPulseKind::SonarSettle, cx);
                app.sync_radial(cx);
                cx.notify();
            });
        })
        .detach();
    }

    pub(crate) fn on_open_command_action(
        &mut self,
        _: &OpenCommandPalette,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !crate::command::command_palette_open_allowed(
            self.console.is_some(),
            window.has_active_dialog(cx),
        ) {
            return;
        }
        self.open_command_palette(window, cx);
    }

    pub(super) fn navigate_shortcut(
        &mut self,
        page: Page,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.console.is_some() || window.has_active_dialog(cx) {
            return;
        }
        self.go_to_page(page, window, cx);
    }

    pub(crate) fn on_go_overview(
        &mut self,
        _: &GoOverview,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.navigate_shortcut(Page::Overview, window, cx);
    }

    pub(crate) fn on_go_proxies(
        &mut self,
        _: &GoProxies,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.navigate_shortcut(Page::Proxies, window, cx);
    }

    pub(crate) fn on_go_traffic(
        &mut self,
        _: &GoTraffic,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.navigate_shortcut(Page::Traffic, window, cx);
    }

    pub(crate) fn on_go_settings(
        &mut self,
        _: &GoSettings,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.navigate_shortcut(Page::Settings, window, cx);
    }
}
