use super::*;

pub(crate) fn update_card_loader_mode(card: &UpdateCardState) -> Option<DotMatrixMode> {
    match card {
        UpdateCardState::Downloading { verifying, .. } => Some(if *verifying {
            DotMatrixMode::VerifyPulse
        } else {
            DotMatrixMode::DownloadRipple
        }),
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ConsoleLoaderPlan {
    pub running: bool,
    pub visible: bool,
}

pub(crate) fn console_loader_plan(
    console_open: bool,
    running: bool,
    paused: bool,
) -> ConsoleLoaderPlan {
    let visible = console_open && !paused;
    ConsoleLoaderPlan {
        running: visible && running,
        visible,
    }
}

pub(crate) fn is_compact(window: &Window) -> bool {
    let viewport = window.viewport_size();
    viewport.width < px(960.) || viewport.height < px(700.)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WindowCloseAction {
    ExitUiKeepDaemon,
    FullExit,
}

pub(crate) fn window_close_action(explicit_quit: bool, tray_ready: bool) -> WindowCloseAction {
    if explicit_quit || !tray_ready {
        WindowCloseAction::FullExit
    } else {
        WindowCloseAction::ExitUiKeepDaemon
    }
}

pub(crate) fn on_app_quit_should_notify_l1(
    close_action: Option<WindowCloseAction>,
    explicit_full_exit: bool,
) -> bool {
    explicit_full_exit || matches!(close_action, Some(WindowCloseAction::FullExit))
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum PresentationWindowAction {
    Present,
    Resize(f32, f32),
}

fn window_work_area(window: &Window, cx: &App) -> Option<(f32, f32)> {
    let display = window.display(cx).or_else(|| cx.primary_display())?;
    let bounds = display.visible_bounds();
    let width = bounds.size.width.as_f32();
    let height = bounds.size.height.as_f32();
    (width.is_finite() && height.is_finite() && width > 0.0 && height > 0.0)
        .then_some((width, height))
}

pub(crate) fn presentation_window_action(
    width: f32,
    height: f32,
    last_valid: Option<(f32, f32)>,
    work_area: Option<(f32, f32)>,
) -> PresentationWindowAction {
    if weir_contract::instance::main_window_size_valid_for_work_area(width, height, work_area) {
        return PresentationWindowAction::Present;
    }
    let (recovered_width, recovered_height) =
        weir_contract::instance::recover_main_window_size_for_work_area(
            width, height, last_valid, work_area,
        )
        .unwrap_or((
            weir_contract::instance::MAIN_WINDOW_DEFAULT_WIDTH,
            weir_contract::instance::MAIN_WINDOW_DEFAULT_HEIGHT,
        ));
    PresentationWindowAction::Resize(recovered_width, recovered_height)
}

impl WeirApp {
    pub(crate) fn new(window: &mut Window, cx: &mut Context<Self>, launch: LaunchOptions) -> Self {
        let system_reduce_motion = cx.reduce_motion();
        let focus_handle = cx.focus_handle();
        let prefs = StoredPrefs::load();
        let settings = SettingsState {
            reduce_motion: prefs.reduce_motion,
            start_minimized: prefs.start_minimized,
            update_mode: prefs.update_mode.clone(),
            update_channel: prefs.effective_update_channel(),
            autostart_mode: prefs.effective_autostart_mode(),
            agent_control: prefs.agent_control,
            show_dev_bug_button: prefs.show_dev_bug_button,
            ignore_external_tun_conflict: prefs.ignore_external_tun_conflict,
        };
        let qa_subscription_mode = if launch.mock {
            std::env::var("WEIR_QA_SUBSCRIPTION_MODE").ok()
        } else {
            None
        };
        let qa_mock_subscription = qa_subscription_mode
            .as_deref()
            .and_then(crate::mock::qa_mock_subscription);
        let qa_mock_subscription_error = qa_subscription_mode
            .as_deref()
            .and_then(crate::mock::qa_mock_subscription_error);
        let qa_mock_long_error = if launch.mock
            && std::env::var("WEIR_QA_NOTICE").ok().as_deref() == Some("long_error")
        {
            Some(crate::mock::qa_long_error_message())
        } else {
            None
        };
        let (initial, mock_rx, nodes, active_node_id, initial_proxy_on) = if launch.mock {
            let nodes = build_nodes();
            let active = launch
                .node_id
                .unwrap_or(0)
                .min(nodes.len().saturating_sub(1));
            let qa_traffic = std::env::var("WEIR_QA_TRAFFIC_MODE").ok();
            if let Some(snapshot) = qa_traffic
                .as_deref()
                .and_then(crate::mock::qa_traffic_snapshot)
            {
                (snapshot, None, nodes, active, true)
            } else {
                let (initial, rx) = spawn_mock(MockState::new());
                (initial, Some(rx), nodes, active, true)
            }
        } else {
            (Snapshot::empty(), None, Vec::new(), 0, false)
        };
        let groups = if launch.mock {
            vec![GroupUi {
                name: weir_text!("模拟节点", "Mock nodes").to_string(),
                now: nodes
                    .get(active_node_id)
                    .map(|node| node.name.clone())
                    .unwrap_or_default(),
                nodes: nodes.clone(),
                active_node_id,
            }]
        } else {
            Vec::new()
        };
        let initial_regions: Arc<[(&'static str, usize)]> = groups
            .first()
            .map(|group| region_breakdown(&group.nodes))
            .unwrap_or_default()
            .into();
        let initial_group_summary: Arc<[(String, usize)]> = groups
            .iter()
            .map(|group| (group.name.clone(), group.nodes.len()))
            .collect::<Vec<_>>()
            .into();
        let weak_app = cx.weak_entity();

        let mut delegate = ProxiesDelegate::new(nodes.clone(), active_node_id, weak_app.clone());
        delegate.jitter = initial.jitter as i32;
        let initial_position = delegate.active_position();
        let proxies_list = cx.new(|cx| ListState::new(delegate, window, cx));
        proxies_list.update(cx, |list, cx| {
            list.set_selected_index(
                initial_position.map(|row| IndexPath::default().row(row)),
                window,
                cx,
            );
        });

        let proxies_search = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder(weir_text!("搜索节点或地区…", "Search nodes or regions…"))
        });

        let traffic_filter = cx.new(|cx| {
            InputState::new(window, cx).placeholder(weir_text!(
                "筛选主机、进程或规则…",
                "Filter hosts, processes, or rules…"
            ))
        });

        let feedback_summary = cx.new(|cx| {
            InputState::new(window, cx).placeholder(weir_text!(
                "用一两句话说明发生了什么…",
                "Describe what happened in a sentence or two…"
            ))
        });
        let feedback_steps = cx.new(|cx| {
            InputState::new(window, cx).placeholder(weir_text!(
                "例如：1. 打开软件 2. 点击… 3. 看到…",
                "e.g. 1. Open the app 2. Click… 3. See…"
            ))
        });
        let onboarding_url_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder(weir_text!(
                "粘贴订阅链接、节点 URI 或 YAML…",
                "Paste subscription URL, node URI, or YAML…"
            ))
        });
        let subscription_url_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder(weir_text!(
                "粘贴订阅链接或节点 URI…",
                "Paste subscription URL or node URI…"
            ))
        });
        let subscription_edit_remark_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder(weir_text!("订阅备注名称…", "Subscription remark…"))
        });
        let subscription_edit_url_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder(weir_text!(
                "输入新的订阅链接（留空则保持不变）…",
                "Enter a new subscription URL (leave blank to keep current)…"
            ))
        });
        let whitelist_path_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder(weir_text!(
                "输入应用名、.exe 或目录路径…",
                "App name, .exe or folder path…"
            ))
        });
        let mixed_port_input =
            cx.new(|cx| InputState::new(window, cx).placeholder(mixed_port_placeholder()));
        let uwp_search = cx.new(|cx| {
            InputState::new(window, cx).placeholder(weir_text!(
                "搜索 UWP 应用名、包族或 SID…",
                "Search UWP name, family, or SID…"
            ))
        });

        let traffic_compact = is_compact(window);
        let rate_readout = cx.new(|_| RateReadout::new(traffic_compact, weak_app.clone()));
        let traffic_chart = cx.new(|_| TrafficChart::new(traffic_compact));
        let traffic_table = cx.new(|cx| {
            TableState::new(
                ConnectionsDelegate::new(&initial, weak_app.clone(), traffic_compact),
                window,
                cx,
            )
            .col_movable(false)
            .col_resizable(false)
            .sortable(false)
            .col_selectable(false)
            .cell_selectable(false)
        });

        let command_state = cx.new(|cx| CommandState::new(window, cx));

        let mut subscriptions = Vec::new();
        let proxy_search_source = proxies_search.clone();
        subscriptions.push(cx.subscribe_in(
            &proxies_search,
            window,
            move |this: &mut WeirApp, _, event: &InputEvent, window, cx| {
                if matches!(event, InputEvent::Change) {
                    let query = proxy_search_source.read(cx).value().to_string();
                    this.set_proxy_query(query, window, cx);
                }
            },
        ));

        let traffic_filter_source = traffic_filter.clone();
        subscriptions.push(cx.subscribe_in(
            &traffic_filter,
            window,
            move |this: &mut WeirApp, _, event: &InputEvent, window, cx| {
                if matches!(event, InputEvent::Change) {
                    let query = traffic_filter_source.read(cx).value().to_string();
                    this.set_connection_filter(query, window, cx);
                }
            },
        ));

        subscriptions.push(cx.subscribe_in(
            &feedback_summary,
            window,
            move |this: &mut WeirApp, _, event: &InputEvent, _window, cx| {
                if matches!(event, InputEvent::Change) {
                    this.feedback_copied = false;
                    this.feedback_status = None;
                    cx.notify();
                }
            },
        ));
        subscriptions.push(cx.subscribe_in(
            &feedback_steps,
            window,
            move |this: &mut WeirApp, _, event: &InputEvent, _window, cx| {
                if matches!(event, InputEvent::Change) {
                    this.feedback_copied = false;
                    this.feedback_status = None;
                    cx.notify();
                }
            },
        ));

        let uwp_search_source = uwp_search.clone();
        subscriptions.push(cx.subscribe_in(
            &uwp_search,
            window,
            move |this: &mut WeirApp, _, event: &InputEvent, _window, cx| {
                if matches!(event, InputEvent::Change) {
                    this.uwp.query = uwp_search_source.read(cx).value().to_string();
                    cx.notify();
                }
            },
        ));

        subscriptions.push(cx.subscribe_in(
            &proxies_list,
            window,
            move |this: &mut WeirApp, _, event: &ListEvent, window, cx| {
                if let ListEvent::Confirm(ix) = event {
                    let node_id = this.proxies_list.read(cx).delegate().node_id_at(*ix);
                    if let Some(node_id) = node_id {
                        this.select_node(node_id, window, cx);
                    }
                }
            },
        ));

        subscriptions.push(cx.observe_window_visibility(
            window,
            |this: &mut WeirApp, visibility, window, cx| {
                let visible = matches!(visibility, WindowVisibility::Visible);
                this.set_window_visible(visible, cx);
                this.sync_dot_matrix_loaders(window, cx);
            },
        ));

        subscriptions.push(
            cx.observe_window_bounds(window, |this: &mut WeirApp, window, cx| {
                let viewport = window.viewport_size();
                let width = viewport.width.as_f32();
                let height = viewport.height.as_f32();
                let work_area = window_work_area(window, cx);
                if weir_contract::instance::main_window_size_valid_for_work_area(
                    width, height, work_area,
                ) {
                    this.last_valid_window_size = Some((width, height));
                }
                this.sync_traffic_compact_layout(window, cx);
            }),
        );

        let paused_flag = Arc::new(AtomicBool::new(false));
        let (resume_tx, resume_rx) = smol::channel::unbounded::<()>();
        let task_paused = paused_flag.clone();
        let radial = cx.new(|_| RadialEntity::new());
        let dot_matrix_update = cx.new(|_| DotMatrixEntity::new(18.));
        let dot_matrix_console = cx.new(|_| DotMatrixEntity::new(12.));
        cx.set_reduce_motion(crate::motion_polish::effective_reduce_motion(
            settings.reduce_motion,
            system_reduce_motion,
        ));
        let stats_enabled = std::env::var("WEIR_UI_STATS")
            .map(|value| value.trim() == "1")
            .unwrap_or(false);
        let runtime_read_only = !launch.mock
            && crate::config::runtime_access_blocks_takeover(crate::config::runtime_access(
                &crate::config::runtime_home(),
            ));
        let simulate_update_available = launch.simulate_update_available
            && weir_contract::build_info::IS_DEV_BUILD
            && !launch.mock;
        let update_home = crate::config::runtime_home();
        let mut update_ui = UpdateUiState::load(
            &update_home,
            weir_contract::build_info::DISPLAY_VERSION,
            launch.mock,
            simulate_update_available,
            prefs.update_mode != "off" || simulate_update_available,
        );
        if launch.mock {
            match std::env::var("WEIR_QA_UPDATE_STATE").ok().as_deref() {
                Some("downloading") => {
                    update_ui.card = UpdateCardState::Downloading {
                        version: "0.3.5-dev.1".into(),
                        downloaded: 42_000_000,
                        total: 100_000_000,
                        verifying: false,
                    };
                    update_ui.hidden = false;
                }
                Some("verifying") => {
                    update_ui.card = UpdateCardState::Downloading {
                        version: "0.3.5-dev.1".into(),
                        downloaded: 100_000_000,
                        total: 100_000_000,
                        verifying: true,
                    };
                    update_ui.hidden = false;
                }
                Some("available") => {
                    update_ui.card = UpdateCardState::Available {
                        version: "0.3.5-dev.1".into(),
                        notes: Vec::new(),
                    };
                    update_ui.hidden = false;
                }
                _ => {}
            }
        }
        let (updater_rx, updater_tx) = if simulate_update_available {
            let (tx, rx) = std::sync::mpsc::channel();
            (rx, tx)
        } else {
            spawn_update_loop(
                update_home,
                std::env::current_exe().unwrap_or_default(),
                weir_contract::build_info::DISPLAY_VERSION,
            )
        };
        let mut app = Self {
            focus_handle: focus_handle.clone(),
            page: launch.page,
            dark: launch.dark,
            snapshot: initial,
            proxy_on: initial_proxy_on,
            mode: ProxyMode::Rule,
            nodes,
            active_node_id,
            groups,
            selected_group: 0,
            testing_active: false,
            testing_all: false,
            radial,
            dot_matrix_update,
            dot_matrix_console,
            drawer_motion_seq: 0,
            capsule_motion_seq: 0,
            capsule_last_visible: false,
            diff: UiDiff::default(),
            mode_pending: None,
            node_selection_pending: None,
            subscription_edit_pending: None,
            subscription_delete_pending: None,
            system_proxy_pending: None,
            tun_optimistic: None,
            tun_toggle_pending: None,
            tun_service_pending_seq: None,
            core_pending_action: None,
            action_seq: 0,
            in_flight_actions: InFlightActions::default(),
            test_delays_pending_seq: None,
            synced_nodes_revision: 0,
            synced_groups_revision: 0,
            synced_connections_rev: 0,
            synced_traffic_history: false,
            history_rev: 0,
            proxies_regions: initial_regions,
            proxies_group_summary: initial_group_summary,
            delay_generation_seen: 0,
            delay_batch_seq_seen: 0,
            delay_results_cache: std::collections::BTreeMap::new(),
            delay_testing_names: std::collections::BTreeSet::new(),
            testing_generation: None,
            autostart_pending: false,
            autostart_probe_requested: false,
            autostart_status: None,
            main_window_gate: weir_contract::instance::MainWindowGate::new(),
            last_valid_window_size: None,
            seen_visible: false,
            first_frame_rendered: false,
            first_frame_at: None,
            first_snapshot_at: None,
            page_fade_seq: 0,
            stats_enabled,
            stats_root_renders: 0,
            stats_snapshots: 0,
            stats_last_log: Instant::now(),
            update_ready: None,
            update_available: None,
            update_status: String::new(),
            update_last_check: String::new(),
            update_checking: false,
            rollback_notice: launch.rollback_notice,
            update_ui,
            updater_rx,
            updater_tx,
            test_start_tick: 0,
            test_nonce: 0,
            proxy_region: None,
            proxy_sort: NodeSort::Default,
            settings,
            system_reduce_motion,
            qa_mock_subscription,
            qa_mock_subscription_error,
            proxies_list,
            proxies_search,
            traffic_table,
            traffic_filter,
            rate_readout,
            traffic_chart,
            command_state,
            config: if launch.mock {
                ConfigUiState::mock(launch.simulate_config_error)
            } else {
                ConfigUiState::offline()
            },
            runtime_read_only,
            supervisor: None,
            validate_base_seq: 0,
            bridge: spawn_bridge(),
            mock_mode: launch.mock,
            prefs,
            mock_rx,
            window_paused: false,
            paused_flag,
            resume_tx,
            tun_pending: false,
            core_pending: false,
            tun_notice: None,
            takeover_notice: None,
            tun_error: qa_mock_long_error.map(|message| {
                StatusCapsuleError::new(ActionCategory::Tun, "DEMO_LONG_ERROR", message)
            }),
            external_notice: None,
            external_notice_fp: None,
            dismissed_external_notice_fp: None,
            version_notice: None,
            notice_copy: crate::error_copy::CopyFeedbackState::default(),
            console: launch
                .open_console
                .then(|| crate::console::ConsoleState::new(launch.console_sandbox.clone())),
            console_sandbox: launch.console_sandbox.clone(),
            about_copied: false,
            feedback_category: None,
            feedback_summary,
            feedback_steps,
            feedback_include_diag: true,
            feedback_copied: false,
            feedback_status: None,
            onboarding_url_input,
            subscription_url_input,
            subscription_edit_id: None,
            subscription_edit_remark_input,
            subscription_edit_url_input,
            subscription_sheet_open: false,
            mixed_port_input,
            whitelist_path_input,
            pending_import: None,
            import_notice: None,
            file_dialog_busy: false,
            running_apps: Vec::new(),
            whitelist_pending: None,
            node_detail: None,
            node_detail_revealed: false,
            node_detail_loading: false,
            node_detail_error: None,
            node_detail_target: None,
            node_detail_copied: false,
            uwp: crate::uwp_ui::UwpUiState::default(),
            uwp_search,
            last_subscription_notice: String::new(),
            last_subscription_notice_seq: None,
            port_conflict_notice_fp: None,
            port_apply: PortApplyTrackerState::new(),
            last_subscription_busy: false,
            pending_profile_notice_seq: None,
            _subscriptions: subscriptions,
        };
        if WeirApp::startup_autostart_probe_needed(app.mock_mode, app.settings.autostart_mode) {
            app.spawn_autostart_probe(cx);
        }
        app.sync_radial(cx);
        let loop_started = Instant::now();

        cx.spawn(async move |this, cx| {
            loop {
                if task_paused.load(Ordering::Relaxed) {
                    // Hidden/minimized: park this task until the window is visible again.
                    let _ = resume_rx.recv().await;
                } else {
                    let tick_ms = if loop_started.elapsed() < Duration::from_millis(1500) {
                        25
                    } else {
                        200
                    };
                    smol::Timer::after(Duration::from_millis(tick_ms)).await;
                }
                if task_paused.load(Ordering::Relaxed) {
                    continue;
                }
                let updated = this.update(cx, |app, cx| {
                    if crate::runtime::shell_exit_requested() {
                        cx.quit();
                        return;
                    }
                    // Hidden/minimized: no 5 Hz drain, no WS-driven state application,
                    // no radial phase advance. The observer resumes us instantly.
                    if app.window_paused {
                        return;
                    }
                    let mut latest = None;
                    if let Some(rx) = app.mock_rx.as_ref() {
                        while let Ok(snapshot) = rx.try_recv() {
                            latest = Some(snapshot);
                        }
                    }
                    if let Some(snapshot) = latest {
                        app.apply_snapshot(snapshot, cx);
                    }
                    let mut events = Vec::new();
                    while let Ok(event) = app.bridge.rx.try_recv() {
                        events.push(event);
                    }
                    for event in events {
                        match event {
                            BridgeEvent::Snapshot(snapshot) => {
                                app.apply_supervisor_snapshot(*snapshot, cx);
                            }
                            BridgeEvent::Offline(reason) => {
                                app.apply_supervisor_offline(&reason, cx);
                            }
                            BridgeEvent::HandshakeNotice(notice) => {
                                if notice.trim().is_empty() {
                                    app.version_notice = None;
                                } else {
                                    app.version_notice = Some(notice);
                                }
                                cx.notify();
                            }
                            BridgeEvent::ActionResult {
                                request_seq,
                                op,
                                category,
                                ok,
                                message,
                                code,
                            } => {
                                app.apply_bridge_action(
                                    request_seq,
                                    op,
                                    category,
                                    ok,
                                    message,
                                    code,
                                    cx,
                                );
                            }
                            BridgeEvent::Data {
                                op,
                                ok,
                                data,
                                message,
                            } => {
                                app.apply_bridge_data(op, ok, data, message, cx);
                            }
                            BridgeEvent::PortApplyResult {
                                request_seq,
                                ok,
                                message,
                                conflict,
                                actual_port,
                            } => {
                                if let Some(outcome) = app.port_apply.on_rpc_result(
                                    request_seq,
                                    ok,
                                    message,
                                    conflict,
                                    actual_port,
                                ) {
                                    app.apply_port_apply_outcome(outcome, cx);
                                }
                            }
                        }
                    }
                    while let Ok(event) = app.updater_rx.try_recv() {
                        match event {
                            UpdaterEvent::Ready(version) => {
                                app.update_ready = Some(version.clone());
                                app.update_available = None;
                                app.on_update_ready_event(version, cx);
                            }
                            UpdaterEvent::Available(version) => {
                                app.update_available = Some(version.clone());
                                app.update_ready = None;
                                app.on_update_available_event(version, cx);
                            }
                            UpdaterEvent::DownloadProgress {
                                version,
                                downloaded,
                                total,
                            } => {
                                app.on_update_download_progress(version, downloaded, total, cx);
                            }
                            UpdaterEvent::Verifying(version) => {
                                app.on_update_verifying(version, cx);
                            }
                            UpdaterEvent::DownloadFailed {
                                version,
                                kind,
                                detail,
                            } => {
                                app.on_update_download_failed(version, kind, detail, cx);
                            }
                            UpdaterEvent::Status {
                                line,
                                last_check,
                                clear_offers,
                            } => {
                                app.update_status = line;
                                if clear_offers {
                                    app.update_ready = None;
                                    app.update_available = None;
                                    app.update_ui.clear_offers();
                                }
                                if !last_check.is_empty() {
                                    app.update_last_check = last_check;
                                }
                                cx.notify();
                            }
                        }
                    }
                    if app.config.validating
                        && app.supervisor.is_some()
                        && app
                            .supervisor
                            .as_ref()
                            .map(|s| s.config.seq != app.validate_base_seq)
                            .unwrap_or(false)
                    {
                        app.config.validating = false;
                    }
                    app.tick_traffic_freeze(cx);
                    app.tick_port_apply(cx);
                    if app.in_flight_actions.expire(Instant::now()) {
                        cx.notify();
                    }
                    if app.stats_enabled && app.stats_last_log.elapsed() >= Duration::from_secs(6) {
                        let (ticker_spawns, edge_starts, pulse_starts) =
                            crate::radial::debug_counters();
                        tracing::info!(
                            target: "weir::stats",
                            root_renders = app.stats_root_renders,
                            radial_renders = crate::radial::render_count(),
                            snapshots = app.stats_snapshots,
                            ticker_spawns,
                            edge_starts,
                            pulse_starts,
                            "ui render stats"
                        );
                        app.stats_root_renders = 0;
                        app.stats_snapshots = 0;
                        app.stats_last_log = Instant::now();
                    }
                    app.tick_console(cx);
                });
                if updated.is_err() {
                    break;
                }
            }
        })
        .detach();

        let (proxies, connections) = page_data_needs(app.page);
        app.bridge.set_data_needs(proxies, connections);
        focus_handle.focus(window, cx);
        app
    }

    pub(crate) fn tun_enabled(&self) -> bool {
        if let Some(target) = self.tun_optimistic {
            return target;
        }
        self.supervisor
            .as_ref()
            .map(|snapshot| snapshot.tun.enabled)
            .unwrap_or(false)
    }

    pub(crate) fn reduce_motion_enabled(&self) -> bool {
        crate::motion_polish::effective_reduce_motion(
            self.settings.reduce_motion,
            self.system_reduce_motion,
        )
    }

    pub(crate) fn takeover_memory(&self) -> Option<TakeoverMemory> {
        TakeoverMemory::from_snapshot(
            self.supervisor
                .as_ref()
                .and_then(|snapshot| snapshot.paused_takeover.as_deref()),
        )
    }

    /// Forwards a transient pulse to the radial child entity only.
    pub(crate) fn trigger_radial_pulse(&mut self, kind: RadialPulseKind, cx: &mut Context<Self>) {
        if self.reduce_motion_enabled() || self.window_paused || self.page != Page::Overview {
            return;
        }
        self.radial
            .update(cx, |radial, cx| radial.trigger_pulse(kind, cx));
    }

    pub(crate) fn sync_radial(&mut self, cx: &mut Context<Self>) {
        let base = radial_base_state(
            self.proxy_on,
            self.tun_enabled() || self.config.system_proxy_on,
            self.config.issue.is_some(),
        );
        let testing_progress = self.testing_progress();
        let reduce_motion = self.reduce_motion_enabled();
        let paused = self.window_paused;
        let active = self.page == Page::Overview && self.console.is_none();
        self.radial.update(cx, |radial, cx| {
            radial.set_inputs(base, testing_progress, reduce_motion, paused, active, cx);
        });
    }

    pub(crate) fn next_drawer_motion_seq(&mut self) -> u64 {
        self.drawer_motion_seq = self.drawer_motion_seq.wrapping_add(1);
        self.drawer_motion_seq
    }

    pub(crate) fn sync_dot_matrix_loaders(&mut self, window: &Window, cx: &mut Context<Self>) {
        let reduce_motion = self.reduce_motion_enabled();
        let compact = is_compact(window);
        let viewport_height = window.viewport_size().height.as_f32();
        let card_mode = update_card_loader_mode(&self.update_ui.card);
        let card_active = card_mode.is_some() && !self.window_paused && self.console.is_none();
        let card_visible = card_active
            && update_card_should_float(
                &self.update_ui.card,
                self.update_ui.hidden,
                false,
                self.page == Page::Overview,
                compact,
                viewport_height,
            );
        self.dot_matrix_update.update(cx, |loader, cx| {
            loader.set_inputs(
                card_mode.unwrap_or(DotMatrixMode::DownloadRipple),
                card_active,
                card_visible,
                reduce_motion,
                cx,
            );
        });
        let console_plan = console_loader_plan(
            self.console.is_some(),
            self.console.as_ref().is_some_and(|console| console.running),
            self.window_paused,
        );
        self.dot_matrix_console.update(cx, |loader, cx| {
            loader.set_inputs(
                DotMatrixMode::VerifyPulse,
                console_plan.running,
                console_plan.visible,
                reduce_motion,
                cx,
            );
        });
    }

    pub(crate) fn window_ready_for_summon(&self, window: &Window, cx: &App) -> bool {
        let viewport = window.viewport_size();
        let work_area = window_work_area(window, cx);
        self.main_window_gate.is_presented()
            && self.first_frame_rendered
            && weir_contract::instance::main_window_size_valid_for_work_area(
                viewport.width.as_f32(),
                viewport.height.as_f32(),
                work_area,
            )
    }

    pub(crate) fn poll_shell_summon(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let seq = weir_contract::instance::shell_summon_sequence();
        let ready = self.window_ready_for_summon(window, cx);
        match self.main_window_gate.note_summon(seq, ready) {
            weir_contract::instance::ShellSummonDecision::Ignore => {}
            weir_contract::instance::ShellSummonDecision::DeferPendingShow => {
                tracing::info!(
                    target: "weir::shell",
                    summon_seq = seq,
                    "summon received before window ready; pending_show_on_ready set"
                );
            }
            weir_contract::instance::ShellSummonDecision::ShowNow => {
                self.present_existing_window(window, cx);
            }
        }
    }

    pub(crate) fn tray_ready(&self) -> bool {
        self.supervisor
            .as_ref()
            .is_some_and(|snapshot| snapshot.tray_ready)
    }

    pub(super) fn present_existing_window(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let viewport = window.viewport_size();
        let width = viewport.width.as_f32();
        let height = viewport.height.as_f32();
        let work_area = window_work_area(window, cx);
        if let Some((recovered_width, recovered_height)) =
            weir_contract::instance::recover_main_window_size_for_work_area(
                width,
                height,
                self.last_valid_window_size,
                work_area,
            )
        {
            self.last_valid_window_size = Some((recovered_width, recovered_height));
            window.resize(size(px(recovered_width), px(recovered_height)));
            window.refresh();
            tracing::warn!(
                target: "weir::shell",
                width,
                height,
                recovered_width,
                recovered_height,
                "collapsed window size recovered on summon"
            );
        }
        crate::runtime::show_main_window();
        self.main_window_gate.mark_presented();
        self.seen_visible = true;
        window.activate_window();
        window.refresh();
        self.sync_radial(cx);
        cx.notify();
        tracing::info!(
            target: "weir::shell",
            elapsed_ms = crate::start_elapsed_ms(),
            "shell window summoned"
        );
    }

    /// Presents the hidden window once warm-up data or the short 150 ms cap is
    /// reached, so the first visible frame is already populated.
    pub(crate) fn begin_presentation(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.main_window_gate.is_presented() {
            return;
        }
        cx.spawn_in(window, async move |this, cx| {
            loop {
                let done = this
                    .update_in(cx, |app, window, cx| {
                        if app.main_window_gate.is_presented() {
                            return true;
                        }
                        let warm_ms = crate::start_elapsed_ms();
                        let snapshot_ready = app.first_snapshot_at.is_some() || app.mock_mode;
                        let frame_ready = app.first_frame_rendered;
                        let grace_elapsed = app.first_frame_at.is_some_and(|frame_at| {
                            frame_at.elapsed() >= Duration::from_millis(150)
                        });
                        let viewport = window.viewport_size();
                        let width = viewport.width.as_f32();
                        let height = viewport.height.as_f32();
                        let work_area = window_work_area(window, cx);
                        match presentation_window_action(
                            width,
                            height,
                            app.last_valid_window_size,
                            work_area,
                        ) {
                            PresentationWindowAction::Resize(recovered_width, recovered_height) => {
                                app.last_valid_window_size =
                                    Some((recovered_width, recovered_height));
                                window.resize(size(px(recovered_width), px(recovered_height)));
                                window.refresh();
                                tracing::warn!(
                                    target: "weir::shell",
                                    width,
                                    height,
                                    recovered_width,
                                    recovered_height,
                                    "invalid window size clamped before presentation"
                                );
                                return false;
                            }
                            PresentationWindowAction::Present => {}
                        }
                        let ready =
                            (frame_ready && (snapshot_ready || grace_elapsed)) || warm_ms >= 600;
                        if ready {
                            let pending_show = app.main_window_gate.pending_show_on_ready();
                            let _ = app.main_window_gate.take_show_on_ready_in_work_area(
                                frame_ready,
                                width,
                                height,
                                work_area,
                            );
                            app.main_window_gate.mark_presented();
                            app.seen_visible = true;
                            window.activate_window();
                            window.refresh();
                            app.sync_radial(cx);
                            cx.notify();
                            tracing::info!(
                                target: "weir::shell",
                                elapsed_ms = crate::start_elapsed_ms(),
                                snapshot_ready,
                                first_frame = frame_ready,
                                pending_show,
                                width,
                                height,
                                "shell window presented"
                            );
                            return true;
                        }
                        window.refresh();
                        false
                    })
                    .unwrap_or(true);
                if done {
                    break;
                }
                smol::Timer::after(Duration::from_millis(8)).await;
            }
        })
        .detach();
    }

    pub(crate) fn present_minimized(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.main_window_gate.is_presented() {
            return;
        }
        self.main_window_gate.mark_presented();
        self.seen_visible = true;
        window.minimize_window();
        self.set_window_visible(false, cx);
        self.sync_dot_matrix_loaders(window, cx);
        tracing::info!(
            target: "weir::shell",
            elapsed_ms = crate::start_elapsed_ms(),
            "shell window presented minimized"
        );
    }

    pub(crate) fn clear_paused_takeover(&mut self, cx: &mut Context<Self>) {
        if self.core_pending || self.tun_pending || self.supervisor.is_none() {
            return;
        }
        self.takeover_notice = None;
        self.tun_error = None;
        self.bridge.send(BridgeCommand::ClearPausedTakeover);
        self.sync_radial(cx);
        cx.notify();
    }
}

impl WeirApp {
    pub(crate) fn sync_traffic_compact_layout(&mut self, window: &Window, cx: &mut Context<Self>) {
        let compact = is_compact(window);
        let mut changed = false;
        self.traffic_table.update(cx, |table, cx| {
            if table.delegate_mut().set_compact(compact) {
                table.refresh(cx);
                changed = true;
            }
        });
        let rate = self.rate_readout.clone();
        rate.update(cx, |rate, cx| rate.set_compact(compact, cx));
        let chart = self.traffic_chart.clone();
        chart.update(cx, |chart, cx| chart.set_compact(compact, cx));
        if changed {
            cx.notify();
        }
    }

    /// Pure visibility transition used by the pause/resume state machine.
    pub(crate) fn visibility_effect(
        seen_visible: bool,
        window_paused: bool,
        visible: bool,
    ) -> VisibilityEffect {
        if !visible && !seen_visible {
            // Initial hidden-window warm-up keeps polling for the first snapshot.
            return VisibilityEffect::IgnoreWarmup;
        }
        match (window_paused, !visible) {
            (false, true) => VisibilityEffect::Pause,
            (true, false) => VisibilityEffect::Resume,
            _ => VisibilityEffect::Unchanged,
        }
    }

    /// Window became hidden or visible again.
    pub(crate) fn set_window_visible(&mut self, visible: bool, cx: &mut Context<Self>) {
        let effect = Self::visibility_effect(self.seen_visible, self.window_paused, visible);
        if visible {
            self.seen_visible = true;
        }
        if matches!(
            effect,
            VisibilityEffect::IgnoreWarmup | VisibilityEffect::Unchanged
        ) {
            return;
        }
        let pause = effect == VisibilityEffect::Pause;
        self.window_paused = pause;
        self.paused_flag.store(pause, Ordering::Relaxed);
        self.bridge.set_visible(!pause);
        if !pause {
            // Wakes the parked shell loop immediately so the restored frame
            // processes fresh bridge events without waiting for the next tick.
            let _ = self.resume_tx.try_send(());
        }
        tracing::info!(
            target: "weir::shell",
            visible,
            "window visibility changed; polling pause={}",
            self.window_paused
        );
        self.sync_radial(cx);
        self.sync_live_rate_entities(cx);
        if !pause {
            cx.notify();
        }
    }
}

impl WeirApp {
    pub(crate) fn sync_live_rate_entities(&mut self, cx: &mut Context<Self>) {
        let (total, _visible) = {
            let table = self.traffic_table.read(cx);
            let delegate = table.delegate();
            (delegate.total_count(), delegate.visible_count())
        };
        let down = self.snapshot.traffic_down;
        let up = self.snapshot.traffic_up;
        let history_rev = self.history_rev;
        let reduce_motion = self.reduce_motion_enabled();
        let rate_visible = self.page == Page::Overview && !self.window_paused;
        let chart_visible = self.page == Page::Traffic && !self.window_paused;
        let rate = self.rate_readout.clone();
        rate.update(cx, |rate, cx| {
            rate.set_active(rate_visible, reduce_motion, cx);
            if rate_visible {
                rate.set_rates(down, up, cx);
            }
        });
        let chart = self.traffic_chart.clone();
        let history = &self.snapshot.history;
        chart.update(cx, |chart, cx| {
            chart.set_active(chart_visible, reduce_motion, cx);
            if chart_visible {
                chart.set_live(down, up, total, history_rev, history, cx);
            }
        });
    }
}

impl WeirApp {
    pub(crate) fn bottom_capsule_visible(&self) -> bool {
        self.runtime_read_only
            || self.pending_import.is_some()
            || self.import_notice.is_some()
            || self.config.capsule_visible()
            || self.rollback_notice.is_some()
            || self.tun_pending
            || self.core_pending
            || self.takeover_notice.is_some()
            || self.tun_error.is_some()
            || self.tun_notice.is_some()
            || self.external_notice.is_some()
            || self.version_notice.is_some()
    }
}

impl WeirApp {
    pub(crate) fn apply_launch_overlay(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.focus_handle.focus(window, cx);
        if self.page == Page::Proxies {
            self.proxies_list.update(cx, |list, cx| {
                list.delegate_mut().ensure_view();
                cx.notify();
            });
            self.sync_proxy_list_selection(window, cx);
        }
        if self.page == Page::Traffic {
            self.traffic_table.update(cx, |table, cx| {
                table.delegate_mut().ensure_view();
                table.refresh(cx);
                cx.notify();
            });
        }
        if self.config.capsule_visible() {
            self.config.dismissed_seq = None;
        }
        if self.page == Page::Settings {
            self.ensure_autostart_probe(cx);
        }
    }
}
