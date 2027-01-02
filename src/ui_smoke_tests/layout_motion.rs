#[cfg(test)]
mod _test_only_guard {}

use super::*;

#[test]
fn smoke_24_console_redesign_copy_filters_history_and_theme_contract() {
    use crate::console::{ConsoleCopyTarget, ConsoleLine, ConsoleStats, console_copy_scope};
    use crate::console_ui::{line_color, status_color};

    let lines = vec![
        ConsoleLine {
            kind: LineKind::Command,
            text: "weir.exe audit".into(),
        },
        ConsoleLine {
            kind: LineKind::Pass,
            text: "PASS connectivity".into(),
        },
        ConsoleLine {
            kind: LineKind::Warn,
            text: "WARN fake-ip intercepted".into(),
        },
        ConsoleLine {
            kind: LineKind::Fail,
            text: "FAIL timeout".into(),
        },
        ConsoleLine {
            kind: LineKind::Summary,
            text: "Audit result WARN".into(),
        },
    ];
    let issues = filtered_console_lines(&lines, ConsoleFilter::Issues);
    assert_eq!(
        issues
            .iter()
            .map(|line| line.text.as_str())
            .collect::<Vec<_>>(),
        vec![
            "WARN fake-ip intercepted",
            "FAIL timeout",
            "Audit result WARN"
        ]
    );
    assert_eq!(
        console_export_text(&lines, ConsoleFilter::Issues),
        "WARN fake-ip intercepted\nFAIL timeout\nAudit result WARN"
    );
    assert_eq!(
        console_export_text(&lines, ConsoleFilter::All),
        "weir.exe audit\nPASS connectivity\nWARN fake-ip intercepted\nFAIL timeout\nAudit result WARN"
    );
    assert_eq!(console_single_line_text(&lines[1]), "PASS connectivity");
    assert_eq!(
        console_stats(&lines),
        ConsoleStats {
            pass: 1,
            warn: 1,
            fail: 1
        }
    );

    let mut history = ConsoleHistory::default();
    history.record("weir settings list");
    history.record("weir audit");
    history.record("weir settings list");
    assert_eq!(
        history.entries(),
        &["weir audit".to_string(), "weir settings list".to_string()]
    );
    let mut draft = String::new();
    assert!(history.navigate("up", &mut draft));
    assert_eq!(draft, "weir settings list");
    assert!(history.navigate("up", &mut draft));
    assert_eq!(draft, "weir audit");
    assert!(history.navigate("down", &mut draft));
    assert_eq!(draft, "weir settings list");
    assert!(history.navigate("down", &mut draft));
    assert!(draft.is_empty());

    let paper = crate::theme::palette(false);
    let ink = crate::theme::palette(true);
    assert!(paper.bg != ink.bg);
    assert!(paper.surface != ink.surface);
    assert_eq!(line_color(LineKind::Pass, paper), paper.green);
    assert_eq!(line_color(LineKind::Warn, ink), ink.amber);
    assert_eq!(line_color(LineKind::Fail, paper), paper.red);
    assert_eq!(line_color(LineKind::Info, ink), ink.muted);
    assert_eq!(status_color("PASS", ink), ink.green);
    assert_eq!(status_color("FAIL", paper), paper.red);
    assert_eq!(status_color("WARN", ink), ink.amber);
    assert_eq!(status_color("UNKNOWN", paper), paper.faint);
    assert_eq!(
        console_copy_scope(ConsoleCopyTarget::All, ConsoleFilter::Issues),
        (ConsoleFilter::All, "all")
    );
    assert_eq!(
        console_copy_scope(ConsoleCopyTarget::Issues, ConsoleFilter::All),
        (ConsoleFilter::Issues, "issues")
    );
    assert_eq!(
        console_copy_scope(ConsoleCopyTarget::Current, ConsoleFilter::Issues),
        (ConsoleFilter::Issues, "issues")
    );
    let toolbar_labels = [
        weir_text!("仅异常", "Issues"),
        weir_text!("复制全部", "Copy all"),
        weir_text!("复制异常", "Copy issues"),
    ];
    assert_eq!(toolbar_labels.len(), 3);
    assert!(
        toolbar_labels
            .iter()
            .all(|label| label.chars().count() >= 2)
    );
}

#[test]
fn smoke_25_dot_matrix_loader_modes_reduce_motion_and_idle_guard() {
    use crate::dot_matrix_loader::{
        DOT_MATRIX_CELLS, DOT_MATRIX_FRAME_MS, DotMatrixLoader, DotMatrixMode, dot_matrix_frame,
    };
    use std::time::{Duration, Instant};

    let ripple = dot_matrix_frame(DotMatrixMode::DownloadRipple, 0);
    let pulse = dot_matrix_frame(DotMatrixMode::VerifyPulse, 0);
    assert_eq!(DOT_MATRIX_CELLS, 16);
    assert_eq!(ripple.cells.len(), 16);
    assert_eq!(pulse.cells.len(), 16);
    assert_ne!(ripple, pulse);
    assert_ne!(dot_matrix_frame(DotMatrixMode::DownloadRipple, 1), ripple);
    assert_ne!(dot_matrix_frame(DotMatrixMode::VerifyPulse, 1), pulse);

    let now = Instant::now();
    for active in [false, true] {
        for visible in [false, true] {
            for reduce_motion in [false, true] {
                let mut loader = DotMatrixLoader::new();
                assert!(loader.set_inputs(
                    DotMatrixMode::VerifyPulse,
                    active,
                    visible,
                    reduce_motion
                ));
                let ticking = active && visible && !reduce_motion;
                assert_eq!(loader.should_tick(), ticking);
                assert_eq!(loader.next_wake(now).is_some(), ticking);
                if ticking {
                    assert_eq!(
                        loader.next_wake(now),
                        Some(Duration::from_millis(DOT_MATRIX_FRAME_MS))
                    );
                    assert_ne!(
                        loader.frame_for_elapsed(DOT_MATRIX_FRAME_MS),
                        dot_matrix_frame(DotMatrixMode::VerifyPulse, 0)
                    );
                } else {
                    assert_eq!(
                        loader.frame_for_elapsed(DOT_MATRIX_FRAME_MS * 4),
                        dot_matrix_frame(DotMatrixMode::VerifyPulse, 0),
                        "idle, hidden, and reduced-motion states must freeze without wakeups"
                    );
                }
                assert!(
                    !loader.set_inputs(DotMatrixMode::VerifyPulse, active, visible, reduce_motion),
                    "unchanged inputs must not restart the loader"
                );
            }
        }
    }
}

#[test]
fn smoke_26_motion_polish_reduce_motion_and_source_contract() {
    use crate::mock::ProxyMode;
    use crate::motion_polish::{
        DRAWER_MS, OVERLAY_MS, SEGMENT_MS, effective_motion_ms, effective_reduce_motion,
        fade_progress, segment_should_animate,
    };

    assert_eq!(DRAWER_MS, 120);
    assert_eq!(effective_motion_ms(SEGMENT_MS, true), 0);
    assert_eq!(effective_motion_ms(SEGMENT_MS, false), SEGMENT_MS);
    assert_eq!(effective_motion_ms(OVERLAY_MS, true), 0);
    assert_eq!(effective_motion_ms(OVERLAY_MS, false), OVERLAY_MS);
    assert!(!segment_should_animate(true));
    assert!(segment_should_animate(false));
    assert!(!effective_reduce_motion(false, false));
    assert!(effective_reduce_motion(true, false));
    assert!(effective_reduce_motion(false, true));
    assert_eq!(fade_progress(0.0, true), 1.0);
    assert_eq!(fade_progress(0.5, true), 1.0);
    assert!(fade_progress(0.0, false) < 1.0);
    assert!(fade_progress(0.5, false) > fade_progress(0.0, false));
    assert_eq!(fade_progress(1.0, false), 1.0);

    for mode in ProxyMode::ALL {
        assert!(!mode.label().is_empty());
        assert!(!mode.label_zh().is_empty());
    }
    let mut settings = SettingsState::default();
    let mut prefs = StoredPrefs::default();
    assert!(crate::app::apply_update_channel_selection(
        &mut prefs,
        &mut settings,
        crate::prefs::UpdateChannel::Stable
    ));
    assert_eq!(settings.update_channel, crate::prefs::UpdateChannel::Stable);

    use crate::dot_matrix_loader::DotMatrixMode;
    use crate::update_ui::UpdateCardState;
    assert_eq!(
        crate::app::update_card_loader_mode(&UpdateCardState::Downloading {
            version: "0.3.8".into(),
            downloaded: 1,
            total: 10,
            verifying: false,
        }),
        Some(DotMatrixMode::DownloadRipple)
    );
    assert_eq!(
        crate::app::update_card_loader_mode(&UpdateCardState::Downloading {
            version: "0.3.8".into(),
            downloaded: 1,
            total: 10,
            verifying: true,
        }),
        Some(DotMatrixMode::VerifyPulse)
    );
    assert_eq!(
        crate::app::update_card_loader_mode(&UpdateCardState::Hidden),
        None
    );
    let running_console = crate::app::console_loader_plan(true, true, false);
    assert!(running_console.running && running_console.visible);
    let paused_console = crate::app::console_loader_plan(true, true, true);
    assert!(!paused_console.running && !paused_console.visible);
    let idle_console = crate::app::console_loader_plan(true, false, false);
    assert!(!idle_console.running && idle_console.visible);
    let closed_console = crate::app::console_loader_plan(false, true, false);
    assert!(!closed_console.running && !closed_console.visible);
}

#[test]
fn smoke_28_node_and_subscription_edit_rollback_restore_optimistic_state() {
    let node = |name: &str| NodeInfo {
        id: 0,
        region: "HK".into(),
        group: "Proxy".into(),
        code: "01".into(),
        name: name.into(),
        protocol: "TROJAN".into(),
        multiplier: "live".into(),
        base_latency: 0,
        timeout: false,
        real: true,
        tested: false,
        testing: false,
        latency: None,
    };
    let mut groups = vec![GroupUi {
        name: "Proxy".into(),
        now: "Node-B".into(),
        nodes: vec![node("Node-A"), node("Node-B")],
        active_node_id: 1,
    }];
    let mut active_node_id = 1usize;
    rollback_node_selection_state(
        &mut groups,
        &mut active_node_id,
        NodeSelectionPending {
            request_seq: 1,
            group_index: 0,
            previous_node_id: 0,
            previous_active_node_id: 0,
            target_node_id: 1,
        },
    );
    assert_eq!(active_node_id, 0);
    assert_eq!(groups[0].active_node_id, 0);
    assert_eq!(groups[0].now, "Node-A");

    let mut edit_id = None;
    restore_subscription_edit_after_failure(
        &mut edit_id,
        Some(SubscriptionEditPending {
            request_seq: 2,
            id: "sub-pending".into(),
        }),
    );
    assert_eq!(
        edit_id.as_deref(),
        Some("sub-pending"),
        "failed subscription edit must reopen the editor with the pending subscription"
    );
}

#[test]
fn smoke_27_launch_args_enable_maximized_gui_qa_viewport() {
    let standard = crate::parse_args_from(args(&["--main"]), false);
    assert!(!standard.maximized);
    assert!(!standard.compact);
    let maximized = crate::parse_args_from(args(&["--maximized", "--main"]), false);
    assert!(maximized.maximized);
    assert!(!maximized.compact);
    let wide = crate::parse_args_from(args(&["--wide"]), false);
    assert!(wide.maximized);
}

#[test]
fn smoke_29_capsule_two_line_layout_safe_padding_and_redacted_tooltip() {
    use crate::update_ui::{
        BOTTOM_CAPSULE_HEIGHT, BOTTOM_CAPSULE_TEXT_MAX_HEIGHT, BOTTOM_CAPSULE_TEXT_MAX_LINES,
        bottom_capsule_overlay_placement, bottom_capsule_safe_padding, bottom_overlay_metrics,
        capsule_tooltip_text,
    };

    assert_eq!(BOTTOM_CAPSULE_TEXT_MAX_LINES, 2);
    assert_eq!(BOTTOM_CAPSULE_TEXT_MAX_HEIGHT, 30.0);
    assert_eq!(bottom_capsule_safe_padding(false), 0.0);
    assert_eq!(
        bottom_capsule_safe_padding(true),
        BOTTOM_CAPSULE_HEIGHT + 12.0
    );
    assert_eq!(
        capsule_tooltip_text("  full notice detail  "),
        "full notice detail"
    );
    let redacted_tooltip = capsule_tooltip_text("fetch https://user:pw@example.test/p?token=abc");
    assert!(!redacted_tooltip.contains("pw"));
    assert!(!redacted_tooltip.contains("example.test"));

    let placement = bottom_capsule_overlay_placement(false);
    let metrics = bottom_overlay_metrics(false);
    assert!(placement.absolute);
    assert!(placement.mouse_passthrough_outside_content);
    assert_eq!(placement.height, metrics.capsule_height);
    assert_eq!(placement.flow_height, 0.0);

    let layout = crate::local_import::import_summary_layout();
    assert!(layout.flex_shrink_1);
    assert!(layout.min_w_0);
    assert!(layout.truncate);
    let pending =
        pending_from_text("https://sub.example.test/path?token=secret").expect("remote preview");
    assert!(pending.summary().contains("sub.example.test"));
    assert!(!pending.summary().contains("secret"));

    let pad = bottom_capsule_safe_padding(true);
    assert_eq!(crate::settings::settings_bottom_padding(true), pad);
    assert_eq!(crate::traffic::traffic_bottom_padding(true), pad);
    assert_eq!(
        crate::proxies::proxies_list_bottom_padding(true),
        10.0 + pad
    );
    assert_eq!(
        crate::overview::overview_bottom_padding(false, true)
            - crate::overview::overview_bottom_padding(false, false),
        pad
    );
}

#[test]
fn smoke_30_low_height_update_entry_keeps_notifications_reachable() {
    use crate::update_ui::{UpdateCardState, compact_update_entry_should_show};

    let available = UpdateCardState::Available {
        version: "0.3.5-dev.1".into(),
        notes: Vec::new(),
    };
    let downloading = UpdateCardState::Downloading {
        version: "0.3.5-dev.1".into(),
        downloaded: 42,
        total: 100,
        verifying: false,
    };
    let ready = UpdateCardState::Ready {
        version: "0.3.5-dev.1".into(),
        notes: Vec::new(),
    };
    let failed = UpdateCardState::Failed {
        version: "0.3.5-dev.1".into(),
        reason: "network".into(),
    };
    let whats_new = UpdateCardState::WhatsNew {
        version: "0.3.5-dev.1".into(),
        notes: Vec::new(),
    };
    assert!(compact_update_entry_should_show(
        &available, false, true, false, 739.0
    ));
    assert!(!compact_update_entry_should_show(
        &available, false, true, false, 740.0
    ));
    assert!(compact_update_entry_should_show(
        &downloading,
        false,
        true,
        false,
        753.0
    ));
    assert!(!compact_update_entry_should_show(
        &downloading,
        false,
        true,
        false,
        754.0
    ));
    assert!(compact_update_entry_should_show(
        &available, false, true, true, 740.0
    ));
    assert!(compact_update_entry_should_show(
        &downloading,
        false,
        true,
        true,
        740.0
    ));
    assert!(compact_update_entry_should_show(
        &ready, false, true, true, 640.0
    ));
    assert!(compact_update_entry_should_show(
        &failed, false, true, true, 640.0
    ));
    assert!(compact_update_entry_should_show(
        &whats_new, false, true, true, 640.0
    ));
    assert!(!compact_update_entry_should_show(
        &available, true, true, false, 640.0
    ));
    assert!(!compact_update_entry_should_show(
        &available, false, false, false, 640.0
    ));
    assert!(!compact_update_entry_should_show(
        &UpdateCardState::Hidden,
        false,
        true,
        true,
        640.0
    ));
}

#[test]
fn smoke_31_feedback_dialog_scroll_and_fixed_footer_compact() {
    use crate::feedback::{feedback_diag_label, feedback_diag_row_layout, feedback_dialog_layout};

    for (width, height) in [(800.0, 640.0), (1280.0, 900.0), (480.0, 420.0)] {
        let layout = feedback_dialog_layout(width, height);
        assert!((320.0..=532.0).contains(&layout.width));
        assert!(layout.max_height <= height - 80.0);
        assert!(layout.max_height >= 280.0);
        assert!(layout.scrollable, "feedback body must stay scrollable");
        assert!(layout.footer_fixed, "feedback footer must stay pinned");
    }
    let row = feedback_diag_row_layout();
    assert!(row.full_width);
    assert!(row.align_start);
    assert!(row.flex_1);
    assert!(row.min_w_0);
    assert!(!row.truncate);
    assert!(!feedback_diag_label().is_empty());
}

#[test]
fn smoke_32_reduce_motion_union_and_console_ctrl_k_guard() {
    use crate::command::command_palette_open_allowed;
    use crate::motion_polish::effective_reduce_motion;

    assert!(!effective_reduce_motion(false, false));
    assert!(effective_reduce_motion(false, true));
    assert!(effective_reduce_motion(true, false));
    assert!(effective_reduce_motion(true, true));

    assert!(command_palette_open_allowed(false, false));
    assert!(!command_palette_open_allowed(true, false));
    assert!(!command_palette_open_allowed(false, true));
    assert!(!command_palette_open_allowed(true, true));

    let ctrl = Modifiers {
        control: true,
        ..Modifiers::default()
    };
    assert!(import_shortcut_allowed(
        false, "v", &ctrl, true, false, false, false, false
    ));
    assert!(!import_shortcut_allowed(
        false, "v", &ctrl, true, false, false, false, true
    ));
}

#[test]
fn smoke_33_subscription_busy_banner_and_schedule_controls_guard() {
    use crate::sub_ui::{
        SubscriptionFeedbackKind, subscription_feedback_icon, subscription_schedule_allowed,
        subscription_sheet_feedback,
    };

    let busy =
        subscription_sheet_feedback(None, Some("saved"), true).expect("busy feedback banner");
    assert_eq!(busy.kind, SubscriptionFeedbackKind::Busy);
    assert!(!busy.message.is_empty());
    assert!(matches!(
        subscription_feedback_icon(busy.kind),
        gpui_kit::component::IconName::Loader
    ));

    let error =
        subscription_sheet_feedback(Some("invalid"), Some("saved"), true).expect("error feedback");
    assert_eq!(error.kind, SubscriptionFeedbackKind::Error);
    assert!(matches!(
        subscription_feedback_icon(error.kind),
        gpui_kit::component::IconName::TriangleAlert
    ));

    let success =
        subscription_sheet_feedback(None, Some("saved"), false).expect("success feedback");
    assert_eq!(success.kind, SubscriptionFeedbackKind::Success);
    assert!(matches!(
        subscription_feedback_icon(success.kind),
        gpui_kit::component::IconName::Check
    ));
    assert!(!subscription_schedule_allowed(true));
    assert!(subscription_schedule_allowed(false));
}

#[test]
fn smoke_34_dismissed_external_conflict_stays_silent_for_same_fingerprint() {
    use crate::app::{dismiss_external_conflict_notice, update_external_conflict_notice};

    let mut notice = None;
    let mut shown_fp = None;
    let mut dismissed_fp = None;
    let first = update_external_conflict_notice(
        &mut notice,
        &mut shown_fp,
        &mut dismissed_fp,
        Some(("tun:Meta".to_string(), "notice-a".to_string())),
        false,
    );
    assert!(first);
    assert_eq!(notice.as_deref(), Some("notice-a"));
    assert_eq!(shown_fp.as_deref(), Some("tun:Meta"));
    dismiss_external_conflict_notice(&mut notice, &mut shown_fp, &mut dismissed_fp);
    assert!(notice.is_none());
    assert!(shown_fp.is_none());
    assert_eq!(dismissed_fp.as_deref(), Some("tun:Meta"));
    for _ in 0..4 {
        let shown = update_external_conflict_notice(
            &mut notice,
            &mut shown_fp,
            &mut dismissed_fp,
            Some(("tun:Meta".to_string(), "notice-a".to_string())),
            false,
        );
        assert!(!shown);
        assert!(notice.is_none());
    }
    assert_eq!(dismissed_fp.as_deref(), Some("tun:Meta"));
}

#[test]
fn smoke_34_external_conflict_reappears_after_reset_or_change() {
    use crate::app::{dismiss_external_conflict_notice, update_external_conflict_notice};

    let conflict_a = || Some(("tun:Meta".to_string(), "notice-a".to_string()));
    let conflict_b = || Some(("tun:SingBox".to_string(), "notice-b".to_string()));
    let mut notice = None;
    let mut shown_fp = None;
    let mut dismissed_fp = None;
    assert!(update_external_conflict_notice(
        &mut notice,
        &mut shown_fp,
        &mut dismissed_fp,
        conflict_a(),
        false,
    ));
    dismiss_external_conflict_notice(&mut notice, &mut shown_fp, &mut dismissed_fp);
    assert!(notice.is_none());
    assert!(!update_external_conflict_notice(
        &mut notice,
        &mut shown_fp,
        &mut dismissed_fp,
        None,
        false,
    ));
    assert!(dismissed_fp.is_none());
    assert!(update_external_conflict_notice(
        &mut notice,
        &mut shown_fp,
        &mut dismissed_fp,
        conflict_a(),
        false,
    ));
    assert_eq!(notice.as_deref(), Some("notice-a"));
    dismiss_external_conflict_notice(&mut notice, &mut shown_fp, &mut dismissed_fp);
    assert!(update_external_conflict_notice(
        &mut notice,
        &mut shown_fp,
        &mut dismissed_fp,
        conflict_b(),
        false,
    ));
    assert_eq!(notice.as_deref(), Some("notice-b"));
    assert_eq!(shown_fp.as_deref(), Some("tun:SingBox"));
    assert!(dismissed_fp.is_none());
    assert!(!update_external_conflict_notice(
        &mut notice,
        &mut shown_fp,
        &mut dismissed_fp,
        conflict_b(),
        false,
    ));
    assert_eq!(notice.as_deref(), Some("notice-b"));
}

#[test]
fn smoke_34_coexist_preference_suppresses_external_conflict_notice() {
    use crate::app::{dismiss_external_conflict_notice, update_external_conflict_notice};

    let conflict = || Some(("tun:Meta".to_string(), "notice-a".to_string()));
    let mut notice = None;
    let mut shown_fp = None;
    let mut dismissed_fp = None;
    assert!(update_external_conflict_notice(
        &mut notice,
        &mut shown_fp,
        &mut dismissed_fp,
        conflict(),
        false,
    ));
    assert!(!update_external_conflict_notice(
        &mut notice,
        &mut shown_fp,
        &mut dismissed_fp,
        conflict(),
        true,
    ));
    assert!(notice.is_none());
    assert!(shown_fp.is_none());
    assert!(dismissed_fp.is_none());
    assert!(!update_external_conflict_notice(
        &mut notice,
        &mut shown_fp,
        &mut dismissed_fp,
        conflict(),
        true,
    ));
    assert!(notice.is_none());
    assert!(update_external_conflict_notice(
        &mut notice,
        &mut shown_fp,
        &mut dismissed_fp,
        conflict(),
        false,
    ));
    assert_eq!(notice.as_deref(), Some("notice-a"));
    dismiss_external_conflict_notice(&mut notice, &mut shown_fp, &mut dismissed_fp);
    assert!(notice.is_none());
}

#[test]
fn smoke_35_overview_capsule_safe_padding_and_update_service_capsule_action() {
    use crate::update_ui::{bottom_capsule_safe_padding, tun_service_upgrade_action_visible};

    assert_eq!(
        crate::overview::overview_bottom_padding(false, true)
            - crate::overview::overview_bottom_padding(false, false),
        bottom_capsule_safe_padding(true),
        "overview must reserve bottom capsule safe padding"
    );
    let _upgrade_action = crate::settings::TunServiceAction::Upgrade;
    assert!(!tun_service_upgrade_action_visible(false, None));
    assert!(!tun_service_upgrade_action_visible(
        false,
        Some("Network timeout")
    ));
    assert!(tun_service_upgrade_action_visible(true, None));
    let upgrade_message = weir_text!(
        "检测到旧版 TUN 服务，请点击“更新服务”完成同步后再开启",
        "Outdated TUN service detected; click \"Update service\" to sync before enabling"
    );
    assert!(tun_service_upgrade_action_visible(
        false,
        Some(upgrade_message)
    ));
}

#[test]
fn smoke_36_window_close_destroys_ui_without_stopping_l1() {
    use crate::app::{WindowCloseAction, on_app_quit_should_notify_l1, window_close_action};

    let close_with_tray = window_close_action(false, true);
    assert_eq!(close_with_tray, WindowCloseAction::ExitUiKeepDaemon);
    assert!(!on_app_quit_should_notify_l1(Some(close_with_tray), false));

    let close_without_tray = window_close_action(false, false);
    assert_eq!(close_without_tray, WindowCloseAction::FullExit);
    assert!(on_app_quit_should_notify_l1(
        Some(close_without_tray),
        false
    ));

    for tray_ready in [false, true] {
        let explicit = window_close_action(true, tray_ready);
        assert_eq!(explicit, WindowCloseAction::FullExit);
        assert!(on_app_quit_should_notify_l1(Some(explicit), true));
    }
    assert!(on_app_quit_should_notify_l1(None, true));
    assert!(!on_app_quit_should_notify_l1(None, false));

    let _show_main_window: fn() = crate::runtime::show_main_window;
    let _full_exit_requested: fn() -> bool = crate::runtime::full_exit_requested;
    for action in [
        WindowCloseAction::ExitUiKeepDaemon,
        WindowCloseAction::FullExit,
    ] {
        match action {
            WindowCloseAction::ExitUiKeepDaemon | WindowCloseAction::FullExit => {}
        }
    }
}

#[test]
fn smoke_37_supervisor_snapshot_exposes_tray_ready() {
    let mut snapshot = weir_contract::SupervisorSnapshot::default();
    assert!(!snapshot.tray_ready);
    snapshot.tray_ready = true;
    let value = serde_json::to_value(&snapshot).expect("snapshot JSON");
    assert_eq!(value["tray_ready"], serde_json::json!(true));
}
