#[cfg(test)]
mod _test_only_guard {}

use super::*;

#[test]
fn smoke_14_port_apply_state_machine_clears_waiting_on_every_outcome() {
    use std::time::{Duration, Instant};

    use crate::app::{
        DEFAULT_PORT_APPLY_TIMEOUT, PortApplyOutcome, PortApplyTracker, TUN_PORT_APPLY_TIMEOUT,
        port_apply_notice,
    };
    use weir_contract::SupervisorSnapshot;

    assert_eq!(DEFAULT_PORT_APPLY_TIMEOUT, Duration::from_secs(5));
    assert_eq!(TUN_PORT_APPLY_TIMEOUT, Duration::from_secs(15));
    let mut tracker = PortApplyTracker::new();
    let seq = tracker.begin(Some(27890), Instant::now());
    assert_eq!(
        tracker.on_rpc_result(seq, true, String::new(), None, Some(27890)),
        Some(PortApplyOutcome::Applied {
            requested: Some(27890),
            actual: 27890
        })
    );
    assert_eq!(
        tracker.on_rpc_result(seq, true, String::new(), None, Some(27890)),
        None,
        "consumed responses must not replay"
    );
    assert!(
        port_apply_notice(&PortApplyOutcome::Applied {
            requested: Some(27890),
            actual: 27890
        })
        .expect("applied notice")
        .contains("27890")
    );

    let conflict_seq = tracker.begin(Some(27891), Instant::now());
    let conflict = tracker
        .on_rpc_result(conflict_seq, true, String::new(), Some(27891), Some(17891))
        .expect("conflict outcome");
    assert_eq!(
        conflict,
        PortApplyOutcome::Conflict {
            requested: 27891,
            actual: 17891
        }
    );
    let conflict_notice = port_apply_notice(&conflict).expect("conflict notice");
    assert!(conflict_notice.contains("27891"));
    assert!(conflict_notice.contains("17891"));

    let error_seq = tracker.begin(Some(27890), Instant::now());
    let failed = tracker
        .on_rpc_result(
            error_seq,
            false,
            "unsupported contract version".to_string(),
            None,
            None,
        )
        .expect("error outcome");
    assert!(matches!(failed, PortApplyOutcome::Failed { .. }));
    let failure_notice = port_apply_notice(&failed).expect_err("failure notice");
    assert_eq!(
        failure_notice,
        weir_text!(
            "本地代理端口应用失败：后台核心版本不兼容，请重启或覆盖安装一次",
            "Port update failed: background core version is incompatible. Restart or reinstall over the existing build once."
        )
    );

    let first_seq = tracker.begin(Some(27890), Instant::now());
    let second_seq = tracker.begin(None, Instant::now());
    assert_ne!(first_seq, second_seq);
    assert_eq!(
        tracker.on_rpc_result(first_seq, true, String::new(), None, Some(27890)),
        None,
        "stale response sequence must be ignored"
    );
    assert_eq!(
        tracker.on_rpc_result(second_seq, true, String::new(), None, Some(17890)),
        Some(PortApplyOutcome::Applied {
            requested: None,
            actual: 17890
        })
    );

    let snapshot = SupervisorSnapshot {
        preferred_mixed_port: Some(27890),
        mixed_port: 27890,
        ..SupervisorSnapshot::default()
    };
    let snapshot_seq = tracker.begin(Some(27890), Instant::now());
    assert_eq!(
        tracker.on_snapshot(&snapshot),
        Some(PortApplyOutcome::Applied {
            requested: Some(27890),
            actual: 27890
        })
    );
    assert_eq!(
        tracker.on_rpc_result(snapshot_seq, true, String::new(), None, Some(27890)),
        None
    );

    let mut timed = PortApplyTracker::with_timeout(Duration::from_millis(15));
    let timed_seq = timed.begin(Some(27890), Instant::now());
    assert_eq!(
        timed.on_rpc_result(timed_seq, true, String::new(), None, None),
        Some(PortApplyOutcome::Applied {
            requested: Some(27890),
            actual: 27890
        })
    );
    let timed_seq = timed.begin(Some(27890), Instant::now());
    assert!(timed.take_expired(Instant::now()).is_none());
    std::thread::sleep(Duration::from_millis(25));
    let expired = timed.take_expired(Instant::now()).expect("timeout expires");
    assert_eq!(expired.seq, timed_seq);
    assert_eq!(expired.target, Some(27890));
    assert!(timed.take_expired(Instant::now()).is_none());
    let timeout_notice = port_apply_notice(&PortApplyOutcome::TimedOut {
        requested: Some(27890),
    })
    .expect_err("timeout feedback");
    assert!(!timeout_notice.is_empty());
    assert_eq!(
        timed.on_rpc_result(timed_seq, true, String::new(), None, Some(27890)),
        Some(PortApplyOutcome::Applied {
            requested: Some(27890),
            actual: 27890
        }),
        "late success after timeout must clear the timeout capsule"
    );
}

#[test]
fn port_apply_tun_allows_six_second_success_and_reconciles_late_snapshot() {
    use std::time::{Duration, Instant};

    use crate::app::{PortApplyOutcome, PortApplyTracker, port_apply_notice};
    use weir_contract::SupervisorSnapshot;

    let start = Instant::now();
    let mut tun = PortApplyTracker::new();
    let seq = tun.begin_for_mode(Some(27890), start, true);
    assert!(
        tun.take_expired(start + Duration::from_secs(6)).is_none(),
        "TUN port switching must keep a 15s budget and not time out at 2.5s"
    );
    assert_eq!(
        tun.on_rpc_result(seq, true, String::new(), None, Some(27890)),
        Some(PortApplyOutcome::Applied {
            requested: Some(27890),
            actual: 27890
        })
    );

    let normal_start = Instant::now();
    let mut normal = PortApplyTracker::new();
    let normal_seq = normal.begin_for_mode(Some(27890), normal_start, false);
    assert!(
        normal
            .take_expired(normal_start + Duration::from_millis(4999))
            .is_none()
    );
    let normal_expired = normal
        .take_expired(normal_start + Duration::from_secs(5))
        .expect("normal mode uses the 5s budget");
    assert_eq!(normal_expired.seq, normal_seq);

    let timeout_start = Instant::now();
    let mut slow = PortApplyTracker::new();
    let _slow_seq = slow.begin_for_mode(Some(27890), timeout_start, true);
    let expired = slow
        .take_expired(timeout_start + Duration::from_secs(16))
        .expect("TUN timeout after 15s");
    assert_eq!(expired.target, Some(27890));
    let timeout_notice = port_apply_notice(&PortApplyOutcome::TimedOut {
        requested: Some(27890),
    })
    .expect_err("timeout starts as an error capsule");
    assert!(!timeout_notice.is_empty());
    let snapshot = SupervisorSnapshot {
        preferred_mixed_port: Some(27890),
        mixed_port: 27890,
        ..SupervisorSnapshot::default()
    };
    let reconciled = slow
        .on_snapshot(&snapshot)
        .expect("aligned snapshot must clear timeout");
    assert_eq!(
        reconciled,
        PortApplyOutcome::Applied {
            requested: Some(27890),
            actual: 27890
        }
    );
    assert!(port_apply_notice(&reconciled).is_ok());
    assert_eq!(slow.on_snapshot(&snapshot), None, "reconcile only once");
}

#[test]
fn port_apply_default_reset_reconciles_snapshot_and_conflict_stays_immediate() {
    use std::time::{Duration, Instant};

    use crate::app::{PortApplyOutcome, PortApplyTracker};
    use weir_contract::SupervisorSnapshot;

    let now = Instant::now();
    let mut reset = PortApplyTracker::new();
    let seq = reset.begin_for_mode(None, now, true);
    let snapshot = SupervisorSnapshot {
        preferred_mixed_port: None,
        mixed_port: 17890,
        ..SupervisorSnapshot::default()
    };
    assert_eq!(
        reset.on_snapshot(&snapshot),
        Some(PortApplyOutcome::Applied {
            requested: None,
            actual: 17890
        }),
        "reset-to-default must converge once preferred_mixed_port is cleared"
    );
    assert_eq!(
        reset.on_rpc_result(seq, true, String::new(), None, Some(17890)),
        None,
        "snapshot reconciliation consumes the pending request"
    );

    let timeout_now = Instant::now();
    let mut late_default = PortApplyTracker::new();
    let _ = late_default.begin_for_mode(None, timeout_now, true);
    assert!(
        late_default
            .take_expired(timeout_now + Duration::from_secs(16))
            .is_some()
    );
    assert_eq!(
        late_default.on_snapshot(&snapshot),
        Some(PortApplyOutcome::Applied {
            requested: None,
            actual: 17890
        }),
        "late default-reset snapshot must also clear the timeout capsule"
    );

    let mut conflict = PortApplyTracker::new();
    let conflict_seq = conflict.begin_for_mode(Some(27891), Instant::now(), true);
    let immediate = conflict
        .on_rpc_result(conflict_seq, true, String::new(), Some(27891), Some(17891))
        .expect("conflict resolves immediately even with TUN enabled");
    assert_eq!(
        immediate,
        PortApplyOutcome::Conflict {
            requested: 27891,
            actual: 17891
        }
    );
    let mut immediate_error = PortApplyTracker::new();
    let error_seq = immediate_error.begin_for_mode(Some(27891), Instant::now(), false);
    let failed = immediate_error
        .on_rpc_result(error_seq, false, "rejected".to_string(), None, None)
        .expect("RPC rejection resolves immediately");
    assert!(matches!(failed, PortApplyOutcome::Failed { .. }));
}

#[test]
fn smoke_15_supervisor_version_handshake_restarts_old_process_and_warns_split_brain() {
    use crate::runtime::{
        SupervisorHandshake, evaluate_supervisor_handshake, parse_core_version_output,
    };

    assert_eq!(
        parse_core_version_output("weir 0.3.2\n"),
        Some("0.3.2".to_string())
    );
    assert_eq!(
        parse_core_version_output("weir 0.3.2-dev-17\r\n"),
        Some("0.3.2-dev-17".to_string())
    );
    assert_eq!(parse_core_version_output("not a version"), None);
    assert_eq!(
        evaluate_supervisor_handshake("0.3.2", Some("0.3.2"), Some("0.3.2")),
        SupervisorHandshake::Compatible
    );
    assert_eq!(
        evaluate_supervisor_handshake("0.3.2", Some("0.3.2"), Some("0.3.1")),
        SupervisorHandshake::RestartSupervisor {
            supervisor_version: "0.3.1".to_string(),
            disk_version: "0.3.2".to_string()
        }
    );
    assert!(matches!(
        evaluate_supervisor_handshake("0.3.2", Some("0.3.2"), Some("")),
        SupervisorHandshake::RestartSupervisor { .. }
    ));
    assert!(matches!(
        evaluate_supervisor_handshake("0.3.2", Some("0.3.1"), Some("0.3.1")),
        SupervisorHandshake::SplitBrain { .. }
    ));
    assert!(matches!(
        evaluate_supervisor_handshake("0.3.2", None, Some("0.3.2")),
        SupervisorHandshake::SplitBrain { .. }
    ));
    let notice = crate::bridge::version_mismatch_notice("0.3.2", Some("0.3.1"), Some("0.3.1"));
    assert!(notice.contains("0.3.2"));
    assert!(notice.contains("0.3.1"));
    assert!(notice.contains(weir_text!("覆盖安装", "reinstall")));
}

#[test]
fn smoke_16_drawer_update_entry_survives_sheet_dismiss_and_opens_modal() {
    use crate::update_ui::{UpdateCardState, UpdateDrawerStage, UpdateModalKind, UpdateUiState};

    let dir = temp_dir("drawer-update-entry");
    let mut update = UpdateUiState::load(&dir, "0.3.3-dev-38", false, false, false);
    assert!(
        update.drawer_entry().is_none(),
        "drawer has no new-version entry before an update is available"
    );

    assert!(update.on_available(&dir, "0.3.3-dev-39".into(), Vec::new()));
    let entry = update
        .drawer_entry()
        .expect("drawer open state must present the available update entry");
    assert_eq!(entry.version, "0.3.3-dev-39");
    assert_eq!(entry.stage, UpdateDrawerStage::Available);
    assert!(entry.can_view());
    assert!(entry.can_download());
    assert!(!entry.can_restart());

    assert!(!update.on_advanced_sheet_closed());
    assert!(
        update.card_is_visible(),
        "closing the advanced sheet via backdrop must keep the floating update card"
    );
    assert!(matches!(
        update.card,
        UpdateCardState::Available { ref version, .. } if version == "0.3.3-dev-39"
    ));
    assert!(
        update.open_notes_modal(&dir),
        "the centered update dialog remains reachable after sheet dismissal"
    );
    assert_eq!(
        update.modal.as_ref().map(|modal| modal.kind),
        Some(UpdateModalKind::Available)
    );
    assert_eq!(
        update.modal.as_ref().map(|modal| modal.version.as_str()),
        Some("0.3.3-dev-39")
    );
    update.close_modal();
    assert!(
        update.card_is_visible(),
        "closing the centered update dialog must leave the update card intact"
    );

    assert!(update.on_ready("0.3.3-dev-39".into(), Vec::new()));
    let ready = update.drawer_entry().expect("ready entry stays visible");
    assert_eq!(ready.stage, UpdateDrawerStage::Ready);
    assert!(ready.can_view());
    assert!(!ready.can_download());
    assert!(ready.can_restart());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn smoke_17_download_failure_stays_visible_and_retry_recovers() {
    use crate::update_ui::{UpdateCardState, UpdateDrawerStage, UpdateUiState};

    let dir = temp_dir("download-failed-retry");
    let mut update = UpdateUiState::load(&dir, "0.3.3-dev-38", false, false, false);
    assert!(update.on_available(&dir, "0.3.3-dev-39".into(), Vec::new()));
    assert!(update.begin_download("0.3.3-dev-39"));
    assert!(matches!(update.card, UpdateCardState::Downloading { .. }));
    assert!(update.on_download_failed(
        &dir,
        "0.3.3-dev-39",
        "Source verification failed · HTTP 500".into()
    ));
    assert!(
        update.card_is_visible(),
        "a failed download must never silently hide the update card"
    );
    assert!(matches!(
        &update.card,
        UpdateCardState::Failed { version, reason }
            if version == "0.3.3-dev-39" && reason.contains("HTTP 500")
    ));
    let failed = update
        .drawer_entry()
        .expect("drawer must expose the failed download entry");
    assert_eq!(failed.stage, UpdateDrawerStage::Failed);
    assert!(failed.can_retry());
    assert!(!failed.can_view());
    assert!(!failed.can_download());
    assert!(!failed.can_restart());
    assert!(
        failed
            .failure_reason
            .as_deref()
            .is_some_and(|reason| reason.contains("HTTP 500"))
    );

    assert!(
        update.begin_download("0.3.3-dev-39"),
        "retry download restarts from the visible Failed state"
    );
    assert!(matches!(
        &update.card,
        UpdateCardState::Downloading { version, downloaded: 0, total: 0, .. }
            if version == "0.3.3-dev-39"
    ));
    assert!(update.on_download_progress("0.3.3-dev-39", 48, 100));
    assert!(update.on_ready("0.3.3-dev-39".into(), Vec::new()));
    assert!(matches!(update.card, UpdateCardState::Ready { .. }));
    assert!(update.on_handoff_failed(
        "0.3.3-dev-39",
        "Could not start full-package update · access denied".into()
    ));
    assert!(matches!(
        &update.card,
        UpdateCardState::Failed { version, reason }
            if version == "0.3.3-dev-39" && reason.contains("full-package update")
    ));
    assert!(update.card_is_visible());
    assert!(update.begin_download("0.3.3-dev-39"));
    assert!(matches!(update.card, UpdateCardState::Downloading { .. }));
    assert!(update.on_ready("0.3.3-dev-39".into(), Vec::new()));

    let mut dismiss = UpdateUiState::load(&dir, "0.3.3-dev-38", false, false, false);
    assert!(dismiss.on_available(&dir, "0.3.3-dev-40".into(), Vec::new()));
    assert!(dismiss.begin_download("0.3.3-dev-40"));
    assert!(dismiss.on_download_failed(&dir, "0.3.3-dev-40", "Network timeout".into()));
    assert!(dismiss.dismiss_failed());
    assert!(!dismiss.card_is_visible());
    assert!(!dismiss.dismiss_failed());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn smoke_18_update_card_floats_independently_with_capsule_avoidance_and_zero_flow() {
    use crate::update_ui::{
        UpdateCardState, update_card_overlay_placement, update_card_should_float,
    };

    let available = UpdateCardState::Available {
        version: "0.3.3-dev-39".into(),
        notes: Vec::new(),
    };
    let hidden = UpdateCardState::Hidden;

    let base = update_card_overlay_placement(false, false);
    assert!(base.absolute, "the update card must be an absolute overlay");
    assert_eq!(base.right, 20.0);
    assert_eq!(base.bottom, 78.0);
    assert_eq!(base.flow_height, 0.0);

    let raised = update_card_overlay_placement(false, true);
    assert!(raised.absolute);
    assert!(
        raised.bottom > base.bottom,
        "a visible bottom capsule must raise the overlay bottom offset"
    );
    assert_eq!(raised.flow_height, 0.0);

    let compact_base = update_card_overlay_placement(true, false);
    let compact_raised = update_card_overlay_placement(true, true);
    assert!(compact_raised.bottom > compact_base.bottom);
    assert_eq!(compact_base.flow_height, 0.0);
    assert_eq!(compact_raised.flow_height, 0.0);

    assert_eq!(
        update_card_overlay_placement(false, false).flow_height,
        0.0,
        "showing or hiding the card must never reserve main-content flow height"
    );
    assert!(update_card_should_float(
        &available, false, false, true, false, 740.0
    ));
    assert!(
        update_card_should_float(&available, false, true, true, false, 740.0),
        "capsule avoidance raises the floating card instead of hiding it or squeezing flow"
    );
    assert!(!update_card_should_float(
        &hidden, false, false, true, false, 740.0
    ));
    assert!(!update_card_should_float(
        &available, true, false, true, false, 740.0
    ));
    assert!(!update_card_should_float(
        &available, false, true, true, false, 739.0
    ));
}

#[test]
fn smoke_20_initial_font_config_excludes_missing_font_probe() {
    let theme = gpui_kit::component::Theme::default();
    let missing_probe = concat!("gpui-kit-font-that-", "is-not-installed");
    assert!(!theme.font_family.as_ref().is_empty());
    assert!(!theme.mono_font_family.as_ref().is_empty());
    assert_ne!(theme.font_family.as_ref(), missing_probe);
    assert_ne!(theme.mono_font_family.as_ref(), missing_probe);
    let mut explicit_theme = gpui_kit::component::Theme::default();
    explicit_theme.mono_font_family = "ExplicitMono".into();
    assert_eq!(explicit_theme.mono_font_family.as_ref(), "ExplicitMono");
}

#[test]
fn smoke_19_initial_window_fits_scaled_monitor_work_areas() {
    use crate::fit_initial_window_to_work_area;
    use gpui_kit::{bounds, point, px, size};

    let desired = size(px(1120.), px(740.));
    let minimum = size(px(800.), px(640.));
    let work = |left: f32, top: f32, width: f32, height: f32| {
        Some(bounds(
            point(px(left), px(top)),
            size(px(width), px(height)),
        ))
    };
    let work_f32 =
        |width: f32, height: f32| bounds(point(px(0.), px(0.)), size(px(width), px(height)));

    let w150 = work_f32(1920.0 / 1.5, 1040.0 / 1.5);
    let (fitted, fitted_min) = fit_initial_window_to_work_area(desired, minimum, Some(w150));
    assert!(fitted.height.as_f32() <= w150.size.height.as_f32() + 0.01);
    assert!(fitted.height.as_f32() < 740.0);
    assert!(fitted_min.height.as_f32() <= w150.size.height.as_f32() + 0.01);

    let w100 = work_f32(1366.0, 728.0);
    let (fitted, fitted_min) = fit_initial_window_to_work_area(desired, minimum, Some(w100));
    assert!(fitted.height.as_f32() <= w100.size.height.as_f32() + 0.01);
    assert!(fitted_min.height.as_f32() <= w100.size.height.as_f32() + 0.01);

    let w125 = work_f32(2560.0 / 1.25, 1400.0 / 1.25);
    let (fitted, fitted_min) = fit_initial_window_to_work_area(desired, minimum, Some(w125));
    assert_eq!(fitted.width.as_f32(), 1120.0);
    assert_eq!(fitted.height.as_f32(), 740.0);
    assert_eq!(fitted_min.width.as_f32(), 800.0);
    assert_eq!(fitted_min.height.as_f32(), 640.0);

    let tiny_scaled = work_f32(1366.0 / 1.25, 728.0 / 1.25);
    let (fitted, fitted_min) = fit_initial_window_to_work_area(desired, minimum, Some(tiny_scaled));
    assert!(fitted.width.as_f32() <= tiny_scaled.size.width.as_f32() + 0.01);
    assert!(fitted.height.as_f32() <= tiny_scaled.size.height.as_f32() + 0.01);
    assert!(fitted_min.height.as_f32() <= tiny_scaled.size.height.as_f32() + 0.01);

    let tiny = work_f32(320.0, 240.0);
    let (fitted, fitted_min) = fit_initial_window_to_work_area(desired, minimum, Some(tiny));
    assert_eq!(fitted.width.as_f32(), 320.0);
    assert_eq!(fitted.height.as_f32(), 240.0);
    assert_eq!(fitted_min.width.as_f32(), 320.0);
    assert_eq!(fitted_min.height.as_f32(), 240.0);

    for invalid in [
        Some(bounds(point(px(0.), px(0.)), size(px(0.), px(0.)))),
        Some(bounds(point(px(0.), px(0.)), size(px(-10.), px(-20.)))),
        None,
    ] {
        let (fitted, fitted_min) = fit_initial_window_to_work_area(desired, minimum, invalid);
        assert!(fitted.width.as_f32().is_finite() && fitted.width.as_f32() > 0.0);
        assert!(fitted.height.as_f32().is_finite() && fitted.height.as_f32() > 0.0);
        assert!(fitted_min.width.as_f32().is_finite() && fitted_min.width.as_f32() > 0.0);
        assert!(fitted_min.height.as_f32().is_finite() && fitted_min.height.as_f32() > 0.0);
    }

    let (fitted, fitted_min) =
        fit_initial_window_to_work_area(desired, minimum, work(0.0, 0.0, 1.0, 1.0));
    assert_eq!(fitted.width.as_f32(), 1.0);
    assert_eq!(fitted.height.as_f32(), 1.0);
    assert_eq!(fitted_min.width.as_f32(), 1.0);
    assert_eq!(fitted_min.height.as_f32(), 1.0);
}

#[test]
fn smoke_19b_small_logical_work_areas_complete_presentation_loop() {
    use crate::app::{PresentationWindowAction, presentation_window_action};
    use crate::fit_initial_window_to_work_area;
    use gpui_kit::{bounds, point, px, size};
    use weir_contract::instance::{
        effective_main_window_min_size, main_window_size_valid_for_work_area,
    };

    let desired = size(px(1120.), px(740.));
    let minimum = size(px(800.), px(640.));
    for (native_width, native_height, scale) in
        [(1366.0_f32, 768.0_f32, 1.25_f32), (1920.0, 1080.0, 1.75)]
    {
        let logical = (native_width / scale, native_height / scale);
        let work_area = bounds(point(px(0.), px(0.)), size(px(logical.0), px(logical.1)));
        let (fitted, fitted_min) =
            fit_initial_window_to_work_area(desired, minimum, Some(work_area));
        let fitted_width = fitted.width.as_f32();
        let fitted_height = fitted.height.as_f32();
        let expected_min = effective_main_window_min_size(Some(logical));
        assert!((fitted_min.width.as_f32() - expected_min.0).abs() < 0.01);
        assert!((fitted_min.height.as_f32() - expected_min.1).abs() < 0.01);
        assert!(fitted_height <= logical.1 + 0.01);
        assert!(main_window_size_valid_for_work_area(
            fitted_width,
            fitted_height,
            Some(logical)
        ));
        assert_eq!(
            presentation_window_action(fitted_width, fitted_height, None, Some(logical)),
            PresentationWindowAction::Present,
            "the fitted start window must present without resizing"
        );

        let action = presentation_window_action(320.0, 240.0, Some((1120.0, 740.0)), Some(logical));
        let PresentationWindowAction::Resize(width, height) = action else {
            panic!("a collapsed window must be resized before presentation");
        };
        assert!(width <= logical.0 + 0.01 && height <= logical.1 + 0.01);
        assert!(main_window_size_valid_for_work_area(
            width,
            height,
            Some(logical)
        ));
        assert_eq!(
            presentation_window_action(width, height, Some((width, height)), Some(logical)),
            PresentationWindowAction::Present
        );
    }
}

#[test]
fn smoke_21_bottom_capsule_floats_absolute_with_shared_card_avoidance() {
    use crate::update_ui::{
        bottom_capsule_overlay_placement, bottom_overlay_metrics, update_card_overlay_placement,
    };

    for compact in [false, true] {
        let metrics = bottom_overlay_metrics(compact);
        let capsule = bottom_capsule_overlay_placement(compact);
        assert!(
            capsule.absolute,
            "bottom capsule must be an absolute overlay"
        );
        assert_eq!(capsule.flow_height, 0.0);
        assert_eq!(metrics.capsule_flow_height, 0.0);
        assert!(
            capsule.mouse_passthrough_outside_content,
            "blank overlay margins around the centered capsule must pass pointer input through"
        );
        assert_eq!(capsule.bottom, metrics.capsule_bottom);
        assert_eq!(capsule.height, metrics.capsule_height);
        assert!(capsule.bottom >= metrics.nav_height);

        let base = update_card_overlay_placement(compact, false);
        let raised = update_card_overlay_placement(compact, true);
        assert_eq!(
            raised.bottom - base.bottom,
            metrics.card_capsule_clearance,
            "update card and capsule must share one avoidance-height calculation"
        );
        assert_eq!(metrics.card_capsule_clearance, metrics.capsule_height + 8.0);
        assert_eq!(raised.bottom - base.bottom, metrics.capsule_height + 8.0);
    }
}

#[test]
fn smoke_22_widescreen_pages_share_max_width_and_traffic_columns_fill() {
    use crate::page_layout::{
        PAGE_MAX_WIDTH, page_content_left, page_content_width, page_pad_x, page_title_left,
    };
    use crate::traffic::traffic_column_widths;

    assert!(
        (1040.0..=1120.0).contains(&PAGE_MAX_WIDTH),
        "shared page max width must stay within the requested range"
    );
    for (viewport_width, viewport_height) in [(1920.0_f32, 1080.0_f32), (2560.0_f32, 1440.0_f32)] {
        assert!(viewport_height >= 1080.0);
        let content_width = page_content_width(viewport_width);
        assert_eq!(content_width, PAGE_MAX_WIDTH);
        assert!((1040.0..=1120.0).contains(&content_width));
        let content_left = page_content_left(viewport_width);
        assert!(
            (content_left * 2.0 + content_width - viewport_width).abs() < 0.01,
            "max-width content must be horizontally centered at {viewport_width}x{viewport_height}"
        );
        let expected_title_x = content_left + page_pad_x(false);
        assert!((page_title_left(viewport_width, false) - expected_title_x).abs() < 0.01);

        let card_width = content_width - 2.0 * page_pad_x(false);
        let layout = traffic_column_widths(false, card_width);
        assert!(
            (layout.total_width() - card_width).abs() < 0.01,
            "traffic columns must fill the card width: {layout:?}"
        );
        assert_eq!(layout.right_gap, 0.0);
        assert!(layout.host + layout.rule > 400.0);
        assert!(layout.process > 0.0);
        assert!(layout.close <= 44.0);

        let compact_card_width = 800.0 - 2.0 * page_pad_x(true);
        let compact = traffic_column_widths(true, compact_card_width);
        assert!((compact.total_width() - compact_card_width).abs() < 0.01);
        assert_eq!(compact.right_gap, 0.0);
        assert_eq!(compact.process, 0.0);
        assert_eq!(compact.network, 0.0);
    }
}

#[test]
fn smoke_23_manual_check_clears_dismissed_failure_and_restores_drawer_actions() {
    use crate::update_ui::{UpdateCardState, UpdateDrawerStage, UpdateUiState};

    let dir = temp_dir("manual-check-after-failed-dismiss");
    let version = "0.3.3-dev-41";
    let notes = vec![weir_updater::ReleaseNoteSection {
        title: "Updates".into(),
        items: vec!["Weak-network transfer".into()],
    }];
    let mut update = UpdateUiState::load(&dir, "0.3.3-dev-40", false, false, false);
    assert!(update.on_available(&dir, version.into(), notes.clone()));
    assert!(update.begin_download(version));
    assert!(update.on_download_failed(&dir, version, "Network timeout".into()));
    assert!(
        update.dismiss_failed(),
        "user closes the failed floating card"
    );
    assert!(!update.card_is_visible());
    let fallback = update
        .drawer_entry()
        .expect("drawer must keep direct retry actions after closing the floating failure card");
    assert_eq!(fallback.stage, UpdateDrawerStage::Failed);
    assert!(fallback.can_retry());

    weir_updater::set_skipped_version(&dir, version).expect("seed dismissed marker");
    update.clear_dismissed_for_manual_check(&dir);
    assert!(
        weir_updater::load_skipped_version(&dir).is_none(),
        "explicit manual check clears the dismissed marker for the target"
    );
    assert!(update.on_manual_available(&dir, version.into(), notes));
    assert!(
        update.card_is_visible(),
        "manual Available restores the floating card"
    );
    assert!(matches!(
        &update.card,
        UpdateCardState::Available { version: active, .. } if active == version
    ));
    let available = update
        .drawer_entry()
        .expect("drawer must expose available update actions immediately");
    assert_eq!(available.version, version);
    assert_eq!(available.stage, UpdateDrawerStage::Available);
    assert!(
        available.can_view(),
        "drawer View update action must be available"
    );
    assert!(
        available.can_download(),
        "drawer Download update action must be available"
    );
    assert!(
        available.can_view() && available.can_download(),
        "both inline View update and Download update buttons are visible"
    );
    assert!(
        update.begin_download(version),
        "clicking Download update starts a fresh download"
    );
    assert!(matches!(
        &update.card,
        UpdateCardState::Downloading { version: active, .. } if active == version
    ));
    assert_eq!(
        update.drawer_entry().map(|entry| entry.stage),
        Some(UpdateDrawerStage::Downloading)
    );
    let _ = std::fs::remove_dir_all(&dir);
}
