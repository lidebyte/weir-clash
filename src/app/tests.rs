#[cfg(test)]
mod _test_only_guard {}

use super::{
    InFlightActions, ModePending, NodeSelectionPending, TakeoverMemory, VisibilityEffect,
    external_conflict_notice, latency_test_allowed, master_command_row, master_pill_text,
    take_matching_pending,
};
use crate::mock::ProxyMode;
use std::time::{Duration, Instant};
use weir_contract::{SupervisorSnapshot, weir_text};

#[test]
fn structured_errors_copy_real_titles_and_codes_without_tun_fallback() {
    use super::StatusCapsuleError;
    use crate::bridge::ActionCategory;
    use crate::error_copy::format_error_copy;

    let message = match super::parse_preferred_port_input("not-a-port") {
        Err(message) => message,
        Ok(_) => panic!("invalid port must fail validation"),
    };
    let port_error = StatusCapsuleError::new(ActionCategory::Port, "PORT_REJECTED", message);
    assert_eq!(port_error.title, ActionCategory::Port.title());
    assert_eq!(
        port_error.title,
        weir_text!("本地端口设置失败", "Local port setting failed")
    );
    let copy = format_error_copy(
        &port_error.title,
        &port_error.message,
        port_error.detail.as_deref(),
        &port_error.code,
    );
    assert!(copy.contains("PORT_REJECTED"), "{copy}");
    assert!(copy.contains(&port_error.title), "{copy}");
    assert!(!copy.contains("TUN_OPERATION_FAILED"), "{copy}");
    assert!(!copy.contains("TUN 操作失败"), "{copy}");
    assert!(!copy.contains("TUN operation failed"), "{copy}");

    let prefixed = format!(
        weir_text!("模式切换失败：{}", "Mode switch failed: {}"),
        "bad mode"
    );
    let mode_error = StatusCapsuleError::action_failure(
        ActionCategory::Mode,
        Some("INVALID_MODE".to_string()),
        prefixed,
    );
    assert_eq!(
        mode_error.title,
        weir_text!("模式切换失败", "Mode switch failed")
    );
    assert_eq!(mode_error.code, "INVALID_MODE");
    let copy = format_error_copy(
        &mode_error.title,
        &mode_error.message,
        mode_error.detail.as_deref(),
        &mode_error.code,
    );
    assert!(copy.contains("INVALID_MODE"), "{copy}");
    assert!(!copy.contains("TUN_OPERATION_FAILED"), "{copy}");

    let fallback =
        StatusCapsuleError::action_failure(ActionCategory::Whitelist, None, "failed".to_string());
    assert_eq!(fallback.code, "WHITELIST_ACTION_FAILED");
    assert_eq!(
        fallback.title,
        weir_text!("白名单操作失败", "App whitelist operation failed")
    );
}

#[test]
fn in_flight_action_guard_blocks_double_clicks_and_releases_on_result_or_timeout() {
    let mut guard = InFlightActions::default();
    let now = Instant::now();
    assert!(guard.try_begin("subscription_select", 1, now, Duration::from_secs(30)));
    assert!(
        !guard.try_begin("subscription_select", 2, now, Duration::from_secs(30)),
        "second click before the first action settles must be rejected"
    );
    assert!(
        guard.try_begin("app_whitelist_set", 3, now, Duration::from_secs(30)),
        "distinct operation types keep independent guards"
    );
    assert!(!guard.finish("subscription_select", 99));
    assert!(guard.is_busy("subscription_select", now));
    assert!(guard.finish("subscription_select", 1));
    assert!(!guard.is_busy("subscription_select", now));
    assert!(guard.try_begin("subscription_select", 4, now, Duration::from_secs(30)));
    assert!(guard.is_busy("app_whitelist_set", now));
    assert!(guard.finish("app_whitelist_set", 3));
    assert!(guard.try_begin("app_whitelist_set", 6, now, Duration::from_secs(30)));

    let later = now + Duration::from_secs(31);
    assert!(
        !guard.is_busy("subscription_select", later),
        "timed out actions must release the guard"
    );
    assert!(!guard.is_busy("app_whitelist_set", later));
    assert!(guard.try_begin("subscription_select", 5, later, Duration::from_secs(30)));
}

#[test]
fn out_of_order_action_results_never_consume_the_newer_pending_baseline() {
    let mut mode_pending = Some(ModePending {
        request_seq: 1,
        previous: ProxyMode::Global,
        target: ProxyMode::Rule,
    });
    assert_eq!(
        mode_pending.as_ref().expect("first pending").previous,
        ProxyMode::Global
    );
    mode_pending = Some(ModePending {
        request_seq: 2,
        previous: ProxyMode::Rule,
        target: ProxyMode::Direct,
    });
    assert!(
        take_matching_pending(&mut mode_pending, 1, |slot| slot.request_seq).is_none(),
        "stale result must be dropped instead of rolling back the newer baseline"
    );
    let kept = mode_pending.as_ref().expect("newer pending remains");
    assert_eq!(kept.request_seq, 2);
    assert_eq!(kept.previous, ProxyMode::Rule);
    assert_eq!(kept.target, ProxyMode::Direct);
    let matched = take_matching_pending(&mut mode_pending, 2, |slot| slot.request_seq)
        .expect("matching result consumes the pending slot");
    assert_eq!(matched.previous, ProxyMode::Rule);
    assert!(mode_pending.is_none());

    let mut node_pending = Some(NodeSelectionPending {
        request_seq: 11,
        group_index: 0,
        previous_node_id: 1,
        previous_active_node_id: 1,
        target_node_id: 2,
    });
    assert!(
        take_matching_pending(&mut node_pending, 10, |slot| slot.request_seq).is_none(),
        "stale node result must not roll back the newer node baseline"
    );
    assert_eq!(
        node_pending
            .as_ref()
            .map(|slot| (slot.request_seq, slot.previous_node_id)),
        Some((11, 1))
    );
    let matched = take_matching_pending(&mut node_pending, 11, |slot| slot.request_seq)
        .expect("matching node result consumes the pending slot");
    assert_eq!(matched.previous_node_id, 1);
    assert!(node_pending.is_none());
}

#[test]
fn external_proxy_and_tun_conflicts_produce_gentle_bilingual_notice() {
    let mut snapshot = SupervisorSnapshot::default();
    assert!(external_conflict_notice(&snapshot).is_none());

    snapshot.system_proxy.external_proxy_detected = true;
    snapshot.system_proxy.external_proxy_endpoint = "127.0.0.1:7890".into();
    let (fingerprint, message) =
        external_conflict_notice(&snapshot).expect("foreign system proxy notice");
    assert!(fingerprint.contains("127.0.0.1:7890"));
    assert!(message.contains("127.0.0.1:7890"));
    assert!(message.contains(weir_text!("建议先关闭", "Close it before switching")));

    snapshot.tun.external_tun_detected = true;
    snapshot.tun.external_tun_detail = "Meta".into();
    let (fingerprint, message) =
        external_conflict_notice(&snapshot).expect("combined conflict notice");
    assert!(fingerprint.contains("tun:Meta"));
    assert!(message.contains("Meta"));
    assert!(message.contains(weir_text!("虚拟网卡", "virtual adapter")));

    snapshot.system_proxy.external_proxy_detected = false;
    snapshot.system_proxy.external_proxy_endpoint.clear();
    snapshot.tun.external_tun_detected = false;
    snapshot.tun.external_tun_detail.clear();
    assert!(external_conflict_notice(&snapshot).is_none());
}

#[test]
fn visibility_state_machine_ignores_warmup_and_pauses_resumes_cleanly() {
    use super::WeirApp;
    assert_eq!(
        WeirApp::visibility_effect(false, false, false),
        VisibilityEffect::IgnoreWarmup,
        "initial minimized warm-up stays active until first presentation"
    );
    assert_eq!(
        WeirApp::visibility_effect(true, false, false),
        VisibilityEffect::Pause
    );
    assert_eq!(
        WeirApp::visibility_effect(true, true, false),
        VisibilityEffect::Unchanged
    );
    assert_eq!(
        WeirApp::visibility_effect(true, true, true),
        VisibilityEffect::Resume
    );
    assert_eq!(
        WeirApp::visibility_effect(true, false, true),
        VisibilityEffect::Unchanged
    );
    assert_eq!(
        WeirApp::visibility_effect(false, false, true),
        VisibilityEffect::Unchanged
    );
}

#[test]
fn master_pill_copy_covers_every_state() {
    assert_eq!(
        master_pill_text(false, false, false, false, Some(TakeoverMemory::Tun)),
        weir_text!("已暂停 · 点击恢复虚拟网卡", "Paused · click to resume TUN")
    );
    assert_eq!(
        master_pill_text(
            false,
            false,
            false,
            false,
            Some(TakeoverMemory::SystemProxy)
        ),
        weir_text!(
            "已暂停 · 点击恢复系统代理",
            "Paused · click to resume system proxy"
        )
    );
    assert_eq!(
        master_pill_text(false, false, false, false, None),
        weir_text!("已暂停 · 点击恢复核心", "Paused · click to resume core")
    );
    assert_eq!(
        master_pill_text(false, true, false, false, None),
        weir_text!(
            "核心已就绪 · 未接管流量",
            "Core ready · not taking over traffic"
        )
    );
    assert_eq!(
        master_pill_text(false, true, true, false, None),
        weir_text!(
            "已通过 TUN 接管流量 · 点击暂停",
            "TUN takeover active · click to pause"
        )
    );
    assert_eq!(
        master_pill_text(false, true, false, true, None),
        weir_text!(
            "已通过系统代理接管流量 · 点击暂停",
            "System proxy takeover active · click to pause"
        )
    );
    assert_eq!(
        master_pill_text(true, true, true, false, None),
        weir_text!("测试延迟中", "Testing latency")
    );
}

#[test]
fn command_palette_master_row_matches_the_pause_memory() {
    assert_eq!(
        master_command_row(false, false, false, Some(TakeoverMemory::Tun)).0,
        weir_text!(
            "恢复核心与虚拟网卡 (TUN)",
            "Resume core & virtual adapter (TUN)"
        )
    );
    assert_eq!(
        master_command_row(false, false, false, Some(TakeoverMemory::SystemProxy)).0,
        weir_text!("恢复核心与系统代理", "Resume core & system proxy")
    );
    assert_eq!(
        master_command_row(false, false, false, None).0,
        weir_text!("恢复核心", "Resume core")
    );
    assert_eq!(
        master_command_row(true, true, false, None).0,
        weir_text!(
            "暂停核心与虚拟网卡 (TUN)",
            "Pause core & virtual adapter (TUN)"
        )
    );
    assert_eq!(
        master_command_row(true, false, true, None).0,
        weir_text!("暂停核心与系统代理", "Pause core & system proxy")
    );
    assert_eq!(
        master_command_row(true, false, false, None).0,
        weir_text!("暂停核心", "Pause core")
    );
    assert_eq!(
        master_command_row(true, false, false, Some(TakeoverMemory::Tun)).0,
        weir_text!("暂停核心", "Pause core"),
        "pause memory is only honored while the core is paused"
    );
}

#[test]
fn takeover_memory_parses_only_known_modes() {
    assert_eq!(
        TakeoverMemory::from_snapshot(Some("tun")),
        Some(TakeoverMemory::Tun)
    );
    assert_eq!(
        TakeoverMemory::from_snapshot(Some("system_proxy")),
        Some(TakeoverMemory::SystemProxy)
    );
    assert_eq!(TakeoverMemory::from_snapshot(Some("none")), None);
    assert_eq!(TakeoverMemory::from_snapshot(None), None);
}

#[test]
fn latency_test_gate_blocks_double_clicks_while_testing() {
    assert!(latency_test_allowed(false, true));
    assert!(!latency_test_allowed(true, true));
    assert!(!latency_test_allowed(false, false));
    assert!(!latency_test_allowed(true, false));
    // Repeated clicks during an active test are rejected; once the result
    // arrives and clears the flag the next click is accepted again.
    let mut testing = false;
    assert!(latency_test_allowed(testing, true));
    testing = true;
    for _ in 0..5 {
        assert!(!latency_test_allowed(testing, true));
    }
    testing = false;
    assert!(latency_test_allowed(testing, true));
}
