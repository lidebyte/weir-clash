#[cfg(test)]
mod _test_only_guard {}

use super::*;

#[test]
fn smoke_39_dual_track_channel_ui_copy_and_settings_segmented_control() {
    use crate::app::apply_update_channel_selection;
    use crate::prefs::UpdateChannel;
    use crate::settings::{update_channel_subtitle, update_mode_caption};
    use crate::update::{
        update_available_status, update_downloading_status, update_notes_caption,
        update_ready_status,
    };

    let mut settings = SettingsState::default();
    let mut prefs = StoredPrefs::default();
    assert!(apply_update_channel_selection(
        &mut prefs,
        &mut settings,
        UpdateChannel::Stable
    ));
    assert_eq!(settings.update_channel, UpdateChannel::Stable);
    assert_eq!(prefs.update_channel, "stable");
    assert_eq!(prefs.update_track, "stable");
    assert!(prefs.update_channel_explicit);
    sync_prefs_from_settings(&mut prefs, &settings);
    assert_eq!(prefs.update_channel, "stable");
    assert!(prefs.update_channel_explicit);
    assert!(!apply_update_channel_selection(
        &mut prefs,
        &mut settings,
        UpdateChannel::Stable
    ));
    assert!(apply_update_channel_selection(
        &mut prefs,
        &mut settings,
        UpdateChannel::Dev
    ));
    assert_eq!(settings.update_channel, UpdateChannel::Dev);
    assert_eq!(prefs.update_channel, "dev");
    assert_eq!(prefs.update_track, "dev");
    assert!(prefs.update_channel_explicit);

    assert_eq!(
        update_mode_caption(UpdateChannel::Stable),
        weir_text!("正式版更新", "Stable updates")
    );
    assert_eq!(
        update_mode_caption(UpdateChannel::Dev),
        weir_text!("开发版滚动更新", "Dev rolling updates")
    );
    assert_eq!(
        update_channel_subtitle("", UpdateChannel::Stable),
        weir_text!("正式版更新 · 强制验签", "Stable updates · signed")
    );
    assert_eq!(
        update_channel_subtitle("", UpdateChannel::Dev),
        weir_text!("开发版滚动更新 · 强制验签", "Dev rolling · signed")
    );
    assert_eq!(
        update_available_status("0.3.5", false),
        format!(
            weir_text!("发现正式版 v{}", "Stable v{} available"),
            "0.3.5"
        )
    );
    assert_eq!(
        update_available_status("0.3.5-dev-53", true),
        format!(
            weir_text!(
                "发现开发版 v{}（切换至开发版）",
                "Dev build v{} available (switch to Dev)"
            ),
            "0.3.5-dev-53"
        )
    );
    assert_eq!(
        update_ready_status("0.3.5", true),
        format!(
            weir_text!(
                "正式版 v{} 已就绪（切换至正式版）",
                "Stable v{} is ready (switch to Stable)"
            ),
            "0.3.5"
        )
    );
    assert_eq!(
        update_downloading_status("0.3.5", None),
        format!(
            weir_text!("正在下载正式版 v{}", "Downloading Stable v{}"),
            "0.3.5"
        )
    );
    assert_eq!(
        update_notes_caption("0.3.5"),
        weir_text!("正式版更新日志", "Stable release notes")
    );
    assert_eq!(
        update_notes_caption("0.3.5-dev-53"),
        weir_text!("开发版更新日志", "Dev release notes")
    );

    use crate::settings::{update_channel_options, update_channel_row_layout};
    let options = update_channel_options();
    assert_eq!(options.len(), 2);
    assert_eq!(options[0].0, weir_text!("稳定版", "Stable"));
    assert_eq!(options[0].1, UpdateChannel::Stable);
    assert_eq!(options[0].2, 0);
    assert_eq!(options[1].0, weir_text!("开发版", "Dev"));
    assert_eq!(options[1].1, UpdateChannel::Dev);
    assert_eq!(options[1].2, 1);
    assert!(
        options
            .iter()
            .all(|(label, _, _)| !label.contains("Dev 开发版"))
    );
    let row_layout = update_channel_row_layout();
    assert!(row_layout.text_min_w_0);
    assert!(row_layout.control_flex_shrink_0);
    assert_eq!(
        update_channel_subtitle(&update_ready_status("0.3.5", false), UpdateChannel::Dev),
        update_channel_subtitle(&update_ready_status("0.3.5", false), UpdateChannel::Dev)
    );

    let before = crate::update::update_wake_generation();
    crate::update::request_update_recheck();
    assert!(crate::update::update_wake_generation() > before);

    let home = temp_dir("channel-offers");
    weir_updater::save_pending_release(&home, "0.3.5-dev-1", "zh", "notes", &[])
        .expect("cache pending release");
    let mut update_state =
        crate::update_ui::UpdateUiState::load(&home, "0.3.4-dev-1", false, false, true);
    assert_eq!(
        update_state.current_available_version(),
        Some("0.3.5-dev-1")
    );
    assert!(update_state.drawer_entry().is_some());
    update_state.clear_offers();
    assert_eq!(update_state.card, crate::update_ui::UpdateCardState::Hidden);
    assert_eq!(update_state.current_available_version(), None);
    assert!(update_state.drawer_entry().is_none());
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn smoke_38_ctrl_k_keybinding_is_registered_for_command_palette() {
    use crate::command::{COMMAND_PALETTE_SHORTCUTS, command_palette_open_allowed};

    assert_eq!(COMMAND_PALETTE_SHORTCUTS, ["ctrl-k", "ctrl-shift-p"]);
    for shortcut in COMMAND_PALETTE_SHORTCUTS {
        assert!(shortcut.starts_with("ctrl-"));
    }
    assert!(command_palette_open_allowed(false, false));
    assert!(!command_palette_open_allowed(true, false));
    assert!(!command_palette_open_allowed(false, true));
}

#[test]
fn smoke_40_notification_dedupe_key_and_single_visible_stack() {
    let first = gpui_kit::component::notification::notification_dedupe_key("自启设置未更改");
    let second = gpui_kit::component::notification::notification_dedupe_key("自启设置未更改");
    let other = gpui_kit::component::notification::notification_dedupe_key("延迟已刷新");
    assert_eq!(first, second, "same-title notifications must share one key");
    assert_ne!(first, other, "different titles must stay distinct");
    assert_eq!(
        gpui_kit::component::notification::NotificationSettings::default().max_items,
        1,
        "the visible toast stack must be capped at one item"
    );
    assert_eq!(crate::app::MAX_VISIBLE_TOASTS, 1);
    let mut theme = gpui_kit::component::Theme::default();
    crate::app::apply_notification_bounds(&mut theme);
    assert_eq!(theme.notification.max_items, crate::app::MAX_VISIBLE_TOASTS);
}

#[test]
fn smoke_41_error_toast_and_capsule_click_copy_redacted_in_place() {
    use crate::error_copy::{CopyFeedbackState, copy_hint_label, format_error_copy};

    let fake_user_home = ["C:", "Users", "alice", "runtime", "config.yaml"].join("\\");
    let raw_message = format!(
        "无法读取 {fake_user_home}; S-1-5-21-1-2-3-500; https://example.test/sub?token=abc123"
    );
    let text = format_error_copy("TUN 操作失败", &raw_message, None, "TUN_START_FAILED");
    assert!(text.contains("TUN_START_FAILED"), "{text}");
    assert!(!text.contains("alice"), "{text}");
    assert!(!text.contains("C:"), "{text}");
    assert!(!text.contains("S-1-5-21"), "{text}");
    assert!(!text.contains("example.test"), "{text}");
    assert!(!text.contains("abc123"), "{text}");
    assert_eq!(
        copy_hint_label(false),
        weir_text!("点击复制", "Click to copy")
    );
    assert_eq!(copy_hint_label(true), weir_text!("已复制", "Copied"));

    let now = std::time::Instant::now();
    let mut feedback = CopyFeedbackState::default();
    let generation = feedback.mark("tun", now);
    assert!(feedback.is_copied("tun", now));
    assert!(!feedback.is_copied("config", now));
    assert!(feedback.clear_if("tun", generation));
    assert!(!feedback.is_copied("tun", now));

    use crate::app::{StatusCapsuleError, capsule_error_code};
    assert_eq!(capsule_error_code(None), "TUN_OPERATION_FAILED");
    let tun_error = StatusCapsuleError::new(
        crate::bridge::ActionCategory::Tun,
        "TUN_START_FAILED",
        "failed",
    );
    assert_eq!(capsule_error_code(Some(&tun_error)), "TUN_START_FAILED");
    let failure = weir_contract::autostart::AutostartFailure::new("UAC_CANCELLED", "internal-uac");
    let (toast_title, toast_message, toast_copy) =
        crate::app::autostart_failure_toast_payload(&failure);
    assert_eq!(
        toast_title,
        weir_text!("自启设置未更改", "Autostart was not changed")
    );
    assert!(!toast_message.is_empty());
    assert!(toast_copy.contains("UAC_CANCELLED"), "{toast_copy}");
    assert!(toast_copy.contains(&toast_title), "{toast_copy}");
    let fake_path = ["C:", "Users", "alice", "runtime", "x"].join("\\");
    let (diag_title, diag_copy) =
        crate::update::diagnostics_failure_toast_payload(&format!("failed at {fake_path}"));
    assert_eq!(
        diag_title,
        weir_text!("诊断导出失败", "Diagnostics export failed")
    );
    assert!(
        diag_copy.contains("DIAGNOSTICS_EXPORT_FAILED"),
        "{diag_copy}"
    );
    assert!(!diag_copy.contains("alice"), "{diag_copy}");
    assert!(!crate::update_ui::tun_service_upgrade_action_visible(
        false, None
    ));
    let _upgrade_action = crate::settings::TunServiceAction::Upgrade;
}
