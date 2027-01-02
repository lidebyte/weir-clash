//! Lightweight in-process UI smoke coverage for the nine primary interaction
//! paths. These tests drive pure state helpers and temporary files only; they
//! never open a window or touch the host runtime directory.

#[cfg(test)]
mod _test_only_guard {}

mod core;
mod layout_motion;
mod shell;
mod updates;

use std::path::PathBuf;

use gpui_kit::Modifiers;
use serde_json::json;

use crate::app::sync_prefs_from_settings;
use crate::app::{
    GroupUi, NodeSelectionPending, Page, SettingsState, SubscriptionEditPending,
    SubscriptionNoticeAction, mixed_port_placeholder, parse_preferred_port_input,
    restore_subscription_edit_after_failure, rollback_node_selection_state,
    subscription_notice_action,
};
use crate::command::{command_list_max_height, system_proxy_command_state, tun_command_state};
use crate::config::{
    RuntimeAccess, runtime_access, runtime_access_blocks_takeover, runtime_read_only_message,
};
use crate::console::{
    CONSOLE_SHORTCUTS, ConsoleFilter, ConsoleHistory, ConsoleKeyAction, ConsoleState, LineKind,
    ShortcutRun, apply_console_key, console_export_text, console_single_line_text, console_stats,
    filtered_console_lines, parse_console_command, shortcut_args,
};
use crate::local_import::{
    PendingImport, import_shortcut_allowed, is_import_shortcut, pending_from_text,
};
use crate::mock::NodeInfo;
use crate::node_detail_ui::mock_detail;
use crate::prefs::StoredPrefs;
use crate::proxies::{filtered_node_ids, region_breakdown};
use crate::settings::{tun_state_copy, update_channel_subtitle};
use crate::sub_ui::{
    LocalYamlReadError, begin_file_dialog, read_local_yaml_file, subscription_onboarding_needed,
};
use crate::update::{mock_update_outcome_view, update_failure_status};
use crate::uwp_ui::{UwpUiState, filter_apps, mock_apps, parse_payload};
use weir_contract::{TunSnapshot, build_info, weir_text};
use weir_updater::CheckErrorKind;

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "weir-ui-smoke-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&dir).expect("create temp smoke dir");
    dir
}

fn args(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| item.to_string()).collect()
}
