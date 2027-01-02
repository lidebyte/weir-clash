#[cfg(test)]
mod _test_only_guard {}

use super::{
    UpdateCardState, UpdateModalKind, UpdateUiState, bottom_nav_height,
    compact_update_entry_should_show, download_status_line, overview_update_card_placement,
    update_card_reserve_height, update_card_should_float,
};
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};
use weir_contract::weir_text;
use weir_updater::{ReleaseNoteSection, load_skipped_version, load_whats_new};

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct OverlayRect {
    pub left: f32,
    pub top: f32,
    pub right: f32,
    pub bottom: f32,
}

impl OverlayRect {
    pub(crate) fn intersects(self, other: Self) -> bool {
        self.left < other.right
            && other.left < self.right
            && self.top < other.bottom
            && other.top < self.bottom
    }
}

const UPDATE_CARD_GEOMETRY_HEIGHT_BOUND: f32 = 160.;

fn overview_details_button_rect(
    compact: bool,
    viewport_width: f32,
    viewport_height: f32,
) -> OverlayRect {
    use crate::page_layout::{page_content_left, page_content_width, page_pad_x};

    let inner_right = page_content_left(viewport_width) + page_content_width(viewport_width)
        - page_pad_x(compact);
    let card_px = if compact { 13. } else { 16. };
    let node_height = if compact { 62. } else { 74. };
    let content_padding_bottom = if compact { 8. } else { 12. };
    let node_bottom = viewport_height - bottom_nav_height(compact) - content_padding_bottom;
    let node_top = node_bottom - node_height;
    let button_right = inner_right - card_px;
    let button_left = button_right - 96.;
    let button_top = node_top + (node_height - 30.) * 0.5;
    OverlayRect {
        left: button_left,
        top: button_top,
        right: button_right,
        bottom: button_top + 30.,
    }
}

fn overview_update_card_rect(
    card: &UpdateCardState,
    compact: bool,
    viewport_width: f32,
    viewport_height: f32,
    capsule_present: bool,
) -> Option<OverlayRect> {
    if !update_card_should_float(card, false, capsule_present, true, compact, viewport_height) {
        return None;
    }
    let placement = overview_update_card_placement(viewport_width);
    let right = viewport_width - placement.right;
    let top = placement.top;
    Some(OverlayRect {
        left: right - placement.width,
        top,
        right,
        bottom: top + UPDATE_CARD_GEOMETRY_HEIGHT_BOUND,
    })
}

fn temp_home(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "weir-update-ui-{tag}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0)
    ));
    fs::create_dir_all(&dir).expect("create temp update ui home");
    dir
}

fn notes() -> Vec<ReleaseNoteSection> {
    vec![
        ReleaseNoteSection {
            title: "What's new".into(),
            items: vec!["Right-corner update card".into()],
        },
        ReleaseNoteSection {
            title: "Fixes".into(),
            items: vec!["Port apply state machine".into()],
        },
    ]
}

#[test]
fn four_card_states_and_modal_lifecycle_transition_without_network() {
    let home = temp_home("four-states");
    let mut state = UpdateUiState::load(&home, "0.3.2-dev-1", false, false, true);
    assert_eq!(state.card, UpdateCardState::Hidden);
    assert!(state.on_available(&home, "0.3.3-dev-2".into(), notes()));
    assert!(matches!(
        state.card,
        UpdateCardState::Available { ref version, .. } if version == "0.3.3-dev-2"
    ));
    assert!(
        state.open_notes_modal(&home),
        "view update opens the centered notes modal"
    );
    assert_eq!(
        state.modal.as_ref().map(|modal| modal.kind),
        Some(UpdateModalKind::Available)
    );
    assert!(state.begin_download("0.3.3-dev-2"));
    assert!(matches!(
        state.card,
        UpdateCardState::Downloading { ref version, downloaded: 0, total: 0, verifying: false }
            if version == "0.3.3-dev-2"
    ));
    assert_eq!(
        download_status_line("0.3.3-dev-2", 48, 100, false),
        format!(
            weir_text!(
                "正在下载开发版 v{} · {}%",
                "Downloading Dev build v{} · {}%"
            ),
            "0.3.3-dev-2", 48
        )
    );
    assert!(state.on_download_progress("0.3.3-dev-2", 48, 100));
    assert!(state.on_verifying("0.3.3-dev-2"));
    assert_eq!(
        download_status_line("0.3.3-dev-2", 48, 100, true),
        weir_text!("正在校验签名...", "Verifying signature...")
    );
    assert!(state.hide_card());
    assert!(!state.card_is_visible());
    assert!(state.on_ready("0.3.3-dev-2".into(), notes()));
    assert!(
        !state.hidden,
        "ready state becomes visible after a hidden download"
    );
    assert!(matches!(
        state.card,
        UpdateCardState::Ready { ref version, .. } if version == "0.3.3-dev-2"
    ));
    assert!(state.defer_ready());
    assert!(!state.card_is_visible());
    state.close_modal();
    assert!(state.modal.is_none());
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn bundled_current_notes_are_available_without_whats_new_record() {
    let home = temp_home("bundled-notes");
    let mut state = UpdateUiState::load(
        &home,
        weir_contract::build_info::BASE_VERSION,
        false,
        false,
        true,
    );
    assert!(
        state.current_notes.is_empty(),
        "bundled release notes stay deferred until requested"
    );
    assert!(state.has_current_notes());
    assert!(state.ensure_current_notes());
    assert!(
        !state.current_notes.is_empty(),
        "installed build must expose bundled current release notes"
    );
    assert!(
        state
            .current_notes
            .iter()
            .all(|section| !section.title.is_empty() && !section.items.is_empty()),
        "bundled notes must contain localized sections with bullet items"
    );
    assert!(state.open_installed_modal());
    assert!(
        state
            .modal
            .as_ref()
            .is_some_and(|modal| modal.kind == UpdateModalKind::Installed)
    );
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn whats_new_card_ack_persists_and_never_replays_after_reopen() {
    let home = temp_home("whats-new-ack");
    weir_updater::record_whats_new_pending(&home, "0.3.3-dev-2", "zh", &notes())
        .expect("write pending whats new");
    assert_eq!(
        load_whats_new(&home).expect("record").version,
        "0.3.3-dev-2"
    );
    let mut first = UpdateUiState::load(&home, "0.3.3-dev-2", false, false, true);
    assert!(matches!(
        first.card,
        UpdateCardState::WhatsNew { ref version, .. } if version == "0.3.3-dev-2"
    ));
    assert_eq!(
        first.current_notes,
        notes(),
        "installed current-version notes remain available in settings"
    );
    assert!(first.open_whats_new_modal(&home));
    assert_eq!(
        first.modal.as_ref().map(|modal| modal.kind),
        Some(UpdateModalKind::Installed)
    );
    assert_eq!(first.card, UpdateCardState::Hidden);
    let persisted = load_whats_new(&home).expect("whats_new persisted");
    assert!(!persisted.pending_show);
    assert_eq!(persisted.acknowledged_version, "0.3.3-dev-2");
    assert_eq!(persisted.release_notes, notes());

    let reopened = UpdateUiState::load(&home, "0.3.3-dev-2", false, false, true);
    assert_eq!(
        reopened.card,
        UpdateCardState::Hidden,
        "reopening the app after acknowledgment must not replay the card"
    );
    assert_eq!(
        reopened.current_notes,
        notes(),
        "settings can still re-open the installed release notes"
    );
    assert!(
        UpdateUiState::load(&home, "0.3.2-dev-1", false, false, true).card
            == UpdateCardState::Hidden,
        "a different running version never shows stale What's New notes"
    );
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn overview_update_card_never_intersects_node_details_button_in_standard_and_maximized() {
    let cards = [
        UpdateCardState::Available {
            version: "0.3.5-dev.1".into(),
            notes: notes(),
        },
        UpdateCardState::Downloading {
            version: "0.3.5-dev.1".into(),
            downloaded: 42,
            total: 100,
            verifying: false,
        },
        UpdateCardState::Failed {
            version: "0.3.5-dev.1".into(),
            reason: "network timeout while downloading the full package".into(),
        },
    ];
    let viewports = [
        ("standard", 1120.0_f32, 740.0_f32),
        ("maximized", 1706.67, 1018.67),
    ];
    for (name, width, height) in viewports {
        let details = overview_details_button_rect(false, width, height);
        let ring_right = width * 0.5 + crate::overview::OVERVIEW_RING_MAX_DIAMETER * 0.5;
        let mut floating_count = 0;
        for card in &cards {
            if let Some(card_rect) = overview_update_card_rect(card, false, width, height, false) {
                floating_count += 1;
                assert!(
                    !card_rect.intersects(details),
                    "{name} update card {card_rect:?} overlaps details button {details:?}"
                );
                assert!(
                    card_rect.left >= ring_right + 8.0,
                    "{name} update card {card_rect:?} must stay clear of the overview ring"
                );
            } else {
                assert!(
                    compact_update_entry_should_show(card, false, true, false, height),
                    "{name} non-floating card must stay reachable through the compact entry"
                );
            }
        }
        assert!(
            floating_count > 0,
            "{name} must render a floating overview card for the covered states"
        );
        if name == "maximized" {
            assert_eq!(floating_count, cards.len());
        }
    }
    assert!(
        overview_update_card_rect(
            &UpdateCardState::Available {
                version: "0.3.5-dev.1".into(),
                notes: notes(),
            },
            false,
            1120.0,
            740.0,
            false,
        )
        .is_some(),
        "standard overview keeps the floating update card clear of the details row"
    );
}

#[test]
fn update_card_yields_to_bottom_capsule_and_keeps_overview_clear() {
    let passive = UpdateCardState::WhatsNew {
        version: "0.3.2-dev-35".into(),
        notes: notes(),
    };
    let available = UpdateCardState::Available {
        version: "0.3.3-dev-36".into(),
        notes: notes(),
    };
    let ready = UpdateCardState::Ready {
        version: "0.3.3-dev-36".into(),
        notes: notes(),
    };
    let downloading = UpdateCardState::Downloading {
        version: "0.3.3-dev-36".into(),
        downloaded: 0,
        total: 0,
        verifying: false,
    };
    for card in [&passive, &available, &ready] {
        assert!(update_card_should_float(
            card, false, false, true, false, 740.
        ));
        assert!(
            update_card_should_float(card, false, true, true, false, 740.),
            "capsule avoidance raises the floating card instead of hiding it"
        );
        assert!(!update_card_should_float(
            card, false, false, true, false, 739.
        ));
        assert!(!update_card_should_float(
            card, true, false, true, false, 740.
        ));
        assert!(
            !update_card_should_float(card, false, false, true, true, 740.),
            "compact overview falls back to the compact update entry"
        );
        assert_eq!(update_card_reserve_height(card), 112.);
        assert!(update_card_should_float(
            card, false, false, true, false, 999.
        ));
    }
    assert_eq!(update_card_reserve_height(&downloading), 126.);
    assert!(!update_card_should_float(
        &downloading,
        false,
        false,
        true,
        false,
        740.
    ));
    assert!(update_card_should_float(
        &downloading,
        false,
        false,
        true,
        false,
        760.
    ));
    assert!(update_card_should_float(
        &downloading,
        false,
        false,
        false,
        true,
        640.
    ));
    assert!(update_card_should_float(
        &downloading,
        false,
        true,
        false,
        false,
        760.
    ));
    assert_eq!(
        update_card_reserve_height(&UpdateCardState::Hidden),
        0.,
        "hidden cards never reserve layout space"
    );
    assert!(!update_card_should_float(
        &UpdateCardState::Hidden,
        false,
        false,
        false,
        false,
        740.
    ));
}

#[test]
fn cached_cross_channel_release_survives_restart_in_both_directions() {
    use weir_updater::version_differs;
    assert!(version_differs("0.3.5", "0.3.5-dev-53"));
    assert!(version_differs("0.3.5-dev-53", "0.3.5"));
    for (cached, current) in [("0.3.5", "0.3.5-dev-53"), ("0.3.5-dev-53", "0.3.5")] {
        let home = temp_home("cross-channel-cache");
        weir_updater::save_pending_release(&home, cached, "zh", "notes", &notes())
            .expect("cache pending cross-channel release");
        let restored = UpdateUiState::load(&home, current, false, false, true);
        assert!(
            matches!(
                restored.card,
                UpdateCardState::Available { ref version, .. } if version == cached
            ),
            "cached {cached} must stay visible while running {current}"
        );
        let _ = fs::remove_dir_all(&home);
    }
    use super::notes::cached_release_is_relevant;
    assert!(cached_release_is_relevant("0.3.5", "0.3.5-dev-53"));
    assert!(cached_release_is_relevant("0.3.5-dev-53", "0.3.5"));
    assert!(cached_release_is_relevant("0.3.6-dev-1", "0.3.5"));
    assert!(!cached_release_is_relevant("0.3.5", "0.3.5"));
    assert!(cached_release_is_relevant("0.3.4", "0.3.5-dev-53"));
    assert!(!cached_release_is_relevant("0.3.4-dev-1", "0.3.5-dev-53"));
    assert!(!cached_release_is_relevant("0.3.5-dev-1", "0.3.5-dev-2"));
}

#[test]
fn cached_available_card_restores_once_and_dismiss_skips_automatic_replay() {
    let home = temp_home("cached-available");
    weir_updater::save_pending_release(&home, "0.3.3-dev-2", "zh", "notes", &notes())
        .expect("cache pending release");
    let restored = UpdateUiState::load(&home, "0.3.2-dev-1", false, false, true);
    assert!(matches!(
        restored.card,
        UpdateCardState::Available { ref version, .. } if version == "0.3.3-dev-2"
    ));
    let mut dismissed = restored;
    assert!(dismissed.dismiss_available(&home));
    assert_eq!(dismissed.card, UpdateCardState::Hidden);
    assert_eq!(load_skipped_version(&home).as_deref(), Some("0.3.3-dev-2"));
    let after_restart = UpdateUiState::load(&home, "0.3.2-dev-1", false, false, true);
    assert_eq!(after_restart.card, UpdateCardState::Hidden);
    let simulated = UpdateUiState::load(&home, "0.3.2-dev-1", false, true, true);
    assert_eq!(
        simulated.card,
        UpdateCardState::Hidden,
        "skipped version stays hidden until a manual check or a newer release"
    );
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn bundled_current_notes_are_parsed_lazily_and_reused_on_reopen() {
    let home = temp_home("bundled-notes-lazy");
    let mut state = UpdateUiState::load(
        &home,
        weir_contract::build_info::BASE_VERSION,
        false,
        false,
        true,
    );
    assert!(
        !state.bundled_notes_loaded(),
        "cold start must not parse bundled release notes before notes are requested"
    );
    assert!(state.current_notes.is_empty());
    assert!(state.has_current_notes());
    let load_count = state.bundled_notes_load_count();
    assert!(state.open_installed_modal());
    assert!(state.bundled_notes_loaded());
    assert_eq!(state.bundled_notes_load_count(), load_count + 1);
    assert!(!state.current_notes.is_empty());
    let notes = state.current_notes.clone();
    state.close_modal();
    assert!(state.open_installed_modal());
    assert_eq!(state.bundled_notes_load_count(), load_count + 1);
    assert_eq!(state.current_notes, notes);
    let _ = fs::remove_dir_all(&home);
}
