use std::path::Path;
use std::time::Duration;

use gpui_kit::component::{
    Disableable as _, Icon, IconName, Sizable as _, WindowExt as _, button::Button,
    button::ButtonVariants as _, dialog::DialogEntrance, h_flex, scroll::ScrollableElement as _,
    v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use weir_contract::weir_text;
use weir_updater::{
    CheckErrorKind, ReleaseNoteSection, RollbackCandidate, acknowledge_whats_new,
    find_valid_rollback_snapshot, load_pending_release, load_skipped_version, load_whats_new,
    set_skipped_version, trigger_manual_rollback,
};

use crate::app::WeirApp;
use crate::dot_matrix_loader::DotMatrixEntity;
use crate::lazy_slot::LazySlot;
use crate::theme::{MONO_FAMILY, Palette, TITLEBAR_H, palette};
use notes::{bundled_current_release_notes, cached_release_is_relevant, pending_notes};
use view::{close_icon_button, icon_block, update_card_button, version_badge};

mod actions;
mod notes;
#[cfg(test)]
mod tests;
mod view;

pub(crate) use view::{
    bottom_capsule_overlay_placement, bottom_capsule_safe_padding, bottom_nav_height,
    capsule_tooltip_text, tun_service_upgrade_action_visible, update_card_should_float,
};
#[cfg(test)]
pub(crate) use view::{
    bottom_overlay_metrics, compact_update_entry_should_show, overview_update_card_placement,
    update_card_overlay_placement, update_card_reserve_height,
};

const CARD_WIDTH: f32 = 388.;
const CARD_WIDTH_COMPACT: f32 = 344.;
const CARD_BOTTOM: f32 = 78.;
const CARD_BOTTOM_COMPACT: f32 = 68.;
const CARD_RIGHT: f32 = 20.;
const CARD_RIGHT_COMPACT: f32 = 16.;
const OVERVIEW_CARD_TOP_OFFSET: f32 = 6.;
const OVERVIEW_CARD_RING_GAP: f32 = 8.;
const OVERVIEW_CARD_MIN_WIDTH: f32 = 320.;
const UPDATE_CARD_RESERVE: f32 = 112.;
const UPDATE_CARD_RESERVE_DOWNLOADING: f32 = 126.;
const UPDATE_CARD_OVERVIEW_MIN_HEIGHT: f32 = 740.;
pub(crate) const BOTTOM_CAPSULE_MIN_HEIGHT: f32 = 36.;
pub(crate) const BOTTOM_CAPSULE_HEIGHT: f32 = 46.;
pub(crate) const BOTTOM_CAPSULE_TEXT_MAX_LINES: usize = 2;
pub(crate) const BOTTOM_CAPSULE_TEXT_LINE_HEIGHT: f32 = 15.;
pub(crate) const BOTTOM_CAPSULE_TEXT_MAX_HEIGHT: f32 = 30.;
pub(crate) const BOTTOM_CAPSULE_CARD_GAP: f32 = 8.;
pub(crate) const UPDATE_CARD_CAPSULE_CLEARANCE: f32 =
    BOTTOM_CAPSULE_HEIGHT + BOTTOM_CAPSULE_CARD_GAP;
const UPDATE_CARD_FLOW_HEIGHT: f32 = 0.;
const BOTTOM_CAPSULE_FLOW_HEIGHT: f32 = 0.;

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub(crate) enum UpdateCardState {
    #[default]
    Hidden,
    WhatsNew {
        version: String,
        notes: Vec<ReleaseNoteSection>,
    },
    Available {
        version: String,
        notes: Vec<ReleaseNoteSection>,
    },
    Downloading {
        version: String,
        downloaded: u64,
        total: u64,
        verifying: bool,
    },
    Ready {
        version: String,
        notes: Vec<ReleaseNoteSection>,
    },
    Failed {
        version: String,
        reason: String,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CompactUpdateAction {
    WhatsNew,
    Notes,
    Retry,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UpdateModalKind {
    Available,
    Ready,
    Installed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct UpdateModalState {
    pub kind: UpdateModalKind,
    pub version: String,
    pub notes: Vec<ReleaseNoteSection>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UpdateDrawerStage {
    Available,
    Downloading,
    Ready,
    Failed,
}

impl UpdateDrawerStage {
    pub(crate) fn can_view(self) -> bool {
        matches!(self, Self::Available | Self::Ready)
    }

    pub(crate) fn can_download(self) -> bool {
        matches!(self, Self::Available)
    }

    pub(crate) fn can_restart(self) -> bool {
        matches!(self, Self::Ready)
    }

    pub(crate) fn can_retry(self) -> bool {
        matches!(self, Self::Failed)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct UpdateDrawerEntry {
    pub version: String,
    pub stage: UpdateDrawerStage,
    pub failure_reason: Option<String>,
}

impl UpdateDrawerEntry {
    pub(crate) fn can_view(&self) -> bool {
        self.stage.can_view()
    }

    pub(crate) fn can_download(&self) -> bool {
        self.stage.can_download()
    }

    pub(crate) fn can_restart(&self) -> bool {
        self.stage.can_restart()
    }

    pub(crate) fn can_retry(&self) -> bool {
        self.stage.can_retry()
    }
}

#[derive(Clone, Debug)]
pub(crate) struct UpdateUiState {
    pub card: UpdateCardState,
    pub hidden: bool,
    pub modal: Option<UpdateModalState>,
    pub current_version: String,
    pub current_notes: Vec<ReleaseNoteSection>,
    pub rollback: Option<RollbackCandidate>,
    pub last_error: Option<String>,
    offer: Option<UpdateDrawerEntry>,
    bundled_notes: LazySlot<Vec<ReleaseNoteSection>>,
}

impl Default for UpdateUiState {
    fn default() -> Self {
        Self {
            card: UpdateCardState::Hidden,
            hidden: false,
            modal: None,
            current_version: String::new(),
            current_notes: Vec::new(),
            rollback: None,
            last_error: None,
            offer: None,
            bundled_notes: LazySlot::new(),
        }
    }
}

fn offer_from_card(card: &UpdateCardState) -> Option<UpdateDrawerEntry> {
    match card {
        UpdateCardState::Available { version, .. } => Some(UpdateDrawerEntry {
            version: version.clone(),
            stage: UpdateDrawerStage::Available,
            failure_reason: None,
        }),
        UpdateCardState::Downloading { version, .. } => Some(UpdateDrawerEntry {
            version: version.clone(),
            stage: UpdateDrawerStage::Downloading,
            failure_reason: None,
        }),
        UpdateCardState::Ready { version, .. } => Some(UpdateDrawerEntry {
            version: version.clone(),
            stage: UpdateDrawerStage::Ready,
            failure_reason: None,
        }),
        UpdateCardState::Failed { version, reason } => Some(UpdateDrawerEntry {
            version: version.clone(),
            stage: UpdateDrawerStage::Failed,
            failure_reason: Some(reason.clone()),
        }),
        UpdateCardState::Hidden | UpdateCardState::WhatsNew { .. } => None,
    }
}

impl UpdateUiState {
    pub(crate) fn load(
        home: &Path,
        current_version: &str,
        mock_mode: bool,
        simulate_available: bool,
        allow_cached_available: bool,
    ) -> Self {
        let mut state = Self {
            current_version: current_version.to_string(),
            ..Self::default()
        };
        if mock_mode {
            return state;
        }
        let record = load_whats_new(home);
        if let Some(record) = record.as_ref()
            && record.version == current_version
        {
            state.current_notes = record.release_notes.clone();
        }
        state.rollback = find_valid_rollback_snapshot(home, current_version);
        if let Some(record) = record
            && record.pending_show
            && record.version == current_version
            && record.acknowledged_version != current_version
        {
            state.card = UpdateCardState::WhatsNew {
                version: record.version,
                notes: record.release_notes,
            };
            return state;
        }
        if (simulate_available || allow_cached_available)
            && let Ok(staged) = weir_updater::load_staged_update(home)
            && cached_release_is_relevant(&staged.version, current_version)
            && load_skipped_version(home).as_deref() != Some(staged.version.as_str())
        {
            let cached = pending_notes(home, &staged.version);
            state.card = UpdateCardState::Ready {
                version: staged.version,
                notes: if cached.is_empty() {
                    staged.release_notes
                } else {
                    cached
                },
            };
            state.offer = offer_from_card(&state.card);
            return state;
        }
        if (simulate_available || allow_cached_available)
            && let Some(pending) = load_pending_release(home)
            && cached_release_is_relevant(&pending.version, current_version)
            && load_skipped_version(home).as_deref() != Some(pending.version.as_str())
        {
            state.card = UpdateCardState::Available {
                version: pending.version,
                notes: pending.release_notes,
            };
            state.offer = offer_from_card(&state.card);
        }
        state
    }

    pub(crate) fn card_is_visible(&self) -> bool {
        !self.hidden && !matches!(self.card, UpdateCardState::Hidden)
    }

    pub(crate) fn clear_dismissed_for_manual_check(&mut self, home: &Path) {
        weir_updater::clear_skipped_version(home);
        self.hidden = false;
    }

    pub(crate) fn on_available(
        &mut self,
        home: &Path,
        version: String,
        notes: Vec<ReleaseNoteSection>,
    ) -> bool {
        self.on_available_inner(home, version, notes, false)
    }

    pub(crate) fn on_manual_available(
        &mut self,
        home: &Path,
        version: String,
        notes: Vec<ReleaseNoteSection>,
    ) -> bool {
        if load_skipped_version(home).as_deref() == Some(version.as_str()) {
            weir_updater::clear_skipped_version(home);
        }
        self.hidden = false;
        self.on_available_inner(home, version, notes, true)
    }

    fn on_available_inner(
        &mut self,
        home: &Path,
        version: String,
        notes: Vec<ReleaseNoteSection>,
        manual: bool,
    ) -> bool {
        if !manual && matches!(self.card, UpdateCardState::WhatsNew { .. }) {
            return false;
        }
        if let UpdateCardState::Downloading {
            version: active, ..
        } = &self.card
            && active == &version
        {
            if manual {
                self.hidden = false;
            }
            return false;
        }
        if let UpdateCardState::Ready { version: ready, .. } = &self.card
            && ready == &version
        {
            if manual {
                self.hidden = false;
            }
            self.offer = Some(UpdateDrawerEntry {
                version,
                stage: UpdateDrawerStage::Ready,
                failure_reason: None,
            });
            return false;
        }
        if !manual && load_skipped_version(home).as_deref() == Some(version.as_str()) {
            self.offer = Some(UpdateDrawerEntry {
                version,
                stage: UpdateDrawerStage::Available,
                failure_reason: None,
            });
            return false;
        }
        let notes = if notes.is_empty() {
            pending_notes(home, &version)
        } else {
            notes
        };
        self.card = UpdateCardState::Available {
            version: version.clone(),
            notes,
        };
        self.offer = Some(UpdateDrawerEntry {
            version,
            stage: UpdateDrawerStage::Available,
            failure_reason: None,
        });
        self.hidden = false;
        self.last_error = None;
        true
    }

    pub(crate) fn on_ready(&mut self, version: String, notes: Vec<ReleaseNoteSection>) -> bool {
        self.on_ready_inner(version, notes, false)
    }

    pub(crate) fn on_manual_ready(
        &mut self,
        version: String,
        notes: Vec<ReleaseNoteSection>,
    ) -> bool {
        self.hidden = false;
        self.on_ready_inner(version, notes, true)
    }

    fn on_ready_inner(
        &mut self,
        version: String,
        notes: Vec<ReleaseNoteSection>,
        manual: bool,
    ) -> bool {
        if !manual && matches!(self.card, UpdateCardState::WhatsNew { .. }) {
            return false;
        }
        self.card = UpdateCardState::Ready {
            version: version.clone(),
            notes,
        };
        self.offer = Some(UpdateDrawerEntry {
            version,
            stage: UpdateDrawerStage::Ready,
            failure_reason: None,
        });
        self.hidden = false;
        self.last_error = None;
        true
    }

    pub(crate) fn begin_download(&mut self, target: &str) -> bool {
        let version = match &self.card {
            UpdateCardState::Available { version, .. }
            | UpdateCardState::Failed { version, .. }
                if version == target =>
            {
                version.clone()
            }
            _ => match &self.offer {
                Some(entry)
                    if matches!(
                        entry.stage,
                        UpdateDrawerStage::Available | UpdateDrawerStage::Failed
                    ) && entry.version == target =>
                {
                    entry.version.clone()
                }
                _ => return false,
            },
        };
        self.card = UpdateCardState::Downloading {
            version: version.clone(),
            downloaded: 0,
            total: 0,
            verifying: false,
        };
        self.offer = Some(UpdateDrawerEntry {
            version,
            stage: UpdateDrawerStage::Downloading,
            failure_reason: None,
        });
        self.hidden = false;
        self.last_error = None;
        true
    }

    pub(crate) fn on_download_progress(
        &mut self,
        version: &str,
        downloaded: u64,
        total: u64,
    ) -> bool {
        if let UpdateCardState::Downloading {
            version: active,
            downloaded: current_downloaded,
            total: current_total,
            verifying,
        } = &mut self.card
            && active == version
        {
            *current_downloaded = downloaded;
            *current_total = total;
            *verifying = false;
            return true;
        }
        false
    }

    pub(crate) fn on_verifying(&mut self, version: &str) -> bool {
        if let UpdateCardState::Downloading {
            version: active,
            verifying,
            ..
        } = &mut self.card
            && active == version
        {
            *verifying = true;
            return true;
        }
        false
    }

    pub(crate) fn on_download_failed(
        &mut self,
        _home: &Path,
        version: &str,
        reason: String,
    ) -> bool {
        if !matches!(&self.card, UpdateCardState::Downloading { version: active, .. } if active == version)
        {
            return false;
        }
        self.card = UpdateCardState::Failed {
            version: version.to_string(),
            reason: reason.clone(),
        };
        self.offer = Some(UpdateDrawerEntry {
            version: version.to_string(),
            stage: UpdateDrawerStage::Failed,
            failure_reason: Some(reason),
        });
        self.hidden = false;
        self.last_error = Some(version.to_string());
        true
    }

    pub(crate) fn dismiss_failed(&mut self) -> bool {
        if matches!(self.card, UpdateCardState::Failed { .. }) {
            self.card = UpdateCardState::Hidden;
            self.hidden = false;
            self.last_error = None;
            true
        } else {
            false
        }
    }

    pub(crate) fn on_handoff_failed(&mut self, version: &str, reason: String) -> bool {
        if !matches!(&self.card, UpdateCardState::Ready { version: active, .. } if active == version)
        {
            return false;
        }
        self.card = UpdateCardState::Failed {
            version: version.to_string(),
            reason: reason.clone(),
        };
        self.offer = Some(UpdateDrawerEntry {
            version: version.to_string(),
            stage: UpdateDrawerStage::Failed,
            failure_reason: Some(reason),
        });
        self.hidden = false;
        self.last_error = Some(version.to_string());
        true
    }

    pub(crate) fn dismiss_available(&mut self, home: &Path) -> bool {
        let UpdateCardState::Available { version, .. } = &self.card else {
            return false;
        };
        let version = version.clone();
        let _ = set_skipped_version(home, &version);
        self.offer = Some(UpdateDrawerEntry {
            version,
            stage: UpdateDrawerStage::Available,
            failure_reason: None,
        });
        self.card = UpdateCardState::Hidden;
        self.hidden = false;
        true
    }

    pub(crate) fn hide_card(&mut self) -> bool {
        match self.card {
            UpdateCardState::Hidden => false,
            _ => {
                if self.offer.is_none() {
                    self.offer = offer_from_card(&self.card);
                }
                self.hidden = true;
                true
            }
        }
    }

    pub(crate) fn defer_ready(&mut self) -> bool {
        if matches!(self.card, UpdateCardState::Ready { .. }) {
            if self.offer.is_none() {
                self.offer = offer_from_card(&self.card);
            }
            self.hidden = true;
            true
        } else {
            false
        }
    }

    pub(crate) fn open_notes_modal(&mut self, home: &Path) -> bool {
        let (kind, version, notes) = match &self.card {
            UpdateCardState::Available { version, notes } => (
                UpdateModalKind::Available,
                version.clone(),
                if notes.is_empty() {
                    pending_notes(home, version)
                } else {
                    notes.clone()
                },
            ),
            UpdateCardState::Ready { version, notes } => (
                UpdateModalKind::Ready,
                version.clone(),
                if notes.is_empty() {
                    pending_notes(home, version)
                } else {
                    notes.clone()
                },
            ),
            _ => {
                let Some(entry) = self.offer.as_ref() else {
                    return false;
                };
                let kind = match entry.stage {
                    UpdateDrawerStage::Available => UpdateModalKind::Available,
                    UpdateDrawerStage::Ready => UpdateModalKind::Ready,
                    UpdateDrawerStage::Downloading | UpdateDrawerStage::Failed => return false,
                };
                let version = entry.version.clone();
                let notes = pending_notes(home, &version);
                (kind, version, notes)
            }
        };
        self.modal = Some(UpdateModalState {
            kind,
            version,
            notes,
        });
        true
    }

    pub(crate) fn ensure_current_notes(&mut self) -> bool {
        if !self.current_notes.is_empty() {
            return true;
        }
        let notes = self
            .bundled_notes
            .get_or_init(bundled_current_release_notes)
            .clone();
        let loaded = !notes.is_empty();
        self.current_notes = notes;
        loaded
    }

    pub(crate) fn has_current_notes(&self) -> bool {
        !self.current_notes.is_empty() || !self.bundled_notes.is_loaded()
    }

    #[cfg(test)]
    pub(crate) fn bundled_notes_loaded(&self) -> bool {
        self.bundled_notes.is_loaded()
    }

    #[cfg(test)]
    pub(crate) fn bundled_notes_load_count(&self) -> u64 {
        self.bundled_notes.load_count()
    }

    pub(crate) fn open_installed_modal(&mut self) -> bool {
        if !self.ensure_current_notes() {
            return false;
        }
        self.modal = Some(UpdateModalState {
            kind: UpdateModalKind::Installed,
            version: self.current_version.clone(),
            notes: self.current_notes.clone(),
        });
        true
    }

    pub(crate) fn acknowledge_whats_new(&mut self, home: &Path) -> bool {
        let UpdateCardState::WhatsNew { version, .. } = &self.card else {
            return false;
        };
        let version = version.clone();
        let _ = acknowledge_whats_new(home, &version);
        self.card = UpdateCardState::Hidden;
        self.hidden = false;
        true
    }

    pub(crate) fn open_whats_new_modal(&mut self, home: &Path) -> bool {
        let UpdateCardState::WhatsNew { version, notes } = &self.card else {
            return false;
        };
        let modal = UpdateModalState {
            kind: UpdateModalKind::Installed,
            version: version.clone(),
            notes: notes.clone(),
        };
        let version_for_ack = version.clone();
        let _ = acknowledge_whats_new(home, &version_for_ack);
        self.card = UpdateCardState::Hidden;
        self.hidden = false;
        self.modal = Some(modal);
        true
    }

    pub(crate) fn clear_offers(&mut self) {
        if matches!(
            self.card,
            UpdateCardState::Available { .. } | UpdateCardState::Ready { .. }
        ) {
            self.card = UpdateCardState::Hidden;
            self.hidden = false;
        }
        if self.offer.as_ref().is_some_and(|entry| {
            matches!(
                entry.stage,
                UpdateDrawerStage::Available | UpdateDrawerStage::Ready
            )
        }) {
            self.offer = None;
        }
    }

    pub(crate) fn current_available_version(&self) -> Option<&str> {
        match &self.card {
            UpdateCardState::Available { version, .. } => Some(version.as_str()),
            _ => self
                .offer
                .as_ref()
                .filter(|entry| matches!(entry.stage, UpdateDrawerStage::Available))
                .map(|entry| entry.version.as_str()),
        }
    }

    pub(crate) fn retry_version(&self) -> Option<&str> {
        match &self.card {
            UpdateCardState::Available { version, .. }
            | UpdateCardState::Failed { version, .. } => Some(version.as_str()),
            _ => self
                .offer
                .as_ref()
                .filter(|entry| {
                    matches!(
                        entry.stage,
                        UpdateDrawerStage::Available | UpdateDrawerStage::Failed
                    )
                })
                .map(|entry| entry.version.as_str()),
        }
    }

    pub(crate) fn drawer_entry(&self) -> Option<UpdateDrawerEntry> {
        offer_from_card(&self.card).or_else(|| self.offer.clone())
    }

    pub(crate) fn on_advanced_sheet_closed(&mut self) -> bool {
        if matches!(
            self.card,
            UpdateCardState::Available { .. } | UpdateCardState::Ready { .. }
        ) && self.hidden
        {
            self.hidden = false;
            return true;
        }
        false
    }

    pub(crate) fn close_modal(&mut self) {
        self.modal = None;
    }
}

pub(crate) fn download_status_line(
    version: &str,
    downloaded: u64,
    total: u64,
    verifying: bool,
) -> String {
    if verifying {
        return weir_text!("正在校验签名...", "Verifying signature...").to_string();
    }
    if let Some(percent) = downloaded.saturating_mul(100).checked_div(total) {
        return crate::update::update_downloading_status(version, Some(percent.min(100)));
    }
    if downloaded == 0 && total == 0 {
        format!(
            weir_text!("正在准备下载 v{}", "Preparing download v{}"),
            version
        )
    } else {
        crate::update::update_downloading_status(version, None)
    }
}
