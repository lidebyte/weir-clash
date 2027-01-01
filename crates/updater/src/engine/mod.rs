use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use serde_json::json;

use crate::boot_guard::{has_blacklist, is_blacklisted};
use crate::handoff::{
    StagedPackage, clear_staged_update, load_skipped_version, load_staged_update,
    save_pending_release, stage_package_with_notes,
};
use crate::model::{
    ReleaseNoteSection, StageProgress, TrackRelease, UPDATE_CONTRACT_VERSION,
    UPDATE_MANIFEST_SCHEMA, UpdateAsset, UpdateManifest, UpdateMode, UpdateTrack,
    manifest_contract_compatible, version_differs, version_is_newer,
};
use crate::verify::{sha256_hex, verify_manifest_bytes};

mod check;
mod staging;
mod verify;

use self::check::*;
use self::staging::*;
use self::verify::*;

const MAX_MANIFEST_BYTES: usize = 1024 * 1024;
const MAX_MANIFEST_SIG_BYTES: usize = 64 * 1024;
const MAX_PACKAGE_BYTES: usize = 256 * 1024 * 1024;
const HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const HTTP_READ_IDLE_TIMEOUT: Duration = Duration::from_secs(8);
const HTTP_WRITE_TIMEOUT: Duration = Duration::from_secs(8);
const TRANSFER_MAX_ATTEMPTS: usize = 3;
const TRANSFER_RETRY_BACKOFF: [Duration; 2] = [Duration::from_secs(1), Duration::from_secs(2)];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckErrorKind {
    NetworkTimeout,
    ProxyUnavailable,
    SourceRejected,
    SignatureRejected,
    Other,
}

impl CheckErrorKind {
    /// Stable, desensitized code used for UI logs and diagnostics.
    pub fn code(self) -> &'static str {
        match self {
            Self::NetworkTimeout => "network_timeout",
            Self::ProxyUnavailable => "proxy_unavailable",
            Self::SourceRejected => "source_rejected",
            Self::SignatureRejected => "signature_rejected",
            Self::Other => "other",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckError {
    pub kind: CheckErrorKind,
    pub detail: String,
}

impl CheckError {
    pub fn new(kind: CheckErrorKind, detail: impl Into<String>) -> Self {
        Self {
            kind,
            detail: detail.into(),
        }
    }
}

impl std::fmt::Display for CheckError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.detail)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CheckOutcome {
    Disabled,
    NotModified,
    /// The selected channel has no published release in the signed manifest
    /// or its feed is not published yet.
    NoRelease,
    UpToDate {
        latest: String,
    },
    Available {
        version: String,
        channel_switch: bool,
    },
    Ready {
        version: String,
        channel_switch: bool,
    },
    Error(CheckError),
}

pub struct UpdateEngine {
    pub home: PathBuf,
    /// Explicit runtime override (WEIR_UPDATE_FEED / --feed). Empty means use
    /// the compiled channel defaults below.
    pub feed_url: String,
    /// Compiled rolling Dev channel manifest URL.
    pub feed_dev: Option<String>,
    pub feed_stable: Option<String>,
    pub feed_nightly: Option<String>,
    pub current_version: String,
    /// Channel of the running build. `None` means unknown and keeps the strict
    /// same-channel anti-downgrade gate for every target track.
    pub current_track: Option<UpdateTrack>,
    pub public_key: String,
    pub exe: PathBuf,
}

#[cfg(test)]
struct HeadlessTestPlatform;

#[cfg(test)]
impl crate::handoff::ApplyPlatform for HeadlessTestPlatform {
    fn sync_installed_version(
        &mut self,
        _install_root: &Path,
        _version: &str,
    ) -> Result<(), String> {
        Ok(())
    }

    fn launch_new_application(&mut self, _exe: &Path, _home: &Path) -> Result<(), String> {
        Ok(())
    }
}

struct HttpResponse {
    status: u16,
    body: Vec<u8>,
    etag: Option<String>,
    location: Option<String>,
}

fn non_empty(value: Option<String>) -> Option<String> {
    value.filter(|v| !v.trim().is_empty())
}

fn compiled_default(value: Option<&'static str>) -> Option<String> {
    non_empty(value.map(str::to_string))
}

impl UpdateEngine {
    pub fn from_env(home: PathBuf, exe: PathBuf, current_version: &str) -> Option<Self> {
        #[cfg(any(debug_assertions, test))]
        let feed_url = non_empty(std::env::var("WEIR_UPDATE_FEED").ok()).unwrap_or_default();
        #[cfg(not(any(debug_assertions, test)))]
        let feed_url = String::new();
        let feed_dev = compiled_default(option_env!("WEIR_BUILD_FEED_DEV"));
        let feed_stable = compiled_default(option_env!("WEIR_BUILD_FEED_STABLE"));
        let feed_nightly = compiled_default(option_env!("WEIR_BUILD_FEED_NIGHTLY"));
        if feed_url.is_empty()
            && feed_dev.is_none()
            && feed_stable.is_none()
            && feed_nightly.is_none()
        {
            return None;
        }
        #[cfg(any(debug_assertions, test))]
        let public_key = non_empty(std::env::var("WEIR_UPDATE_PUBKEY").ok())
            .or_else(|| non_empty(fs::read_to_string(home.join("update-pubkey.txt")).ok()))
            .or_else(|| compiled_default(option_env!("WEIR_BUILD_PUBKEY")))
            .unwrap_or_default();
        #[cfg(not(any(debug_assertions, test)))]
        let public_key = compiled_default(option_env!("WEIR_BUILD_PUBKEY")).unwrap_or_default();
        Some(Self {
            home,
            feed_url,
            feed_dev,
            feed_stable,
            feed_nightly,
            current_version: current_version.to_string(),
            current_track: None,
            public_key,
            exe,
        })
    }

    /// Marks the channel of the running build so an explicit cross-channel
    /// switch can be distinguished from a same-channel downgrade.
    pub fn with_current_track(mut self, track: UpdateTrack) -> Self {
        self.current_track = Some(track);
        self
    }

    /// True only when the running build's channel is known and differs from
    /// the requested target track.
    pub fn is_channel_switch(&self, track: UpdateTrack) -> bool {
        self.current_track.is_some_and(|current| current != track)
    }

    pub fn feed_for(&self, track: UpdateTrack) -> Option<&str> {
        let explicit = self.feed_url.trim();
        if !explicit.is_empty() {
            return Some(explicit);
        }
        let channel = match track {
            UpdateTrack::Dev => self.feed_dev.as_deref(),
            UpdateTrack::Stable => self.feed_stable.as_deref(),
            UpdateTrack::Nightly => self.feed_nightly.as_deref(),
        };
        channel.map(str::trim).filter(|value| !value.is_empty())
    }

    fn dir(&self) -> PathBuf {
        self.home.join("updater")
    }

    fn etag_path(&self, track: UpdateTrack) -> PathBuf {
        self.dir().join(format!("etag-{}.txt", track.as_str()))
    }

    fn manifest_cache_path(&self, track: UpdateTrack) -> PathBuf {
        self.dir().join(format!("manifest-{}.json", track.as_str()))
    }

    fn manifest_signature_cache_path(&self, track: UpdateTrack) -> PathBuf {
        self.dir()
            .join(format!("manifest-{}.json.minisig", track.as_str()))
    }

    fn clear_validator_cache(&self, track: UpdateTrack) {
        let _ = fs::remove_file(self.etag_path(track));
        let _ = fs::remove_file(self.manifest_cache_path(track));
        let _ = fs::remove_file(self.manifest_signature_cache_path(track));
    }

    fn read_cached_validator_manifest(&self, track: UpdateTrack) -> Option<(Vec<u8>, String)> {
        let body = fs::read(self.manifest_cache_path(track)).ok()?;
        let signature = fs::read_to_string(self.manifest_signature_cache_path(track)).ok()?;
        if body.is_empty()
            || body.len() > MAX_MANIFEST_BYTES
            || signature.len() > MAX_MANIFEST_SIG_BYTES
        {
            return None;
        }
        Some((body, signature))
    }

    fn persist_validator_cache(
        &self,
        track: UpdateTrack,
        body: &[u8],
        signature: &str,
        etag: &str,
    ) -> std::io::Result<()> {
        weir_contract::write_bytes_atomic(&self.manifest_cache_path(track), body)?;
        weir_contract::write_bytes_atomic(
            &self.manifest_signature_cache_path(track),
            signature.as_bytes(),
        )?;
        weir_contract::write_bytes_atomic(&self.etag_path(track), etag.as_bytes())
    }

    fn validate_manifest_for_track(
        &self,
        track: UpdateTrack,
        body: &[u8],
        signature_text: &str,
    ) -> Result<(UpdateManifest, TrackRelease), CheckOutcome> {
        if let Err(err) = verify_manifest_bytes(body, signature_text, &self.public_key) {
            self.clear_validator_cache(track);
            self.record_status(track, "signature_rejected", &err);
            return Err(CheckOutcome::Error(CheckError::new(
                CheckErrorKind::SignatureRejected,
                err,
            )));
        }
        let manifest: UpdateManifest = match serde_json::from_slice(body) {
            Ok(manifest) => manifest,
            Err(err) => {
                self.clear_validator_cache(track);
                return Err(CheckOutcome::Error(CheckError::new(
                    CheckErrorKind::SourceRejected,
                    format!("invalid update manifest: {err}"),
                )));
            }
        };
        if manifest.schema != UPDATE_MANIFEST_SCHEMA {
            self.clear_validator_cache(track);
            return Err(CheckOutcome::Error(CheckError::new(
                CheckErrorKind::SourceRejected,
                format!("unsupported manifest schema {}", manifest.schema),
            )));
        }
        if !manifest_contract_compatible(&manifest, UPDATE_CONTRACT_VERSION) {
            self.clear_validator_cache(track);
            return Err(CheckOutcome::Error(CheckError::new(
                CheckErrorKind::SourceRejected,
                format!(
                    "release requires contract v{} (current v{})",
                    manifest.min_contract, UPDATE_CONTRACT_VERSION
                ),
            )));
        }
        let Some(release) = manifest.release_for(track).cloned() else {
            self.clear_validator_cache(track);
            self.record_status(track, "no_release", "");
            return Err(CheckOutcome::NoRelease);
        };
        if let Err(err) = language_gate(&release) {
            self.clear_validator_cache(track);
            self.record_status(track, "language_mismatch", &err);
            return Err(CheckOutcome::Error(CheckError::new(
                CheckErrorKind::SourceRejected,
                err,
            )));
        }
        if let Err(err) = validate_release_package(&release) {
            self.clear_validator_cache(track);
            self.record_status(track, "package_rejected", &err);
            return Err(CheckOutcome::Error(CheckError::new(
                CheckErrorKind::SourceRejected,
                err,
            )));
        }
        Ok((manifest, release))
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_verified_manifest(
        &self,
        track: UpdateTrack,
        mode: UpdateMode,
        session: &mut TransferSession<'_>,
        manual: bool,
        expected_version: Option<&str>,
        progress: &(dyn Fn(StageProgress) + Send + Sync),
        cancel: Option<&AtomicBool>,
        channel_switch: bool,
        manifest: &UpdateManifest,
        release: &TrackRelease,
    ) -> CheckOutcome {
        // Same-channel checks keep the strict anti-downgrade gate. An explicit
        // cross-channel switch may move to any different release, including a
        // numerically lower stable after preview, while an equal version stays
        // up to date.
        let eligible = if channel_switch {
            version_differs(&release.version, &self.current_version)
        } else {
            version_is_newer(&release.version, &self.current_version)
        };
        if !eligible {
            self.record_status(track, "up_to_date", &release.version);
            return CheckOutcome::UpToDate {
                latest: release.version.clone(),
            };
        }
        if is_blacklisted(&self.home, &release.version) {
            self.record_status(track, "blacklisted", &release.version);
            return CheckOutcome::UpToDate {
                latest: release.version.clone(),
            };
        }
        if let Some(expected) = expected_version
            && release.version != expected
        {
            let detail = "release version changed before download".to_string();
            self.record_status(track, "error", &detail);
            return CheckOutcome::Error(CheckError::new(CheckErrorKind::Other, detail));
        }
        if !manual && load_skipped_version(&self.home).as_deref() == Some(release.version.as_str())
        {
            self.record_status(track, "skipped", &release.version);
            return CheckOutcome::UpToDate {
                latest: release.version.clone(),
            };
        }
        if let Err(err) = save_pending_release(
            &self.home,
            &release.version,
            &release.lang,
            &release.notes,
            &manifest.release_notes,
        ) {
            tracing::warn!(
                target: "weir::updater",
                %err,
                "failed to cache signed release notes"
            );
        }
        match mode {
            UpdateMode::Off => CheckOutcome::Disabled,
            UpdateMode::Notify => {
                let status = if channel_switch {
                    "available_switch"
                } else {
                    "available"
                };
                self.record_status(track, status, &release.version);
                CheckOutcome::Available {
                    version: release.version.clone(),
                    channel_switch,
                }
            }
            UpdateMode::Auto => {
                match self.stage_release_package(
                    release,
                    session,
                    &manifest.release_notes,
                    progress,
                    cancel,
                ) {
                    Ok(_) => {
                        let status = if channel_switch {
                            "ready_switch"
                        } else {
                            "ready"
                        };
                        self.record_status(track, status, &release.version);
                        CheckOutcome::Ready {
                            version: release.version.clone(),
                            channel_switch,
                        }
                    }
                    Err(err) => {
                        self.record_status(track, "error", &err);
                        CheckOutcome::Error(CheckError::new(classify_error_detail(&err), err))
                    }
                }
            }
        }
    }

    pub fn check(
        &self,
        track: UpdateTrack,
        mode: UpdateMode,
        proxy_port: Option<u16>,
    ) -> CheckOutcome {
        self.check_inner(track, mode, proxy_port, false, None, &|_| {}, None)
    }

    pub fn check_controlled(
        &self,
        track: UpdateTrack,
        mode: UpdateMode,
        proxy_port: Option<u16>,
        cancel: &AtomicBool,
    ) -> CheckOutcome {
        self.check_inner(track, mode, proxy_port, false, None, &|_| {}, Some(cancel))
    }

    /// Manual checks bypass the ignored/skipped version marker so a user can
    /// intentionally re-pull a release they previously rolled back from.
    pub fn check_manual(
        &self,
        track: UpdateTrack,
        mode: UpdateMode,
        proxy_port: Option<u16>,
    ) -> CheckOutcome {
        self.check_inner(track, mode, proxy_port, true, None, &|_| {}, None)
    }

    /// Explicitly downloads and stages the exact version the user approved from
    /// the notification card, reporting chunk progress and verification state.
    pub fn download_update_for_version(
        &self,
        track: UpdateTrack,
        proxy_port: Option<u16>,
        expected_version: &str,
        progress: &(dyn Fn(StageProgress) + Send + Sync),
    ) -> CheckOutcome {
        self.check_inner(
            track,
            UpdateMode::Auto,
            proxy_port,
            true,
            Some(expected_version),
            progress,
            None,
        )
    }

    pub fn download_update_for_version_controlled(
        &self,
        track: UpdateTrack,
        proxy_port: Option<u16>,
        expected_version: &str,
        progress: &(dyn Fn(StageProgress) + Send + Sync),
        cancel: &AtomicBool,
    ) -> CheckOutcome {
        self.check_inner(
            track,
            UpdateMode::Auto,
            proxy_port,
            true,
            Some(expected_version),
            progress,
            Some(cancel),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn check_inner(
        &self,
        track: UpdateTrack,
        mode: UpdateMode,
        proxy_port: Option<u16>,
        manual: bool,
        expected_version: Option<&str>,
        progress: &(dyn Fn(StageProgress) + Send + Sync),
        cancel: Option<&AtomicBool>,
    ) -> CheckOutcome {
        if mode == UpdateMode::Off {
            return CheckOutcome::Disabled;
        }
        let channel_switch = self.is_channel_switch(track);
        let Some(feed_url) = self.feed_for(track) else {
            return CheckOutcome::Error(CheckError::new(
                CheckErrorKind::Other,
                format!("no update feed configured for {} channel", track.as_str()),
            ));
        };
        // Channel switches, manual checks and non-empty blacklists must always
        // fetch the full signed manifest: replaying a stored validator could
        // answer 304 and hide the switch, manual refresh, or blacklist check.
        let etag = if channel_switch || manual || has_blacklist(&self.home) {
            None
        } else {
            fs::read_to_string(self.etag_path(track))
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        };
        let mut session = TransferSession::new(&self.home, proxy_port);
        let mut response = match http_get(
            &mut session,
            "manifest",
            feed_url,
            etag.as_deref(),
            MAX_MANIFEST_BYTES,
        ) {
            Ok(response) => response,
            Err(err) => {
                if matches!(&err, HttpError::Source(detail) if detail.trim() == "HTTP 404") {
                    self.clear_validator_cache(track);
                    self.record_status(track, "no_release", "");
                    return CheckOutcome::NoRelease;
                }
                let mut error = err.into_check_error();
                error.detail = format!("feed fetch failed: {}", error.detail);
                return CheckOutcome::Error(error);
            }
        };
        if response.status == 304 {
            if has_blacklist(&self.home) {
                self.clear_validator_cache(track);
                self.record_status(
                    track,
                    "error",
                    "cached validator cannot mask a blacklisted update",
                );
                return CheckOutcome::Error(CheckError::new(
                    CheckErrorKind::SourceRejected,
                    "feed answered 304 while a version is blacklisted",
                ));
            }
            if channel_switch || manual {
                self.clear_validator_cache(track);
                self.record_status(track, "error", "unexpected 304 without a validator");
                return CheckOutcome::Error(CheckError::new(
                    CheckErrorKind::SourceRejected,
                    "feed answered 304 for a forced full manifest check",
                ));
            }
            let cached =
                self.read_cached_validator_manifest(track)
                    .and_then(|(body, signature)| {
                        self.validate_manifest_for_track(track, &body, &signature)
                            .ok()
                    });
            if let Some((manifest, release)) = cached {
                if version_is_newer(&release.version, &self.current_version) {
                    return self.finish_verified_manifest(
                        track,
                        mode,
                        &mut session,
                        manual,
                        expected_version,
                        progress,
                        cancel,
                        channel_switch,
                        &manifest,
                        &release,
                    );
                }
                self.record_status(track, "not_modified", &self.current_version);
                return CheckOutcome::NotModified;
            }
            self.clear_validator_cache(track);
            tracing::warn!(
                target: "weir::updater",
                "cached manifest unavailable for HTTP 304; refetching full manifest"
            );
            response = match http_get(&mut session, "manifest", feed_url, None, MAX_MANIFEST_BYTES)
            {
                Ok(response) => response,
                Err(err) => {
                    let mut error = err.into_check_error();
                    error.detail = format!("feed refetch failed: {}", error.detail);
                    return CheckOutcome::Error(error);
                }
            };
            if response.status == 304 {
                return CheckOutcome::Error(CheckError::new(
                    CheckErrorKind::SourceRejected,
                    "feed repeated HTTP 304 without a conditional validator",
                ));
            }
        }
        if response.status == 404 {
            self.clear_validator_cache(track);
            self.record_status(track, "no_release", "");
            return CheckOutcome::NoRelease;
        }
        if response.status != 200 {
            return CheckOutcome::Error(CheckError::new(
                CheckErrorKind::SourceRejected,
                format!("feed returned HTTP {}", response.status),
            ));
        }
        let signature_url = sibling_signature_url(feed_url);
        let signature_response = match http_get(
            &mut session,
            "manifest_signature",
            &signature_url,
            None,
            MAX_MANIFEST_SIG_BYTES,
        ) {
            Ok(response) => response,
            Err(err) => {
                let mut error = err.into_check_error();
                error.detail = format!("manifest signature fetch failed: {}", error.detail);
                return CheckOutcome::Error(error);
            }
        };
        if signature_response.status != 200 {
            return CheckOutcome::Error(CheckError::new(
                CheckErrorKind::SourceRejected,
                format!(
                    "manifest signature returned HTTP {}",
                    signature_response.status
                ),
            ));
        }
        let signature_text = match String::from_utf8(signature_response.body) {
            Ok(text) => text,
            Err(_) => {
                return CheckOutcome::Error(CheckError::new(
                    CheckErrorKind::SignatureRejected,
                    "manifest signature is not UTF-8",
                ));
            }
        };
        let (manifest, release) =
            match self.validate_manifest_for_track(track, &response.body, &signature_text) {
                Ok(verified) => verified,
                Err(outcome) => return outcome,
            };
        // Persist the signed manifest and validator together only after every
        // structural, contract, track, language and package check passed.
        if let Some(next_etag) = response
            .etag
            .as_deref()
            .map(str::trim)
            .filter(|etag| !etag.is_empty())
            && !has_blacklist(&self.home)
            && let Err(err) =
                self.persist_validator_cache(track, &response.body, &signature_text, next_etag)
        {
            self.clear_validator_cache(track);
            tracing::warn!(
                target: "weir::updater",
                %err,
                "failed to persist validated manifest cache"
            );
        }
        self.finish_verified_manifest(
            track,
            mode,
            &mut session,
            manual,
            expected_version,
            progress,
            cancel,
            channel_switch,
            &manifest,
            &release,
        )
    }

    #[cfg(test)]
    fn check_with_installer<F>(
        &self,
        track: UpdateTrack,
        mode: UpdateMode,
        proxy_port: Option<u16>,
        replace: F,
    ) -> CheckOutcome
    where
        F: FnOnce(&Path) -> Result<(), String>,
    {
        match self.check(track, mode, proxy_port) {
            CheckOutcome::Ready {
                version,
                channel_switch,
            } => {
                let staged_exe = crate::handoff::stage_dir_for(&self.home, &version)
                    .map(|dir| dir.join("payload").join("Weir.exe"))
                    .unwrap_or_default();
                if let Err(err) = replace(&staged_exe) {
                    clear_staged_update(&self.home);
                    let detail = format!("self-replace failed: {err}");
                    self.record_status(track, "error", &detail);
                    return CheckOutcome::Error(CheckError::new(
                        classify_error_detail(&detail),
                        detail,
                    ));
                }
                let Some(install_root) = self.exe.parent() else {
                    clear_staged_update(&self.home);
                    let detail = "current executable has no install root".to_string();
                    self.record_status(track, "error", &detail);
                    return CheckOutcome::Error(CheckError::new(CheckErrorKind::Other, detail));
                };
                let mut platform = HeadlessTestPlatform;
                let limits = crate::handoff::ApplyLimits {
                    lock_attempts: 4,
                    lock_backoff_ms: 1,
                    wait_parent_ms: 0,
                    supervisor_wait_ms: 0,
                };
                match crate::handoff::apply_staged_update_with_platform(
                    &self.home,
                    install_root,
                    &self.current_version,
                    &version,
                    &mut platform,
                    limits,
                ) {
                    Ok(_) => CheckOutcome::Ready {
                        version,
                        channel_switch,
                    },
                    Err(err) => {
                        self.record_status(track, "error", &err);
                        CheckOutcome::Error(CheckError::new(classify_error_detail(&err), err))
                    }
                }
            }
            other => other,
        }
    }

    fn stage_release_package(
        &self,
        release: &TrackRelease,
        session: &mut TransferSession<'_>,
        release_notes: &[ReleaseNoteSection],
        progress: &(dyn Fn(StageProgress) + Send + Sync),
        cancel: Option<&AtomicBool>,
    ) -> Result<StagedPackage, String> {
        language_gate(release)?;
        validate_release_package(release)?;
        if cancel_requested(cancel) {
            return Err("update download cancelled".to_string());
        }
        let package = release
            .package
            .as_ref()
            .ok_or_else(|| "manifest release has no package payload".to_string())?;
        let expected_sha = package.sha256.trim().to_ascii_lowercase();
        if let Ok(staged) = load_staged_update(&self.home)
            && staged.version == release.version
            && staged.lang.eq_ignore_ascii_case(release.lang.trim())
            && staged.package_sha256.eq_ignore_ascii_case(&expected_sha)
        {
            if let Err(err) = verify_staged_assets(&self.home, &staged, release, &self.public_key) {
                clear_staged_update(&self.home);
                return Err(err);
            }
            progress(StageProgress::Verifying);
            return Ok(staged);
        }
        let total = package.size;
        progress(StageProgress::Downloading {
            downloaded: 0,
            total,
        });
        let last_percent = std::sync::atomic::AtomicU64::new(u64::MAX);
        let on_chunk = |downloaded: u64| {
            let percent = downloaded
                .saturating_mul(100)
                .checked_div(total)
                .unwrap_or(0);
            let previous = last_percent.swap(percent, std::sync::atomic::Ordering::Relaxed);
            if previous != percent || (total > 0 && downloaded >= total) {
                progress(StageProgress::Downloading { downloaded, total });
            }
        };
        let part_path = self.package_part_path(release, &expected_sha)?;
        fs::create_dir_all(self.dir())
            .map_err(|err| format!("cannot create updater directory: {err}"))?;
        if let Ok(entries) = fs::read_dir(self.dir()) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.ends_with(".part") && entry.path() != part_path {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }
        let download = download_package_to_part(
            session,
            "package",
            &package.url,
            package.size,
            &part_path,
            &on_chunk,
            cancel,
        );
        let bytes = match download {
            Ok(bytes) => {
                let _ = fs::remove_file(&part_path);
                bytes
            }
            Err(err) => {
                let _ = fs::remove_file(&part_path);
                return Err(format!("package download failed: {}", err.detail()));
            }
        };
        progress(StageProgress::Verifying);
        if package.size > 0 && bytes.len() as u64 != package.size {
            return Err(format!(
                "package size mismatch: expected {} bytes, got {}",
                package.size,
                bytes.len()
            ));
        }
        let actual = sha256_hex(&bytes);
        if !actual.eq_ignore_ascii_case(&expected_sha) {
            return Err("package sha256 mismatch".to_string());
        }
        if cancel_requested(cancel) {
            return Err("update download cancelled".to_string());
        }
        let staged = stage_package_with_notes(
            &self.home,
            &release.version,
            &release.lang,
            &bytes,
            &expected_sha,
            release_notes,
        )?;
        if let Err(err) = verify_staged_assets(&self.home, &staged, release, &self.public_key) {
            clear_staged_update(&self.home);
            return Err(err);
        }
        Ok(staged)
    }

    fn package_part_path(
        &self,
        release: &TrackRelease,
        expected_sha: &str,
    ) -> Result<PathBuf, String> {
        let safe_version = crate::package::safe_version_component(&release.version)?;
        let lang: String = release
            .lang
            .trim()
            .to_ascii_lowercase()
            .chars()
            .filter(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_'))
            .collect();
        let lang = if lang.is_empty() {
            "unknown".to_string()
        } else {
            lang
        };
        let digest_prefix = &expected_sha[..expected_sha.len().min(12)];
        Ok(self.dir().join(format!(
            "package-{safe_version}-{lang}-{digest_prefix}.part"
        )))
    }

    fn record_status(&self, track: UpdateTrack, status: &str, detail: &str) {
        let _ = fs::create_dir_all(self.dir());
        let payload = json!({
            "track": track.as_str(),
            "status": status,
            "detail": detail,
            "checked_at": chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        });
        let _ = weir_contract::write_bytes_atomic(
            &self.dir().join("status.json"),
            &serde_json::to_vec_pretty(&payload).unwrap_or_default(),
        );
    }
}

/// Hard language gate: a zh package never installs an en release (or vice
/// versa), even when both point at the same channel and version.
pub fn language_gate(release: &TrackRelease) -> Result<(), String> {
    let expected = weir_contract::build_info::LANG_CODE;
    if release.lang.trim().eq_ignore_ascii_case(expected) {
        return Ok(());
    }
    let found = if release.lang.trim().is_empty() {
        "missing"
    } else {
        release.lang.trim()
    };
    Err(format!(
        "release language mismatch: package is `{expected}`, manifest offers `{found}`"
    ))
}

#[cfg(target_os = "windows")]
static ACTIVE_PART_GUARDS: std::sync::OnceLock<std::sync::Mutex<Vec<(u64, File)>>> =
    std::sync::OnceLock::new();
static NEXT_PART_GUARD_ID: AtomicU64 = AtomicU64::new(1);

#[cfg(target_os = "windows")]
fn part_guard_registry() -> &'static std::sync::Mutex<Vec<(u64, File)>> {
    ACTIVE_PART_GUARDS.get_or_init(|| std::sync::Mutex::new(Vec::new()))
}

/// Arms delete-on-close disposition for every currently open partial package.
/// The file stays visible during download; once the process exits (or the
/// writer handle closes) Windows removes it automatically even if the download
/// worker was terminated mid-transfer.
#[cfg(target_os = "windows")]
pub fn arm_incomplete_part_deletions() {
    use std::ffi::c_void;
    use std::os::windows::io::AsRawHandle;
    #[repr(C)]
    struct FileDispositionInfo {
        delete_file: u8,
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn SetFileInformationByHandle(
            file: *mut c_void,
            class: u32,
            info: *mut c_void,
            size: u32,
        ) -> i32;
    }
    let Ok(guards) = part_guard_registry().lock() else {
        return;
    };
    for (_, guard) in guards.iter() {
        let mut info = FileDispositionInfo { delete_file: 1 };
        unsafe {
            let _ = SetFileInformationByHandle(
                guard.as_raw_handle(),
                4, /* FileDispositionInfo */
                (&mut info as *mut FileDispositionInfo).cast(),
                std::mem::size_of::<FileDispositionInfo>() as u32,
            );
        }
    }
}

#[cfg(not(target_os = "windows"))]
pub fn arm_incomplete_part_deletions() {}

#[cfg(test)]
mod tests;
