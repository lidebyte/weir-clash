use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use gpui_kit::component::{Icon, IconName, WindowExt as _, h_flex, notification::Notification};
use gpui_kit::*;
use serde_json::Value;
use weir_contract::weir_text;
use weir_updater::{
    CheckError, CheckErrorKind, CheckOutcome, StageProgress, UpdateEngine, UpdateMode, UpdateTrack,
};

use crate::app::WeirApp;
use crate::prefs::StoredPrefs;
use crate::theme::palette;

#[derive(Clone, Debug)]
pub enum UpdaterEvent {
    Ready(String),
    Available(String),
    DownloadProgress {
        version: String,
        downloaded: u64,
        total: u64,
    },
    Verifying(String),
    DownloadFailed {
        version: String,
        kind: CheckErrorKind,
        detail: String,
    },
    Status {
        line: String,
        last_check: String,
        clear_offers: bool,
    },
}

/// Localized, UI-facing result of one update check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct UpdateOutcomeView {
    pub status: String,
    pub ready: Option<String>,
    pub available: Option<String>,
    pub channel_switch: bool,
}

/// Release versions carrying a prerelease suffix (for example `-dev-53`) use
/// Dev copy; plain `X.Y.Z` versions use Stable copy.
pub(crate) fn release_channel_is_dev(version: &str) -> bool {
    version.trim().trim_start_matches(['v', 'V']).contains('-')
}

pub(crate) fn update_notes_caption(version: &str) -> &'static str {
    if release_channel_is_dev(version) {
        weir_text!("开发版更新日志", "Dev release notes")
    } else {
        weir_text!("正式版更新日志", "Stable release notes")
    }
}

/// Localized copy for one download progress line, channel-aware by version.
pub(crate) fn update_downloading_status(version: &str, percent: Option<u64>) -> String {
    let is_dev = release_channel_is_dev(version);
    if let Some(percent) = percent {
        if is_dev {
            format!(
                weir_text!(
                    "正在下载开发版 v{} · {}%",
                    "Downloading Dev build v{} · {}%"
                ),
                version,
                percent.min(100)
            )
        } else {
            format!(
                weir_text!("正在下载正式版 v{} · {}%", "Downloading Stable v{} · {}%"),
                version,
                percent.min(100)
            )
        }
    } else if is_dev {
        format!(
            weir_text!("正在下载开发版 v{}", "Downloading Dev build v{}"),
            version
        )
    } else {
        format!(
            weir_text!("正在下载正式版 v{}", "Downloading Stable v{}"),
            version
        )
    }
}

/// Localized copy for an available release. Cross-channel switches name the
/// target channel explicitly while same-channel copy stays concise.
pub(crate) fn update_available_status(version: &str, channel_switch: bool) -> String {
    if release_channel_is_dev(version) {
        if channel_switch {
            format!(
                weir_text!(
                    "发现开发版 v{}（切换至开发版）",
                    "Dev build v{} available (switch to Dev)"
                ),
                version
            )
        } else {
            format!(
                weir_text!("发现开发版 v{}", "Dev build v{} available"),
                version
            )
        }
    } else if channel_switch {
        format!(
            weir_text!(
                "发现正式版 v{}（切换至正式版）",
                "Stable v{} available (switch to Stable)"
            ),
            version
        )
    } else {
        format!(
            weir_text!("发现正式版 v{}", "Stable v{} available"),
            version
        )
    }
}

/// Localized copy for a staged release that is ready to restart.
pub(crate) fn update_ready_status(version: &str, channel_switch: bool) -> String {
    if release_channel_is_dev(version) {
        if channel_switch {
            format!(
                weir_text!(
                    "开发版 v{} 已就绪（切换至开发版）",
                    "Dev build v{} is ready (switch to Dev)"
                ),
                version
            )
        } else {
            format!(
                weir_text!("开发版 v{} 已就绪", "Dev build v{} is ready"),
                version
            )
        }
    } else if channel_switch {
        format!(
            weir_text!(
                "正式版 v{} 已就绪（切换至正式版）",
                "Stable v{} is ready (switch to Stable)"
            ),
            version
        )
    } else {
        format!(
            weir_text!("正式版 v{} 已就绪", "Stable v{} is ready"),
            version
        )
    }
}

pub(crate) fn update_no_release_status() -> &'static str {
    weir_text!(
        "当前通道暂无可用发布",
        "No release available on this channel yet"
    )
}

/// Maps every engine outcome to short localized copy and the matching capsule
/// state. Error details stay out of the UI; the background loop logs them.
pub(crate) fn update_outcome_view(outcome: &CheckOutcome) -> UpdateOutcomeView {
    match outcome {
        CheckOutcome::Disabled => UpdateOutcomeView {
            status: weir_text!("更新已关闭", "Updates off").to_string(),
            ready: None,
            available: None,
            channel_switch: false,
        },
        CheckOutcome::NotModified => UpdateOutcomeView {
            status: weir_text!("已是最新 · 304", "Up to date · 304").to_string(),
            ready: None,
            available: None,
            channel_switch: false,
        },
        CheckOutcome::NoRelease => UpdateOutcomeView {
            status: update_no_release_status().to_string(),
            ready: None,
            available: None,
            channel_switch: false,
        },
        CheckOutcome::UpToDate { latest } => UpdateOutcomeView {
            status: format!(weir_text!("已是最新 · v{}", "Up to date · v{}"), latest),
            ready: None,
            available: None,
            channel_switch: false,
        },
        CheckOutcome::Available {
            version,
            channel_switch,
        } => UpdateOutcomeView {
            status: update_available_status(version, *channel_switch),
            ready: None,
            available: Some(version.clone()),
            channel_switch: *channel_switch,
        },
        CheckOutcome::Ready {
            version,
            channel_switch,
        } => UpdateOutcomeView {
            status: update_ready_status(version, *channel_switch),
            ready: Some(version.clone()),
            available: None,
            channel_switch: *channel_switch,
        },
        CheckOutcome::Error(err) => UpdateOutcomeView {
            status: update_failure_status(err.kind).to_string(),
            ready: None,
            available: None,
            channel_switch: false,
        },
    }
}

/// Replaces both capsule slots with the outcome view slots. Outcomes without a
/// ready/available version (UpToDate, NotModified, Disabled, Error) therefore
/// clear stale notices left by another channel.
pub(crate) fn apply_outcome_view_to_slots(
    ready: &mut Option<String>,
    available: &mut Option<String>,
    view: &UpdateOutcomeView,
) {
    *ready = view.ready.clone();
    *available = view.available.clone();
}

/// Short localized failure copy derived only from the stable error category.
pub(crate) fn update_failure_status(kind: CheckErrorKind) -> &'static str {
    match kind {
        CheckErrorKind::NetworkTimeout => {
            weir_text!("检查失败（网络超时）", "Check failed (network timeout)")
        }
        CheckErrorKind::ProxyUnavailable => {
            weir_text!("检查失败（代理未就绪）", "Check failed (proxy not ready)")
        }
        CheckErrorKind::SourceRejected => weir_text!(
            "检查失败（源校验失败）",
            "Check failed (source verification failed)"
        ),
        CheckErrorKind::SignatureRejected => weir_text!(
            "检查失败（验签失败）",
            "Check failed (signature verification failed)"
        ),
        CheckErrorKind::Other => {
            weir_text!("检查失败 · 请稍后重试", "Check failed · try again later")
        }
    }
}

/// Logs only the desensitized category code; raw transport details, proxy
/// addresses and response bodies never reach ui.log.
fn log_update_failure(kind: CheckErrorKind) {
    tracing::warn!(target: "weir::updater", code = kind.code(), "update check failed");
}

fn sanitize_update_detail(detail: &str, max_chars: usize) -> String {
    let single_line: String = detail
        .chars()
        .map(|ch| {
            if ch.is_control() || ch == '\n' || ch == '\r' {
                ' '
            } else {
                ch
            }
        })
        .collect();
    let redacted = weir_diagnostics::redact_text(single_line.trim());
    let trimmed = redacted.trim();
    if trimmed.is_empty() || max_chars == 0 {
        return String::new();
    }
    let mut out = String::new();
    for (index, ch) in trimmed.chars().enumerate() {
        if index >= max_chars {
            out.pop();
            out.push('…');
            break;
        }
        out.push(ch);
    }
    out
}

pub(crate) fn update_failure_reason(kind: CheckErrorKind, detail: &str) -> String {
    let base = update_failure_status(kind);
    let clean = sanitize_update_detail(detail, 96);
    if clean.is_empty() {
        base.to_string()
    } else {
        format!("{base} · {clean}")
    }
}

pub(crate) fn log_update_lifecycle(home: &Path, event: &str) {
    let paths = weir_contract::RuntimePaths::new(home.to_path_buf());
    let clean = sanitize_update_detail(event, 320);
    if clean.is_empty() {
        return;
    }
    let line = format!(
        "[{}] [updater] {clean}\n",
        chrono::Local::now().format("%Y-%m-%d %H:%M:%S")
    );
    let _ = weir_diagnostics::append_rotating(
        &paths.supervisor_log,
        line.as_bytes(),
        weir_diagnostics::LOG_MAX_BYTES,
        weir_diagnostics::LOG_KEEP_FILES,
    );
}

pub(crate) fn record_update_trajectory(kind: &str, detail: &str) {
    weir_contract::trajectory::record(kind, &sanitize_update_detail(detail, 200));
}

fn record_update_outcome_trajectory(outcome: &CheckOutcome) {
    let detail = match outcome {
        CheckOutcome::Disabled => "check disabled".to_string(),
        CheckOutcome::NotModified => "check not_modified".to_string(),
        CheckOutcome::NoRelease => "check no_release".to_string(),
        CheckOutcome::UpToDate { latest } => format!("check up_to_date latest={latest}"),
        CheckOutcome::Available { version, .. } => format!("check available version={version}"),
        CheckOutcome::Ready { version, .. } => format!("check ready version={version}"),
        CheckOutcome::Error(err) => format!("check failed code={}", err.kind.code()),
    };
    record_update_trajectory("update_transition", &detail);
}

/// `--mock` never touches the network; manual check returns a local preview.
pub(crate) fn mock_update_outcome_view() -> UpdateOutcomeView {
    UpdateOutcomeView {
        status: weir_text!("演示预览 · 未联网检查", "Demo preview · offline check").to_string(),
        ready: None,
        available: None,
        channel_switch: false,
    }
}

static UPDATE_WAKE: OnceLock<(Mutex<u64>, Condvar)> = OnceLock::new();

fn update_wake_state() -> &'static (Mutex<u64>, Condvar) {
    UPDATE_WAKE.get_or_init(|| (Mutex::new(0), Condvar::new()))
}

pub(crate) fn update_wake_generation() -> u64 {
    let (lock, _) = update_wake_state();
    *lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

pub(crate) fn request_update_recheck() {
    let (lock, ready) = update_wake_state();
    let mut generation = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    *generation = generation.wrapping_add(1);
    ready.notify_all();
}

fn wait_for_update_tick(observed_generation: u64, timeout: Duration) -> u64 {
    let (lock, ready) = update_wake_state();
    let mut generation = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    if *generation != observed_generation {
        return *generation;
    }
    let started = Instant::now();
    loop {
        // Wait out spurious or early condvar wakeups until the full timeout
        // expires or a generation change requests an immediate recheck.
        let remaining = match timeout.checked_sub(started.elapsed()) {
            Some(remaining) if !remaining.is_zero() => remaining,
            _ => return *generation,
        };
        let (next, _) = ready
            .wait_timeout(generation, remaining)
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        generation = next;
        if *generation != observed_generation {
            return *generation;
        }
    }
}

const DEFAULT_UPDATE_START_DELAY_SECS: u64 = 8;
const DEFAULT_UPDATE_INTERVAL_SECS: u64 = 4 * 60 * 60;

#[cfg(any(debug_assertions, test))]
fn env_secs(name: &str, default: u64) -> u64 {
    secs_from_override(std::env::var(name).ok().as_deref(), default)
}

#[cfg(any(debug_assertions, test))]
fn secs_from_override(raw: Option<&str>, default: u64) -> u64 {
    raw.and_then(|value| value.trim().parse::<u64>().ok())
        .unwrap_or(default)
}

/// Start delay: debug/test builds may shorten it via env, release builds
/// strictly use the compiled default.
#[cfg(any(debug_assertions, test))]
fn update_start_delay() -> Duration {
    Duration::from_secs(env_secs(
        "WEIR_UPDATE_START_DELAY_SECS",
        DEFAULT_UPDATE_START_DELAY_SECS,
    ))
}

#[cfg(not(any(debug_assertions, test)))]
fn update_start_delay() -> Duration {
    Duration::from_secs(DEFAULT_UPDATE_START_DELAY_SECS)
}

/// Check interval: debug/test builds may override it via env, release builds
/// strictly use the compiled default.
#[cfg(any(debug_assertions, test))]
fn update_interval() -> Duration {
    Duration::from_secs(env_secs("WEIR_UPDATE_INTERVAL_SECS", DEFAULT_UPDATE_INTERVAL_SECS).max(1))
}

#[cfg(not(any(debug_assertions, test)))]
fn update_interval() -> Duration {
    Duration::from_secs(DEFAULT_UPDATE_INTERVAL_SECS)
}

const DEFAULT_UPDATE_ENGINE_RETRY_SECS: u64 = 30;
const DEFAULT_UPDATE_ENGINE_RETRY_MAX_SECS: u64 = 600;

#[cfg(any(debug_assertions, test))]
fn update_engine_retry_initial() -> Duration {
    Duration::from_secs(
        env_secs(
            "WEIR_UPDATE_ENGINE_RETRY_SECS",
            DEFAULT_UPDATE_ENGINE_RETRY_SECS,
        )
        .max(1),
    )
}

#[cfg(not(any(debug_assertions, test)))]
fn update_engine_retry_initial() -> Duration {
    Duration::from_secs(DEFAULT_UPDATE_ENGINE_RETRY_SECS)
}

#[cfg(any(debug_assertions, test))]
fn update_engine_retry_max() -> Duration {
    Duration::from_secs(
        env_secs(
            "WEIR_UPDATE_ENGINE_RETRY_MAX_SECS",
            DEFAULT_UPDATE_ENGINE_RETRY_MAX_SECS,
        )
        .max(DEFAULT_UPDATE_ENGINE_RETRY_SECS),
    )
}

#[cfg(not(any(debug_assertions, test)))]
fn update_engine_retry_max() -> Duration {
    Duration::from_secs(DEFAULT_UPDATE_ENGINE_RETRY_MAX_SECS)
}

/// Debug/test-only update mode override; release builds always use the
/// persisted user setting.
#[cfg(any(debug_assertions, test))]
fn update_mode_override() -> Option<UpdateMode> {
    std::env::var("WEIR_UPDATE_MODE")
        .ok()
        .map(|value| UpdateMode::parse(&value))
}

#[cfg(not(any(debug_assertions, test)))]
fn update_mode_override() -> Option<UpdateMode> {
    None
}

/// Debug/test-only update track override; release builds always resolve the
/// persisted channel (including its explicit marker) against compiled defaults.
#[cfg(any(debug_assertions, test))]
fn update_track_override() -> Option<UpdateTrack> {
    std::env::var("WEIR_UPDATE_TRACK")
        .ok()
        .map(|value| UpdateTrack::parse(&value))
}

#[cfg(not(any(debug_assertions, test)))]
fn update_track_override() -> Option<UpdateTrack> {
    None
}

pub(crate) fn updater_event_channel(
    _capacity_hint: usize,
) -> (Sender<UpdaterEvent>, Receiver<UpdaterEvent>) {
    std::sync::mpsc::channel()
}

fn update_cancel_token() -> Arc<AtomicBool> {
    static TOKEN: OnceLock<Arc<AtomicBool>> = OnceLock::new();
    TOKEN
        .get_or_init(|| Arc::new(AtomicBool::new(false)))
        .clone()
}

pub(crate) fn cancel_inflight_updates() {
    update_cancel_token().store(true, Ordering::SeqCst);
    weir_updater::arm_incomplete_part_deletions();
}

#[derive(Clone, Copy, Debug)]
struct UpdateLoopConfig {
    start_delay: Duration,
    interval: Duration,
    engine_retry_initial: Duration,
    engine_retry_max: Duration,
}

pub fn spawn_update_loop(
    home: PathBuf,
    exe: PathBuf,
    current_version: &'static str,
) -> (Receiver<UpdaterEvent>, Sender<UpdaterEvent>) {
    let config = UpdateLoopConfig {
        start_delay: update_start_delay(),
        interval: update_interval(),
        engine_retry_initial: update_engine_retry_initial(),
        engine_retry_max: update_engine_retry_max(),
    };
    spawn_update_loop_with(home, exe, current_version, config, |home, exe, version| {
        UpdateEngine::from_env(home.to_path_buf(), exe.to_path_buf(), version)
    })
}

fn spawn_update_loop_with<F>(
    home: PathBuf,
    exe: PathBuf,
    current_version: &'static str,
    config: UpdateLoopConfig,
    mut create_engine: F,
) -> (Receiver<UpdaterEvent>, Sender<UpdaterEvent>)
where
    F: FnMut(&Path, &Path, &'static str) -> Option<UpdateEngine> + Send + 'static,
{
    let (tx, rx) = updater_event_channel(32);
    let thread_tx = tx.clone();
    let cancel = update_cancel_token();
    std::thread::Builder::new()
        .name("weir-updater".into())
        .spawn(move || {
            let mut wait_for = config.start_delay;
            let mut retry_delay = config.engine_retry_initial.min(config.engine_retry_max);
            let mut observed_generation = update_wake_generation();
            let mut engine: Option<UpdateEngine> = None;
            let mut unavailable_announced = false;
            loop {
                let before = observed_generation;
                observed_generation = wait_for_update_tick(observed_generation, wait_for);
                if observed_generation != before {
                    retry_delay = config.engine_retry_initial.min(config.engine_retry_max);
                }
                if engine.is_none() {
                    match create_engine(&home, &exe, current_version) {
                        Some(created) => {
                            let current_track = current_track_for_build_channel(
                                weir_contract::build_info::BUILD_CHANNEL,
                            );
                            engine = Some(created.with_current_track(current_track));
                            unavailable_announced = false;
                            retry_delay = config.engine_retry_initial.min(config.engine_retry_max);
                        }
                        None => {
                            if !unavailable_announced {
                                unavailable_announced = true;
                                let _ = thread_tx.send(UpdaterEvent::Status {
                                    line: weir_text!("未配置更新源", "Update feed not configured")
                                        .to_string(),
                                    last_check: String::new(),
                                    clear_offers: true,
                                });
                            }
                            wait_for = retry_delay;
                            retry_delay =
                                retry_delay.saturating_mul(2).min(config.engine_retry_max);
                            continue;
                        }
                    }
                }
                let Some(engine) = engine.as_ref() else {
                    continue;
                };
                let prefs = read_prefs(&home);
                let mode = resolve_effective_mode(update_mode_override(), &prefs);
                let track = resolve_effective_track(update_track_override(), &prefs);
                let proxy_port = background_proxy_port(&home);
                let outcome = engine.check_controlled(track, mode, proxy_port, &cancel);
                record_update_outcome_trajectory(&outcome);
                let now = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
                match outcome {
                    CheckOutcome::Disabled => {
                        let _ = thread_tx.send(UpdaterEvent::Status {
                            line: weir_text!("更新已关闭", "Updates off").to_string(),
                            last_check: now,
                            clear_offers: true,
                        });
                    }
                    CheckOutcome::NotModified => {
                        let _ = thread_tx.send(UpdaterEvent::Status {
                            line: weir_text!("已是最新 · 304", "Up to date · 304").to_string(),
                            last_check: now,
                            clear_offers: true,
                        });
                    }
                    CheckOutcome::NoRelease => {
                        let _ = thread_tx.send(UpdaterEvent::Status {
                            line: update_no_release_status().to_string(),
                            last_check: now,
                            clear_offers: true,
                        });
                    }
                    CheckOutcome::UpToDate { latest } => {
                        let _ = thread_tx.send(UpdaterEvent::Status {
                            line: format!(weir_text!("已是最新 · v{}", "Up to date · v{}"), latest),
                            last_check: now,
                            clear_offers: true,
                        });
                    }
                    CheckOutcome::Available {
                        version,
                        channel_switch,
                    } => {
                        let _ = thread_tx.send(UpdaterEvent::Available(version.clone()));
                        let _ = thread_tx.send(UpdaterEvent::Status {
                            line: update_available_status(&version, channel_switch),
                            last_check: now,
                            clear_offers: false,
                        });
                    }
                    CheckOutcome::Ready {
                        version,
                        channel_switch,
                    } => {
                        let _ = thread_tx.send(UpdaterEvent::Ready(version.clone()));
                        let _ = thread_tx.send(UpdaterEvent::Status {
                            line: update_ready_status(&version, channel_switch),
                            last_check: now,
                            clear_offers: false,
                        });
                    }
                    CheckOutcome::Error(err) => {
                        log_update_failure(err.kind);
                        let _ = thread_tx.send(UpdaterEvent::Status {
                            line: update_failure_status(err.kind).to_string(),
                            last_check: now,
                            clear_offers: true,
                        });
                    }
                }
                wait_for = config.interval;
            }
        })
        .ok();
    (rx, tx)
}

fn prepare_download_engine(
    engine: UpdateEngine,
    build_channel: &str,
    requested_track: UpdateTrack,
) -> (UpdateEngine, UpdateTrack) {
    (
        engine.with_current_track(current_track_for_build_channel(build_channel)),
        requested_track,
    )
}

/// Spawns an explicit user-approved package download for one release. Progress
/// and verification events flow through the same updater channel as checks.
pub fn spawn_update_download(
    home: PathBuf,
    exe: PathBuf,
    current_version: &'static str,
    version: String,
    track: UpdateTrack,
    proxy_port: Option<u16>,
    tx: Sender<UpdaterEvent>,
) {
    let cancel = update_cancel_token();
    let _ = std::thread::Builder::new()
        .name("weir-update-download".into())
        .spawn(move || {
            let log_home = home.clone();
            log_update_lifecycle(
                &log_home,
                &format!("update download requested version={version}"),
            );
            record_update_trajectory(
                "update_transition",
                &format!("download requested version={version}"),
            );
            let Some(engine) = UpdateEngine::from_env(home, exe, current_version) else {
                log_update_lifecycle(
                    &log_home,
                    &format!(
                        "update download failed version={version} code=other detail=no update feed configured"
                    ),
                );
                let _ = tx.send(UpdaterEvent::DownloadFailed {
                    version,
                    kind: CheckErrorKind::Other,
                    detail: "no update feed configured".to_string(),
                });
                return;
            };
            let (engine, download_track) = prepare_download_engine(
                engine,
                weir_contract::build_info::BUILD_CHANNEL,
                track,
            );
            log_update_lifecycle(
                &log_home,
                &format!(
                    "update manifest fetch version={version} conditional=false reason=download_intent etag=bypass"
                ),
            );
            log_update_lifecycle(
                &log_home,
                &format!("update download start version={version}"),
            );
            let event_version = version.clone();
            let progress_tx = tx.clone();
            let verify_home = log_home.clone();
            let progress = move |event: StageProgress| match event {
                StageProgress::Downloading { downloaded, total } => {
                    let _ = progress_tx.send(UpdaterEvent::DownloadProgress {
                        version: event_version.clone(),
                        downloaded,
                        total,
                    });
                }
                StageProgress::Verifying => {
                    log_update_lifecycle(
                        &verify_home,
                        &format!("update verify start version={event_version}"),
                    );
                    let _ = progress_tx.send(UpdaterEvent::Verifying(event_version.clone()));
                }
            };
            let outcome = engine.download_update_for_version_controlled(
                download_track,
                proxy_port,
                &version,
                &progress,
                &cancel,
            );
            let now = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
            match outcome {
                CheckOutcome::Ready {
                    version: ready_version,
                    ..
                } => {
                    log_update_lifecycle(
                        &log_home,
                        &format!("update ready version={ready_version} status=ready"),
                    );
                    record_update_trajectory(
                        "update_transition",
                        &format!("download ready version={ready_version}"),
                    );
                    let _ = tx.send(UpdaterEvent::Ready(ready_version));
                }
                CheckOutcome::Error(err) => {
                    let clean_detail = sanitize_update_detail(&err.detail, 160);
                    log_update_lifecycle(
                        &log_home,
                        &format!(
                            "update download failed version={version} code={} detail={clean_detail}",
                            err.kind.code()
                        ),
                    );
                    record_update_trajectory(
                        "update_transition",
                        &format!(
                            "download failed version={version} code={}",
                            err.kind.code()
                        ),
                    );
                    log_update_failure(err.kind);
                    let _ = tx.send(UpdaterEvent::DownloadFailed {
                        version: version.clone(),
                        kind: err.kind,
                        detail: clean_detail,
                    });
                    let _ = tx.send(UpdaterEvent::Status {
                        line: update_failure_status(err.kind).to_string(),
                        last_check: now,
                        clear_offers: false,
                    });
                }
                _ => {
                    let detail = "download ended without a staged package".to_string();
                    log_update_lifecycle(
                        &log_home,
                        &format!(
                            "update download failed version={version} code=other detail={detail}"
                        ),
                    );
                    record_update_trajectory(
                        "update_transition",
                        &format!("download failed version={version} code=other"),
                    );
                    let _ = tx.send(UpdaterEvent::DownloadFailed {
                        version,
                        kind: CheckErrorKind::Other,
                        detail,
                    });
                }
            }
        });
}

fn read_prefs(home: &std::path::Path) -> StoredPrefs {
    StoredPrefs::load_from_home(home)
}

fn resolve_effective_mode(override_mode: Option<UpdateMode>, prefs: &StoredPrefs) -> UpdateMode {
    override_mode.unwrap_or_else(|| UpdateMode::parse(&prefs.update_mode))
}

fn resolve_effective_track(
    override_track: Option<UpdateTrack>,
    prefs: &StoredPrefs,
) -> UpdateTrack {
    override_track.unwrap_or_else(|| {
        if prefs.update_channel_explicit {
            prefs.effective_update_channel().as_track()
        } else {
            current_track_for_build_channel(weir_contract::build_info::BUILD_CHANNEL)
        }
    })
}

pub(crate) fn resolved_update_track(home: &Path) -> UpdateTrack {
    resolve_effective_track(update_track_override(), &read_prefs(home))
}

/// Maps the compiled build channel to the updater track: Stable builds follow
/// Stable, while Dev/preview builds follow Dev.
fn current_track_for_build_channel(build_channel: &str) -> UpdateTrack {
    if build_channel.trim().eq_ignore_ascii_case("stable") {
        UpdateTrack::Stable
    } else {
        UpdateTrack::Dev
    }
}

fn valid_port(value: u64) -> Option<u16> {
    if value == 0 {
        return None;
    }
    u16::try_from(value).ok()
}

fn runtime_json_port(home: &std::path::Path) -> Option<u16> {
    let bytes = std::fs::read(home.join("run").join("runtime.json")).ok()?;
    let value: Value = serde_json::from_slice(&bytes).ok()?;
    value
        .get("mixed_port")
        .and_then(Value::as_u64)
        .and_then(valid_port)
}

/// Mirrors the supervisor's structured `overrides.mixed-port` lookup with a
/// conservative shape check so a rejected hand-edited document is ignored.
fn structured_override_port(home: &std::path::Path) -> Option<u16> {
    let bytes = std::fs::read(home.join("override.json")).ok()?;
    let value: Value = serde_json::from_slice(&bytes).ok()?;
    let root = value.as_object()?;
    if root.get("schema_version").and_then(Value::as_u64) != Some(1) {
        return None;
    }
    let top_ok = root.keys().all(|key| {
        matches!(key.as_str(), "schema_version" | "rules" | "overrides")
            || weir_contract::ALLOWED_OVERRIDE_FIELDS.contains(&key.as_str())
    });
    if !top_ok {
        return None;
    }
    let overrides = root.get("overrides").and_then(Value::as_object)?;
    let overrides_ok = overrides.keys().all(|key| {
        matches!(
            key.as_str(),
            "mixed-port" | "port" | "socks-port" | "allow-lan" | "dns" | "tun"
        )
    });
    if !overrides_ok {
        return None;
    }
    let port = overrides.get("mixed-port").and_then(Value::as_u64)?;
    if !(1024..=65535).contains(&port) {
        return None;
    }
    u16::try_from(port).ok()
}

/// True when a loopback listener accepts connections on the mixed proxy port.
fn proxy_port_listening(port: u16) -> bool {
    TcpStream::connect_timeout(
        &SocketAddr::from(([127, 0, 0, 1], port)),
        Duration::from_millis(120),
    )
    .is_ok()
}

/// Resolves the local mixed proxy port: a valid structured override wins over
/// the persisted runtime port, matching the supervisor's effective listener.
fn read_proxy_port(home: &std::path::Path) -> Option<u16> {
    structured_override_port(home).or_else(|| runtime_json_port(home))
}

/// Manual checks prefer the supervisor snapshot's effective listener port when
/// the core is online and actually listening, then fall back to a listening
/// runtime-file port. Returns `None` when no local listener is ready so the
/// updater can use direct routing (including through an active TUN adapter).
pub(crate) fn preferred_proxy_port(
    core_ready: bool,
    live_port: Option<u16>,
    home: &std::path::Path,
) -> Option<u16> {
    live_port
        .filter(|port| core_ready && *port > 0 && proxy_port_listening(*port))
        .or_else(|| read_proxy_port(home).filter(|port| proxy_port_listening(*port)))
}

/// Background checks have no supervisor snapshot: use the configured runtime
/// port only while it is actually listening, otherwise route directly.
pub(crate) fn background_proxy_port(home: &std::path::Path) -> Option<u16> {
    read_proxy_port(home).filter(|port| proxy_port_listening(*port))
}

pub fn boot_guard_summary() -> String {
    let state = weir_updater::boot_guard::load_state(&crate::config::runtime_home());
    let version = if state.current_version.is_empty() {
        weir_contract::build_info::DISPLAY_VERSION.to_string()
    } else {
        state.current_version.clone()
    };
    if let Some(notice) = &state.rollback_notice {
        return format!(
            weir_text!("已回滚 {} → {}", "Rolled back {} → {}"),
            notice.from_version, notice.to_version
        );
    }
    if let Some(pending) = &state.pending_version {
        return format!(
            weir_text!(
                "待验证 v{} · 早退 {}/2",
                "Pending verification v{} · early exits {}/2"
            ),
            pending, state.startup_crashes
        );
    }
    let blocked = if state.blacklist.is_empty() {
        String::new()
    } else {
        format!(
            weir_text!(" · 已屏蔽 {}", " · blocked {}"),
            state.blacklist.join(weir_text!("、", ", "))
        )
    };
    format!(
        weir_text!(
            "运行正常 v{} · 15 秒门禁 · 早退 {} 次{}",
            "Running fine v{} · 15 s gate · {} early exits{}"
        ),
        version, state.startup_crashes, blocked
    )
}

pub(crate) fn diagnostics_failure_toast_payload(err: &str) -> (String, String) {
    let title = weir_text!("诊断导出失败", "Diagnostics export failed").to_string();
    let copy = crate::error_copy::format_error_copy(&title, err, None, "DIAGNOSTICS_EXPORT_FAILED");
    (title, copy)
}

impl WeirApp {
    pub(crate) fn export_diagnostics_now(&self, window: &Window) -> Result<PathBuf, String> {
        let home = crate::config::runtime_home();
        let out = home.join("diagnostics");
        let dpi = format!("{:.0}%", window.scale_factor() * 100.0);
        weir_diagnostics::export_bundle(
            &home,
            &out,
            weir_contract::build_info::DISPLAY_VERSION,
            &dpi,
        )
    }

    pub(crate) fn export_diagnostics_action(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        match self.export_diagnostics_now(window) {
            Ok(path) => {
                let name = path
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| "diagnostics.json".to_string());
                tracing::info!(target: "weir::diagnostics", "redacted diagnostics exported");
                window.push_notification(
                    Notification::new()
                        .title(weir_text!("诊断包已导出", "Diagnostics exported"))
                        .message(format!(
                            weir_text!(
                                "runtime\\diagnostics\\{} · 已脱敏",
                                "runtime\\diagnostics\\{} · redacted"
                            ),
                            name
                        ))
                        .autohide(true),
                    cx,
                );
            }
            Err(err) => {
                tracing::warn!(target: "weir::diagnostics", %err, "diagnostics export failed");
                let (title, copy) = diagnostics_failure_toast_payload(&err);
                window.push_notification(
                    Notification::error(err)
                        .title(title)
                        .copyable(
                            copy,
                            weir_text!("点击复制", "Click to copy"),
                            weir_text!("已复制", "Copied"),
                        )
                        .autohide(true),
                    cx,
                );
            }
        }
    }

    fn apply_update_outcome(&mut self, outcome: CheckOutcome, cx: &mut Context<Self>) {
        let home = crate::config::runtime_home();
        self.update_ui.clear_dismissed_for_manual_check(&home);
        let view = update_outcome_view(&outcome);
        if view.channel_switch {
            tracing::info!(
                target: "weir::updater",
                "cross-channel update switch outcome applied"
            );
        }
        apply_outcome_view_to_slots(&mut self.update_ready, &mut self.update_available, &view);
        self.update_status = view.status;
        match outcome {
            CheckOutcome::Available { version, .. } => {
                self.on_manual_update_available_event(version, cx);
            }
            CheckOutcome::Ready { version, .. } => {
                self.update_ready = Some(version.clone());
                self.on_manual_update_ready_event(version, cx);
            }
            _ => self.update_ui.clear_offers(),
        }
        cx.notify();
    }

    pub(crate) fn check_updates_now(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.update_checking {
            return;
        }
        let now = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        if self.mock_mode {
            let view = mock_update_outcome_view();
            self.apply_manual_limits(&view);
            self.update_status = view.status;
            self.update_last_check = now;
            cx.notify();
            return;
        }
        self.update_checking = true;
        self.update_status = weir_text!("检查中…", "Checking…").to_string();
        cx.notify();

        let home = crate::config::runtime_home();
        self.update_ui.clear_dismissed_for_manual_check(&home);
        let exe = std::env::current_exe().unwrap_or_default();
        let version = weir_contract::build_info::DISPLAY_VERSION;
        let prefs = read_prefs(&home);
        let saved_mode = resolve_effective_mode(update_mode_override(), &prefs);
        // A manual check must still work when automatic updates are off; it
        // stays in notify mode in that case instead of silently staging.
        let mode = if saved_mode == UpdateMode::Off {
            UpdateMode::Notify
        } else {
            saved_mode
        };
        let track = resolve_effective_track(update_track_override(), &prefs);
        let live = self.supervisor.as_ref().map(|snapshot| {
            (
                snapshot.core_running && snapshot.healthy,
                snapshot.mixed_port,
            )
        });
        let proxy_port = preferred_proxy_port(
            live.map(|(ready, _)| ready).unwrap_or(false),
            live.map(|(_, port)| port),
            &home,
        );

        cx.spawn_in(window, async move |this, cx| {
            let outcome = smol::unblock(move || {
                let Some(engine) = UpdateEngine::from_env(home, exe, version) else {
                    return CheckOutcome::Error(CheckError::new(
                        CheckErrorKind::Other,
                        "no update feed configured",
                    ));
                };
                let engine = engine.with_current_track(current_track_for_build_channel(
                    weir_contract::build_info::BUILD_CHANNEL,
                ));
                let outcome = engine.check_manual(track, mode, proxy_port);
                record_update_outcome_trajectory(&outcome);
                if let CheckOutcome::Error(err) = &outcome {
                    log_update_failure(err.kind);
                }
                outcome
            })
            .await;
            let finished_at = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
            let _ = this.update_in(cx, |app, _window, cx| {
                app.update_checking = false;
                app.update_last_check = finished_at;
                app.apply_update_outcome(outcome, cx);
                cx.notify();
            });
        })
        .detach();
    }

    fn apply_manual_limits(&mut self, view: &UpdateOutcomeView) {
        apply_outcome_view_to_slots(&mut self.update_ready, &mut self.update_available, view);
    }

    pub(crate) fn apply_ready_update_and_restart(&mut self, cx: &mut Context<Self>) {
        let Some(version) = self.update_ready.clone() else {
            return;
        };
        if self.mock_mode {
            self.update_status = weir_text!(
                "演示预览不会应用整包更新",
                "Demo preview does not apply full-package updates"
            )
            .to_string();
            cx.notify();
            return;
        }
        let home = crate::config::runtime_home();
        let exe = std::env::current_exe().unwrap_or_default();
        match weir_updater::launch_apply_handoff(&home, &exe, &version) {
            Ok(()) => {
                tracing::info!(
                    target: "weir::updater",
                    "full-package update handoff launched; closing shell for atomic swap"
                );
                self.update_status = weir_text!(
                    "正在应用整包更新并重启…",
                    "Applying full-package update and restarting…"
                )
                .to_string();
                self.tun_notice = None;
                self.tun_error = None;
                cx.notify();
                cx.quit();
            }
            Err(err) => {
                let reason = update_failure_reason(CheckErrorKind::Other, &err);
                log_update_lifecycle(
                    &home,
                    &format!("update handoff failed version={version} detail={reason}"),
                );
                record_update_trajectory(
                    "update_transition",
                    &format!("handoff failed version={version}"),
                );
                tracing::warn!(
                    target: "weir::updater",
                    "full-package update handoff could not be launched"
                );
                if self.update_ui.on_handoff_failed(&version, reason.clone()) {
                    self.update_available = Some(version);
                    self.update_ready = None;
                }
                self.update_status = reason;
                cx.notify();
            }
        }
    }

    pub(crate) fn render_update_capsule(
        &self,
        compact: bool,
        cx: &mut Context<Self>,
    ) -> Option<AnyElement> {
        let p = palette(self.dark);
        let max_w = px(if compact { 700. } else { 860. });

        if let Some(notice) = &self.rollback_notice {
            let weak_close = cx.weak_entity();
            let weak_copy = cx.weak_entity();
            let copied = self.capsule_copied("rollback");
            let message = format!(
                weir_text!(
                    "安全回滚 · {} · 已恢复上一健康版本并屏蔽问题版本",
                    "Safe rollback · {} · restored the last healthy version and blocked the bad one"
                ),
                notice
            );
            let copy_message = message.clone();
            let tooltip = crate::update_ui::capsule_tooltip_text(&message);
            return Some(
                h_flex()
                    .id("rollback-capsule")
                    .max_w(max_w)
                    .w_full()
                    .min_h(px(crate::update_ui::BOTTOM_CAPSULE_MIN_HEIGHT))
                    .py(px(7.))
                    .px(px(14.))
                    .gap(px(10.))
                    .items_center()
                    .rounded_full()
                    .border_1()
                    .border_color(p.border)
                    .bg(p.bg)
                    .child(
                        div()
                            .flex_shrink_0()
                            .text_size(px(15.))
                            .text_color(p.red)
                            .child(Icon::new(IconName::TriangleAlert)),
                    )
                    .child(
                        h_flex()
                            .id("rollback-capsule-message")
                            .flex_1()
                            .min_w_0()
                            .gap(px(6.))
                            .items_center()
                            .cursor_pointer()
                            .aria_label(tooltip.clone())
                            .tooltip(crate::widgets::tip(tooltip))
                            .on_click(move |_, _window, cx| {
                                let _ = weak_copy.update(cx, |app, cx| {
                                    app.copy_capsule_error(
                                        "rollback",
                                        weir_text!("安全回滚", "Safe rollback"),
                                        &copy_message,
                                        None,
                                        "SAFE_ROLLBACK",
                                        cx,
                                    );
                                });
                            })
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .line_height(px(
                                        crate::update_ui::BOTTOM_CAPSULE_TEXT_LINE_HEIGHT,
                                    ))
                                    .max_h(px(crate::update_ui::BOTTOM_CAPSULE_TEXT_MAX_HEIGHT))
                                    .line_clamp(crate::update_ui::BOTTOM_CAPSULE_TEXT_MAX_LINES)
                                    .text_size(px(11.5))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(p.fg)
                                    .child(message),
                            )
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .flex()
                                    .items_center()
                                    .gap(px(3.))
                                    .text_size(px(10.))
                                    .text_color(if copied { p.green } else { p.muted })
                                    .child(Icon::new(if copied {
                                        IconName::Check
                                    } else {
                                        IconName::Copy
                                    }))
                                    .child(crate::error_copy::copy_hint_label(copied)),
                            ),
                    )
                    .child(
                        div()
                            .id("rollback-capsule-close")
                            .role(Role::Button)
                            .aria_label(weir_text!("关闭回滚提示", "Dismiss rollback notice"))
                            .cursor_pointer()
                            .flex_shrink_0()
                            .size(px(24.))
                            .flex()
                            .items_center()
                            .justify_center()
                            .rounded(px(7.))
                            .text_color(p.muted)
                            .hover(move |style| style.bg(p.hover).text_color(p.fg))
                            .on_click(move |_, _window, cx| {
                                let _ = weak_close
                                    .update(cx, |app, cx| app.dismiss_rollback_notice(cx));
                            })
                            .child(div().text_size(px(14.)).child(Icon::new(IconName::Close))),
                    )
                    .into_any_element(),
            );
        }

        None
    }
}

#[cfg(test)]
mod tests {
    use super::{
        UpdateLoopConfig, UpdaterEvent, apply_outcome_view_to_slots,
        current_track_for_build_channel, mock_update_outcome_view, prepare_download_engine,
        read_prefs, resolve_effective_mode, resolve_effective_track, secs_from_override,
        spawn_update_loop_with, update_available_status, update_downloading_status,
        update_notes_caption, update_outcome_view, update_ready_status, updater_event_channel,
    };
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::{Duration, Instant};
    use weir_contract::weir_text;
    use weir_updater::{
        CheckError, CheckErrorKind, CheckOutcome, UpdateEngine, UpdateMode, UpdateTrack,
    };

    static UPDATE_WAKE_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn temp_update_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "weir-update-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn legacy_worker_prefs_matches_ui_loader(tag: &str, raw: &[u8]) {
        let dir = temp_update_dir(tag);
        std::fs::write(dir.join("settings.json"), raw).unwrap();
        let ui = crate::prefs::StoredPrefs::load_from_home(&dir);
        let worker = read_prefs(&dir);
        assert_eq!(worker.dark, ui.dark);
        assert_eq!(worker.reduce_motion, ui.reduce_motion);
        assert_eq!(worker.launch_at_login, ui.launch_at_login);
        assert_eq!(worker.start_minimized, ui.start_minimized);
        assert_eq!(worker.update_mode, ui.update_mode);
        assert_eq!(worker.update_track, ui.update_track);
        assert_eq!(worker.autostart_mode, ui.autostart_mode);
        assert_eq!(worker.update_channel, ui.update_channel);
        assert_eq!(worker.update_channel_explicit, ui.update_channel_explicit);
        assert_eq!(worker.agent_control, ui.agent_control);
        assert_eq!(
            worker.effective_update_channel(),
            ui.effective_update_channel()
        );
        assert_eq!(
            worker.effective_autostart_mode(),
            ui.effective_autostart_mode()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_settings_load_identically_for_ui_and_update_worker() {
        legacy_worker_prefs_matches_ui_loader(
            "legacy-explicit",
            br#"{"launch_at_login":true,"update_mode":"auto","update_channel":"preview","update_track":"nightly","update_channel_explicit":true}"#,
        );
        legacy_worker_prefs_matches_ui_loader(
            "legacy-implicit",
            br#"{"launch_at_login":false,"update_mode":"notify","update_channel":"nightly","update_track":"preview"}"#,
        );
        let dir = temp_update_dir("legacy-expectations");
        std::fs::write(
            dir.join("settings.json"),
            br#"{"launch_at_login":true,"update_mode":"auto","update_channel":"preview","update_channel_explicit":true}"#,
        )
        .unwrap();
        let prefs = read_prefs(&dir);
        assert_eq!(prefs.update_mode, "auto");
        assert_eq!(prefs.update_channel, "dev");
        assert_eq!(prefs.update_track, "dev");
        assert!(prefs.update_channel_explicit);
        assert_eq!(prefs.autostart_mode, "user");
        assert!(prefs.launch_at_login);
        assert_eq!(resolve_effective_mode(None, &prefs), UpdateMode::Auto);
        assert_eq!(resolve_effective_track(None, &prefs), UpdateTrack::Dev);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn fake_update_engine(home: &std::path::Path, exe: &std::path::Path) -> UpdateEngine {
        UpdateEngine {
            home: home.to_path_buf(),
            feed_url: "https://example.invalid/update-manifest.json".into(),
            feed_dev: None,
            feed_stable: None,
            feed_nightly: None,
            current_version: "0.3.0".into(),
            current_track: Some(UpdateTrack::Stable),
            public_key: String::new(),
            exe: exe.to_path_buf(),
        }
    }

    fn receive_status_line(
        rx: &std::sync::mpsc::Receiver<UpdaterEvent>,
        expected: &str,
        timeout: Duration,
    ) -> bool {
        let deadline = Instant::now() + timeout;
        while let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
            match rx.recv_timeout(remaining) {
                Ok(UpdaterEvent::Status { line, .. }) if line == expected => return true,
                Ok(_) => continue,
                Err(_) => break,
            }
        }
        false
    }

    #[test]
    fn update_worker_retries_missing_engine_with_backoff_and_recovers() {
        let _guard = UPDATE_WAKE_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let dir = temp_update_dir("worker-retry");
        std::fs::write(dir.join("settings.json"), br#"{"update_mode":"off"}"#).unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_for_worker = Arc::clone(&calls);
        let exe = dir.join("Weir.exe");
        let (rx, _tx) = spawn_update_loop_with(
            dir.clone(),
            exe,
            "0.3.0",
            UpdateLoopConfig {
                start_delay: Duration::from_millis(5),
                interval: Duration::from_secs(30),
                engine_retry_initial: Duration::from_millis(25),
                engine_retry_max: Duration::from_millis(50),
            },
            move |home, exe, _version| {
                let attempt = calls_for_worker.fetch_add(1, Ordering::SeqCst);
                if attempt == 0 {
                    None
                } else {
                    Some(fake_update_engine(home, exe))
                }
            },
        );
        assert!(receive_status_line(
            &rx,
            weir_text!("未配置更新源", "Update feed not configured"),
            Duration::from_secs(2)
        ));
        assert!(receive_status_line(
            &rx,
            weir_text!("更新已关闭", "Updates off"),
            Duration::from_secs(2)
        ));
        assert!(calls.load(Ordering::SeqCst) >= 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn update_worker_manual_recheck_wakes_long_engine_retry() {
        let _guard = UPDATE_WAKE_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let dir = temp_update_dir("worker-wake");
        std::fs::write(dir.join("settings.json"), br#"{"update_mode":"off"}"#).unwrap();
        let ready = Arc::new(AtomicBool::new(false));
        let ready_for_worker = Arc::clone(&ready);
        let exe = dir.join("Weir.exe");
        let (rx, _tx) = spawn_update_loop_with(
            dir.clone(),
            exe,
            "0.3.0",
            UpdateLoopConfig {
                start_delay: Duration::from_millis(5),
                interval: Duration::from_secs(30),
                engine_retry_initial: Duration::from_secs(30),
                engine_retry_max: Duration::from_secs(30),
            },
            move |home, exe, _version| {
                ready_for_worker
                    .load(Ordering::SeqCst)
                    .then(|| fake_update_engine(home, exe))
            },
        );
        assert!(receive_status_line(
            &rx,
            weir_text!("未配置更新源", "Update feed not configured"),
            Duration::from_secs(2)
        ));
        ready.store(true, Ordering::SeqCst);
        let started = Instant::now();
        super::request_update_recheck();
        assert!(
            receive_status_line(
                &rx,
                weir_text!("更新已关闭", "Updates off"),
                Duration::from_secs(2)
            ),
            "manual recheck must wake the engine retry immediately"
        );
        assert!(started.elapsed() < Duration::from_secs(2));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn terminal_update_events_are_guaranteed_under_queue_pressure() {
        let (tx, rx) = updater_event_channel(4);
        for index in 0..64u64 {
            tx.send(UpdaterEvent::DownloadProgress {
                version: "0.3.4".into(),
                downloaded: index,
                total: 64,
            })
            .expect("progress event");
        }
        tx.send(UpdaterEvent::Ready("0.3.4".into()))
            .expect("terminal ready event must be queued");
        tx.send(UpdaterEvent::DownloadFailed {
            version: "0.3.5".into(),
            kind: weir_updater::CheckErrorKind::Other,
            detail: "failed".into(),
        })
        .expect("terminal failure event must be queued");
        let mut events = Vec::new();
        while let Ok(event) = rx.try_recv() {
            events.push(event);
        }
        assert!(
            matches!(events.last(), Some(UpdaterEvent::DownloadFailed { .. })),
            "terminal failure event must not be dropped when the queue is full"
        );
        assert!(
            events
                .iter()
                .any(|event| matches!(event, UpdaterEvent::Ready(_))),
            "terminal ready event must not be dropped when the queue is full"
        );
        assert_eq!(events.len(), 66);
    }

    #[test]
    fn manual_update_outcomes_map_to_localized_status_and_capsules() {
        let disabled = update_outcome_view(&CheckOutcome::Disabled);
        assert!(disabled.ready.is_none() && disabled.available.is_none());
        assert_eq!(disabled.status, weir_text!("更新已关闭", "Updates off"));

        let not_modified = update_outcome_view(&CheckOutcome::NotModified);
        assert_eq!(
            not_modified.status,
            weir_text!("已是最新 · 304", "Up to date · 304")
        );

        let up_to_date = update_outcome_view(&CheckOutcome::UpToDate {
            latest: "0.3.0".into(),
        });
        assert!(up_to_date.status.contains("0.3.0"));
        assert!(up_to_date.ready.is_none() && up_to_date.available.is_none());

        let available = update_outcome_view(&CheckOutcome::Available {
            version: "0.3.0-preview.2".into(),
            channel_switch: false,
        });
        assert!(available.status.contains("0.3.0-preview.2"));
        assert_eq!(available.available.as_deref(), Some("0.3.0-preview.2"));
        assert!(available.ready.is_none());
        assert!(!available.channel_switch);

        let ready = update_outcome_view(&CheckOutcome::Ready {
            version: "0.3.0".into(),
            channel_switch: false,
        });
        assert!(ready.status.contains("0.3.0"));
        assert_eq!(ready.ready.as_deref(), Some("0.3.0"));
        assert!(ready.available.is_none());
        assert!(!ready.channel_switch);

        let no_release = update_outcome_view(&CheckOutcome::NoRelease);
        assert_eq!(
            no_release.status,
            weir_text!(
                "当前通道暂无可用发布",
                "No release available on this channel yet"
            )
        );
        assert!(no_release.ready.is_none() && no_release.available.is_none());

        let failed = update_outcome_view(&CheckOutcome::Error(CheckError::new(
            CheckErrorKind::SignatureRejected,
            "http://secret.example/x",
        )));
        assert_eq!(
            failed.status,
            weir_text!(
                "检查失败（验签失败）",
                "Check failed (signature verification failed)"
            )
        );
        assert!(!failed.status.contains("secret.example"));
        assert!(failed.ready.is_none() && failed.available.is_none());

        for (kind, expected) in [
            (
                CheckErrorKind::NetworkTimeout,
                weir_text!("检查失败（网络超时）", "Check failed (network timeout)"),
            ),
            (
                CheckErrorKind::ProxyUnavailable,
                weir_text!("检查失败（代理未就绪）", "Check failed (proxy not ready)"),
            ),
            (
                CheckErrorKind::SourceRejected,
                weir_text!(
                    "检查失败（源校验失败）",
                    "Check failed (source verification failed)"
                ),
            ),
            (
                CheckErrorKind::SignatureRejected,
                weir_text!(
                    "检查失败（验签失败）",
                    "Check failed (signature verification failed)"
                ),
            ),
            (
                CheckErrorKind::Other,
                weir_text!("检查失败 · 请稍后重试", "Check failed · try again later"),
            ),
        ] {
            let view = update_outcome_view(&CheckOutcome::Error(CheckError::new(
                kind,
                "http://127.0.0.1:54212/secret-path?token=hidden",
            )));
            assert_eq!(view.status, expected);
            assert!(!view.status.contains("127.0.0.1"));
            assert!(!view.status.contains("token"));
            assert!(!kind.code().is_empty());
            assert!(
                kind.code()
                    .chars()
                    .all(|ch| ch.is_ascii_lowercase() || ch == '_')
            );
        }
    }

    #[test]
    fn mock_manual_check_returns_local_status_without_network() {
        let view = mock_update_outcome_view();
        assert_eq!(
            view.status,
            weir_text!("演示预览 · 未联网检查", "Demo preview · offline check")
        );
        assert!(view.ready.is_none() && view.available.is_none());
        assert!(!view.channel_switch);
        assert!(!view.status.contains("http"));
    }

    #[test]
    fn channel_switch_outcomes_are_marked_in_ui_copy() {
        let same_stable_available = update_outcome_view(&CheckOutcome::Available {
            version: "0.3.5".into(),
            channel_switch: false,
        });
        assert_eq!(
            same_stable_available.status,
            format!(
                weir_text!("发现正式版 v{}", "Stable v{} available"),
                "0.3.5"
            )
        );
        let switched_stable_available = update_outcome_view(&CheckOutcome::Available {
            version: "0.3.5".into(),
            channel_switch: true,
        });
        assert_eq!(
            switched_stable_available.status,
            format!(
                weir_text!(
                    "发现正式版 v{}（切换至正式版）",
                    "Stable v{} available (switch to Stable)"
                ),
                "0.3.5"
            )
        );

        let same_available = update_outcome_view(&CheckOutcome::Available {
            version: "0.3.5-dev-53".into(),
            channel_switch: false,
        });
        assert_eq!(
            same_available.status,
            format!(
                weir_text!("发现开发版 v{}", "Dev build v{} available"),
                "0.3.5-dev-53"
            )
        );
        assert!(!same_available.channel_switch);
        assert_eq!(same_available.available.as_deref(), Some("0.3.5-dev-53"));
        assert!(same_available.ready.is_none());

        let switched_available = update_outcome_view(&CheckOutcome::Available {
            version: "0.3.5-dev-53".into(),
            channel_switch: true,
        });
        assert_eq!(
            switched_available.status,
            format!(
                weir_text!(
                    "发现开发版 v{}（切换至开发版）",
                    "Dev build v{} available (switch to Dev)"
                ),
                "0.3.5-dev-53"
            )
        );
        assert!(switched_available.status.contains("0.3.5-dev-53"));
        assert!(switched_available.channel_switch);
        assert_eq!(
            switched_available.available.as_deref(),
            Some("0.3.5-dev-53")
        );
        assert!(switched_available.ready.is_none());
        assert_eq!(
            update_available_status("0.3.5-dev-53", false),
            same_available.status
        );
        assert_eq!(
            update_available_status("0.3.5-dev-53", true),
            switched_available.status
        );

        let same_stable_ready = update_outcome_view(&CheckOutcome::Ready {
            version: "0.3.5".into(),
            channel_switch: false,
        });
        assert_eq!(
            same_stable_ready.status,
            format!(
                weir_text!("正式版 v{} 已就绪", "Stable v{} is ready"),
                "0.3.5"
            )
        );
        let switched_stable_ready = update_outcome_view(&CheckOutcome::Ready {
            version: "0.3.5".into(),
            channel_switch: true,
        });
        assert_eq!(
            switched_stable_ready.status,
            format!(
                weir_text!(
                    "正式版 v{} 已就绪（切换至正式版）",
                    "Stable v{} is ready (switch to Stable)"
                ),
                "0.3.5"
            )
        );

        let same_ready = update_outcome_view(&CheckOutcome::Ready {
            version: "0.3.5-dev-53".into(),
            channel_switch: false,
        });
        assert_eq!(
            same_ready.status,
            format!(
                weir_text!("开发版 v{} 已就绪", "Dev build v{} is ready"),
                "0.3.5-dev-53"
            )
        );
        assert!(!same_ready.channel_switch);
        assert_eq!(same_ready.ready.as_deref(), Some("0.3.5-dev-53"));
        assert!(same_ready.available.is_none());

        let switched_ready = update_outcome_view(&CheckOutcome::Ready {
            version: "0.3.5-dev-53".into(),
            channel_switch: true,
        });
        assert_eq!(
            switched_ready.status,
            format!(
                weir_text!(
                    "开发版 v{} 已就绪（切换至开发版）",
                    "Dev build v{} is ready (switch to Dev)"
                ),
                "0.3.5-dev-53"
            )
        );
        assert!(switched_ready.status.contains("0.3.5-dev-53"));
        assert!(switched_ready.channel_switch);
        assert_eq!(switched_ready.ready.as_deref(), Some("0.3.5-dev-53"));
        assert!(switched_ready.available.is_none());
        assert_eq!(
            update_ready_status("0.3.5-dev-53", false),
            same_ready.status
        );
        assert_eq!(
            update_ready_status("0.3.5-dev-53", true),
            switched_ready.status
        );

        assert_eq!(
            update_downloading_status("0.3.5", Some(48)),
            format!(
                weir_text!("正在下载正式版 v{} · {}%", "Downloading Stable v{} · {}%"),
                "0.3.5", 48
            )
        );
        assert_eq!(
            update_downloading_status("0.3.5-dev-53", Some(48)),
            format!(
                weir_text!(
                    "正在下载开发版 v{} · {}%",
                    "Downloading Dev build v{} · {}%"
                ),
                "0.3.5-dev-53", 48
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

        for outcome in [
            CheckOutcome::Disabled,
            CheckOutcome::NotModified,
            CheckOutcome::UpToDate {
                latest: "0.3.1".into(),
            },
            CheckOutcome::Error(CheckError::new(CheckErrorKind::Other, "detail")),
        ] {
            assert!(!update_outcome_view(&outcome).channel_switch);
        }
    }

    #[test]
    fn non_update_outcomes_clear_stale_capsule_slots() {
        let mut ready = Some("0.4.0-preview.1".to_string());
        let mut available = Some("0.3.1".to_string());
        let seed_stale = |ready: &mut Option<String>, available: &mut Option<String>| {
            *ready = Some("0.4.0-preview.1".to_string());
            *available = Some("0.3.1".to_string());
        };

        for outcome in [
            CheckOutcome::Disabled,
            CheckOutcome::NotModified,
            CheckOutcome::UpToDate {
                latest: "0.3.1".into(),
            },
            CheckOutcome::Error(CheckError::new(
                CheckErrorKind::SignatureRejected,
                "bad sig",
            )),
        ] {
            seed_stale(&mut ready, &mut available);
            let view = update_outcome_view(&outcome);
            apply_outcome_view_to_slots(&mut ready, &mut available, &view);
            assert!(ready.is_none(), "stale ready must clear for {outcome:?}");
            assert!(
                available.is_none(),
                "stale available must clear for {outcome:?}"
            );
        }

        seed_stale(&mut ready, &mut available);
        let available_view = update_outcome_view(&CheckOutcome::Available {
            version: "0.3.2".into(),
            channel_switch: false,
        });
        apply_outcome_view_to_slots(&mut ready, &mut available, &available_view);
        assert!(ready.is_none());
        assert_eq!(available.as_deref(), Some("0.3.2"));

        seed_stale(&mut ready, &mut available);
        let ready_view = update_outcome_view(&CheckOutcome::Ready {
            version: "0.3.2".into(),
            channel_switch: true,
        });
        apply_outcome_view_to_slots(&mut ready, &mut available, &ready_view);
        assert_eq!(ready.as_deref(), Some("0.3.2"));
        assert!(available.is_none());
    }

    #[test]
    fn build_channel_and_explicit_prefs_resolve_to_matching_tracks() {
        for (channel, expected) in [
            ("stable", UpdateTrack::Stable),
            (" STABLE ", UpdateTrack::Stable),
            ("dev", UpdateTrack::Dev),
            ("preview", UpdateTrack::Dev),
            ("", UpdateTrack::Dev),
        ] {
            assert_eq!(
                current_track_for_build_channel(channel),
                expected,
                "build channel {channel:?} must resolve to {expected:?}"
            );
        }
        let stable = crate::prefs::StoredPrefs {
            update_mode: "notify".into(),
            update_channel: "stable".into(),
            update_channel_explicit: true,
            ..crate::prefs::StoredPrefs::default()
        };
        let dev = crate::prefs::StoredPrefs {
            update_mode: "notify".into(),
            update_channel: "dev".into(),
            update_channel_explicit: true,
            ..crate::prefs::StoredPrefs::default()
        };
        assert_eq!(resolve_effective_track(None, &stable), UpdateTrack::Stable);
        assert_eq!(resolve_effective_track(None, &dev), UpdateTrack::Dev);
        assert_eq!(
            resolve_effective_track(Some(UpdateTrack::Dev), &stable),
            UpdateTrack::Dev
        );
        let auto = crate::prefs::StoredPrefs {
            update_mode: "notify".into(),
            update_channel: "stable".into(),
            update_channel_explicit: false,
            ..crate::prefs::StoredPrefs::default()
        };
        assert_eq!(
            resolve_effective_track(None, &auto),
            current_track_for_build_channel(weir_contract::build_info::BUILD_CHANNEL)
        );
    }

    #[test]
    fn read_prefs_reads_channel_and_explicit_marker() {
        let dir = std::env::temp_dir().join(format!(
            "weir-update-prefs-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let prefs = read_prefs(&dir);
        assert_eq!(prefs.update_mode, "notify");
        assert_eq!(
            prefs.update_channel,
            crate::prefs::default_update_channel_for(weir_contract::build_info::BUILD_CHANNEL)
        );
        assert!(!prefs.update_channel_explicit);

        std::fs::write(
            dir.join("settings.json"),
            br#"{"update_mode":"auto","update_channel":"stable","update_track":"preview","update_channel_explicit":true}"#,
        )
        .unwrap();
        let prefs = read_prefs(&dir);
        assert_eq!(prefs.update_mode, "auto");
        assert_eq!(prefs.update_channel, "stable");
        assert!(prefs.update_channel_explicit);
        assert_eq!(resolve_effective_track(None, &prefs), UpdateTrack::Stable);

        std::fs::write(
            dir.join("settings.json"),
            br#"{"update_mode":"auto","update_channel":"preview","update_track":"nightly","update_channel_explicit":true}"#,
        )
        .unwrap();
        let prefs = read_prefs(&dir);
        assert_eq!(prefs.update_channel, "dev");
        assert!(prefs.update_channel_explicit);
        assert_eq!(resolve_effective_track(None, &prefs), UpdateTrack::Dev);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn env_overrides_are_optional_and_release_path_uses_persisted_mode() {
        let prefs = crate::prefs::StoredPrefs {
            update_mode: "off".into(),
            update_channel: "stable".into(),
            update_channel_explicit: true,
            ..crate::prefs::StoredPrefs::default()
        };
        assert_eq!(resolve_effective_mode(None, &prefs), UpdateMode::Off);
        assert_eq!(resolve_effective_track(None, &prefs), UpdateTrack::Stable);
        assert_eq!(
            resolve_effective_mode(Some(UpdateMode::Notify), &prefs),
            UpdateMode::Notify
        );
        assert_eq!(
            resolve_effective_track(Some(UpdateTrack::Dev), &prefs),
            UpdateTrack::Dev
        );
    }

    #[test]
    fn spawn_update_download_uses_the_selected_track() {
        let dir = temp_update_dir("download-track");
        std::fs::write(
            dir.join("settings.json"),
            br#"{"update_channel":"stable","update_channel_explicit":true}"#,
        )
        .unwrap();
        assert_eq!(
            resolve_effective_track(None, &read_prefs(&dir)),
            UpdateTrack::Stable
        );
        std::fs::write(
            dir.join("settings.json"),
            br#"{"update_channel":"dev","update_channel_explicit":true}"#,
        )
        .unwrap();
        assert_eq!(
            resolve_effective_track(None, &read_prefs(&dir)),
            UpdateTrack::Dev
        );
        let exe = dir.join("Weir.exe");
        let (stable_engine, requested_stable) = prepare_download_engine(
            fake_update_engine(&dir, &exe),
            "stable",
            UpdateTrack::Stable,
        );
        assert_eq!(stable_engine.current_track, Some(UpdateTrack::Stable));
        assert_eq!(requested_stable, UpdateTrack::Stable);
        let (dev_engine, requested_dev) =
            prepare_download_engine(fake_update_engine(&dir, &exe), "dev", UpdateTrack::Dev);
        assert_eq!(dev_engine.current_track, Some(UpdateTrack::Dev));
        assert_eq!(requested_dev, UpdateTrack::Dev);
        let (_, requested_mismatch) =
            prepare_download_engine(fake_update_engine(&dir, &exe), "dev", UpdateTrack::Stable);
        assert_eq!(
            requested_mismatch,
            UpdateTrack::Stable,
            "requested download track must not be replaced by the build channel"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn secs_override_parses_valid_values_and_falls_back_to_default() {
        assert_eq!(secs_from_override(Some("1"), 8), 1);
        assert_eq!(secs_from_override(Some(" 3600 "), 8), 3600);
        assert_eq!(secs_from_override(Some(""), 8), 8);
        assert_eq!(secs_from_override(Some("abc"), 8), 8);
        assert_eq!(secs_from_override(Some("-5"), 8), 8);
        assert_eq!(secs_from_override(None, 8), 8);
    }

    #[test]
    fn update_recheck_wake_interrupts_long_sleep() {
        let _guard = UPDATE_WAKE_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        use super::{request_update_recheck, update_wake_generation, wait_for_update_tick};
        use std::time::{Duration, Instant};

        let observed = update_wake_generation();
        let start = Instant::now();
        let next = wait_for_update_tick(observed, Duration::from_millis(30));
        assert_eq!(next, observed);
        assert!(start.elapsed() >= Duration::from_millis(20));

        let observed = update_wake_generation();
        let start = Instant::now();
        let waker = std::thread::spawn(|| {
            std::thread::sleep(Duration::from_millis(40));
            request_update_recheck();
        });
        let next = wait_for_update_tick(observed, Duration::from_secs(5));
        waker.join().expect("waker thread");
        assert_ne!(next, observed);
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "channel switch must wake the update loop promptly"
        );
    }

    #[test]
    fn proxy_port_prefers_listening_mixed_port_and_falls_back_direct_when_closed() {
        use super::{
            background_proxy_port, preferred_proxy_port, proxy_port_listening, read_proxy_port,
        };
        use std::net::TcpListener;
        let home = std::env::temp_dir().join(format!(
            "weir-update-proxy-port-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(home.join("run")).unwrap();
        assert_eq!(read_proxy_port(&home), None);
        assert_eq!(preferred_proxy_port(true, Some(0), &home), None);

        let dead_listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let dead_port = dead_listener.local_addr().unwrap().port();
        drop(dead_listener);
        let live_listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let live_port = live_listener.local_addr().unwrap().port();
        assert!(proxy_port_listening(live_port));
        assert!(!proxy_port_listening(dead_port));

        std::fs::write(
            home.join("run").join("runtime.json"),
            format!(r#"{{"mixed_port":{dead_port},"api_port":54213,"secret":"x"}}"#),
        )
        .unwrap();
        assert_eq!(read_proxy_port(&home), Some(dead_port));
        assert_eq!(preferred_proxy_port(false, Some(dead_port), &home), None);
        assert_eq!(background_proxy_port(&home), None);

        std::fs::write(
            home.join("run").join("runtime.json"),
            format!(r#"{{"mixed_port":{live_port},"api_port":54213,"secret":"x"}}"#),
        )
        .unwrap();
        assert_eq!(
            preferred_proxy_port(true, Some(live_port), &home),
            Some(live_port),
            "online core with a listening mixed port must win, regardless of takeover mode"
        );
        assert_eq!(
            preferred_proxy_port(true, None, &home),
            Some(live_port),
            "runtime port is used only while it is actually listening"
        );
        assert_eq!(background_proxy_port(&home), Some(live_port));

        let override_listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let override_port = override_listener.local_addr().unwrap().port();
        assert_ne!(override_port, live_port);
        std::fs::write(
            home.join("override.json"),
            format!(r#"{{"schema_version":1,"overrides":{{"mixed-port":{override_port}}}}}"#),
        )
        .unwrap();
        assert_eq!(
            read_proxy_port(&home),
            Some(override_port),
            "structured override must win over the base runtime port"
        );
        assert_eq!(
            preferred_proxy_port(true, Some(dead_port), &home),
            Some(override_port),
            "a closed live snapshot port falls back to the listening override port"
        );

        std::fs::write(
            home.join("override.json"),
            br#"{"schema_version":1,"overrides":{"mixed-port":80}}"#,
        )
        .unwrap();
        assert_eq!(read_proxy_port(&home), Some(live_port));
        std::fs::write(
            home.join("override.json"),
            format!(
                r#"{{"schema_version":1,"overrides":{{"mixed-port":{override_port},"unknown":1}}}}"#
            ),
        )
        .unwrap();
        assert_eq!(
            read_proxy_port(&home),
            Some(live_port),
            "malformed override must not redirect the proxy lookup"
        );
        drop(override_listener);
        let _ = std::fs::remove_dir_all(&home);
    }

    #[derive(Clone, Default)]
    struct SharedLogBuffer(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for SharedLogBuffer {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for SharedLogBuffer {
        type Writer = SharedLogBuffer;

        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    #[test]
    fn failure_logs_contain_only_desensitized_category_codes() {
        use super::log_update_failure;
        let buffer = SharedLogBuffer::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(buffer.clone())
            .with_ansi(false)
            .with_target(true)
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            log_update_failure(CheckErrorKind::ProxyUnavailable);
            log_update_failure(CheckErrorKind::SignatureRejected);
        });
        let text = String::from_utf8(
            buffer
                .0
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone(),
        )
        .expect("utf8 log buffer");
        assert!(
            text.contains("weir::updater"),
            "failure log must include the updater target"
        );
        assert!(
            text.contains("proxy_unavailable"),
            "failure log must include the proxy unavailable code"
        );
        assert!(
            text.contains("signature_rejected"),
            "failure log must include the signature rejected code"
        );
        assert!(
            text.contains("update check failed"),
            "failure log must include the stable failure message"
        );
        for (idx, forbidden) in ["http://", "127.0.0.1", "secret", "token"]
            .iter()
            .enumerate()
        {
            assert!(
                !text.contains(*forbidden),
                "desensitized log contains a forbidden marker at index {idx}"
            );
        }
    }

    #[test]
    fn update_lifecycle_log_writes_redacted_supervisor_trace() {
        use super::{log_update_lifecycle, update_failure_reason};
        let home = std::env::temp_dir().join(format!(
            "weir-update-log-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_dir_all(&home);
        log_update_lifecycle(
            &home,
            "update manifest fetch authorization: Bearer topsecret url=https://sub.example.test/manifest?token=leakme",
        );
        let exported = home.join("logs").join("supervisor.log");
        let text = std::fs::read_to_string(&exported).expect("read supervisor update log");
        assert!(text.contains("[updater]"));
        assert!(text.contains("update manifest fetch"));
        for needle in [
            "Bearer topsecret",
            "topsecret",
            "leakme",
            "sub.example.test",
            "token=leakme",
        ] {
            assert!(!text.contains(needle), "leaked {needle}: {text}");
        }
        let reason = update_failure_reason(
            CheckErrorKind::SourceRejected,
            "package download returned HTTP 500",
        );
        assert!(reason.contains("HTTP 500"));
        let sensitive = update_failure_reason(
            CheckErrorKind::SourceRejected,
            "fetch https://sub.example.test/pkg?token=secret123 failed",
        );
        assert!(
            !sensitive.contains("secret123") && !sensitive.contains("sub.example.test"),
            "failure reason must be redacted: {sensitive}"
        );
        let _ = std::fs::remove_dir_all(&home);
    }
}
