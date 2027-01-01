use std::borrow::Cow;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value, json};
use weir_contract::{ConfigIssueSnapshot, PROTECTED_FIELDS, RuntimePaths, weir_text};

use crate::app_whitelist;
use crate::mihomo_api;
use crate::override_doc;

mod overlay;
mod reload;
mod render;

use self::overlay::*;
use self::reload::*;
use self::render::*;

/// Wall-clock timeout for `mihomo -t`.
const PREFLIGHT_TIMEOUT: Duration = Duration::from_secs(20);
/// Per-process monotonic sequence combined with the clock so concurrent
/// preflights never share temporary config/log paths.
static TEMP_NONCE_SEQUENCE: AtomicU64 = AtomicU64::new(1);

fn next_temp_nonce() -> String {
    let sequence = TEMP_NONCE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos() as u64)
        .unwrap_or(0);
    let mixed = nanos.rotate_left(17) ^ sequence.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    format!("{sequence:08x}{mixed:016x}")
}

fn preflight_temp_files(paths: &RuntimePaths) -> (PathBuf, PathBuf) {
    let pid = std::process::id();
    let nonce = next_temp_nonce();
    (
        paths.tmp.join(format!("preflight-{pid}-{nonce}.json")),
        paths.tmp.join(format!("preflight-{pid}-{nonce}.log")),
    )
}

/// Removes the per-run preflight config and log on every return path.
struct PreflightTempGuard {
    config: PathBuf,
    log: PathBuf,
}

impl PreflightTempGuard {
    fn new(paths: &RuntimePaths) -> Self {
        let (config, log) = preflight_temp_files(paths);
        Self { config, log }
    }
}

impl Drop for PreflightTempGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.config);
        let _ = fs::remove_file(&self.log);
    }
}

/// jsDelivr mirror of MetaCubeX/meta-rules-dat@release. Overridable via
/// `geox-url` in profile.yaml or override.json.
const GEODATA_MIRROR_BASE: &str =
    "https://testingcf.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@release";
/// Geodata file names mihomo caches in its -d directory.
const GEODATA_FILES: &[&str] = &[
    "GeoSite.dat",
    "GeoIP.dat",
    "Country.mmdb",
    "geoip.metadb",
    "ASN.mmdb",
    "GeoLite2-ASN.mmdb",
];
/// Default geodata decoder: standard keeps the datasets resident for lower
/// lookup latency; explicit `geodata-loader` values (including
/// `memconservative`) always win.
const DEFAULT_GEODATA_LOADER: &str = "standard";
/// Default TUN stack: TCP uses the OS kernel stack, UDP goes through gVisor.
/// Lower overhead and memory than routing every flow through the user-space
/// stack, while keeping UDP semantics intact. Explicit `tun.stack` wins.
const DEFAULT_TUN_STACK: &str = "mixed";
/// Neutral fallback resolvers used only when neither profile nor override
/// supplies `default-nameserver`/`nameserver`. Overridable with the
/// comma-separated `WEIR_DEFAULT_NAMESERVER` environment variable.
pub const NEUTRAL_NAMESERVERS: &[&str] = &["1.1.1.1", "8.8.8.8"];
/// Tailscale CGNAT range kept outside the TUN default route to avoid routing
/// conflicts when Tailscale is running simultaneously.
pub const TAILSCALE_CGNAT_EXCLUDE: &str = "100.64.0.0/10";
/// Lean, neutral fake-ip filter baseline (LAN, Windows NCSI, NTP, captive
/// portal probes and Tailscale MagicDNS). Only injected under TUN when the
/// merged profile/override does not explicitly define `dns.fake-ip-filter`.
pub const DEFAULT_FAKE_IP_FILTER: &[&str] = &[
    "*.lan",
    "*.local",
    "*.localhost",
    "dns.msftncsi.com",
    "www.msftncsi.com",
    "www.msftconnecttest.com",
    "*.msftconnecttest.com",
    "time.*.com",
    "time.*.gov",
    "time.*.edu",
    "time.*.apple.com",
    "time.nist.gov",
    "pool.ntp.org",
    "ntp.*.com",
    "captive.apple.com",
    "connectivitycheck.gstatic.com",
    "connectivitycheck.android.com",
    "clients3.google.com",
    "detectportal.firefox.com",
    "cp.cloudflare.com",
    "*.ts.net",
    "*.tailscale.com",
    "*.tailscale.io",
];

#[derive(Clone, Debug)]
pub struct PipelineConfig {
    pub mixed_port: u16,
    pub api_port: u16,
    pub secret: String,
    pub mode: String,
    /// mihomo `log-level` taken from `settings.json` (`log_level`), default warning.
    pub log_level: String,
    pub core_running: bool,
    pub tun_enabled: bool,
    /// When true, `overrides.mixed-port` cannot override `mixed_port`; the
    /// supervisor has already selected the stable/fallback listener port.
    pub lock_mixed_port: bool,
}

#[derive(Clone, Debug)]
pub struct PipelineResult {
    pub issue: Option<ConfigIssueSnapshot>,
    pub duration_ms: u32,
    pub hot_reloaded: bool,
    /// `overrides.mixed-port` from the validated override document that was
    /// applied with this pipeline run, when one was parsed.
    pub mixed_port: Option<u16>,
    /// Non-fatal warning from the live reload path (for example a failed mode
    /// patch after a successful config reload); retried by the next sync.
    pub config_warning: Option<String>,
}

/// A preflighted composition plus the validated override's effective port.
#[derive(Clone, Debug)]
pub struct PreparedConfig {
    pub text: String,
    pub mixed_port: Option<u16>,
}

pub fn minimal_base_config(cfg: &PipelineConfig) -> Vec<u8> {
    let mut base = Map::new();
    apply_base_defaults(&mut base, cfg);
    serde_json::to_vec_pretty(&Value::Object(base)).unwrap_or_default()
}

pub fn ensure_default_override(paths: &RuntimePaths) -> std::io::Result<()> {
    if !paths.override_json.exists() && !paths.override_yaml.exists() {
        weir_contract::write_bytes_atomic(&paths.override_json, b"{\n}\n")?;
    }
    Ok(())
}

pub fn run_pipeline(
    paths: &RuntimePaths,
    slot_bin: &Path,
    override_path: &Path,
    cfg: &PipelineConfig,
) -> PipelineResult {
    let started = Instant::now();
    let mut result = run_pipeline_inner(paths, slot_bin, override_path, cfg);
    result.duration_ms = started.elapsed().as_millis() as u32;
    result
}

/// Runs the live pipeline using already-read override/profile bodies so the
/// caller does not read the same files a second time just to hash or prepare.
pub(crate) fn run_pipeline_preloaded(
    paths: &RuntimePaths,
    slot_bin: &Path,
    override_path: &Path,
    override_raw: Option<&str>,
    profile_preloaded: Option<&str>,
    cfg: &PipelineConfig,
) -> PipelineResult {
    let started = Instant::now();
    let mut result = run_pipeline_inner_preloaded(
        paths,
        slot_bin,
        override_path,
        override_raw,
        profile_preloaded,
        cfg,
    );
    result.duration_ms = started.elapsed().as_millis() as u32;
    result
}

/// Runs composition and `mihomo -t` preflight without touching live files.
pub fn prepare_active_text(
    paths: &RuntimePaths,
    slot_bin: &Path,
    override_path: &Path,
    cfg: &PipelineConfig,
) -> Result<String, ConfigIssueSnapshot> {
    prepare_active_config(paths, slot_bin, override_path, cfg).map(|prepared| prepared.text)
}

/// Same as [`prepare_active_text`], retaining the validated override fields
/// the supervisor caches after a successful reload.
pub fn prepare_active_config(
    paths: &RuntimePaths,
    slot_bin: &Path,
    override_path: &Path,
    cfg: &PipelineConfig,
) -> Result<PreparedConfig, ConfigIssueSnapshot> {
    let (file_name, is_yaml) = override_file_format(override_path);
    compose_and_preflight(
        paths,
        slot_bin,
        override_path,
        None,
        None,
        None,
        &file_name,
        is_yaml,
        cfg,
    )
}

pub(crate) fn prepare_active_config_preloaded(
    paths: &RuntimePaths,
    slot_bin: &Path,
    override_path: &Path,
    override_raw: Option<&str>,
    profile_preloaded: Option<&str>,
    cfg: &PipelineConfig,
) -> Result<PreparedConfig, ConfigIssueSnapshot> {
    let (file_name, is_yaml) = override_file_format(override_path);
    compose_and_preflight(
        paths,
        slot_bin,
        override_path,
        override_raw,
        None,
        profile_preloaded,
        &file_name,
        is_yaml,
        cfg,
    )
}

/// Runs composition and `mihomo -t` preflight for a candidate profile body.
pub fn prepare_profile_text_result(
    paths: &RuntimePaths,
    slot_bin: &Path,
    profile_raw: &str,
    cfg: &PipelineConfig,
) -> Result<PreparedConfig, ConfigIssueSnapshot> {
    let override_path = paths.active_override();
    let (file_name, is_yaml) = override_file_format(&override_path);
    compose_and_preflight(
        paths,
        slot_bin,
        &override_path,
        None,
        Some(profile_raw),
        None,
        &file_name,
        is_yaml,
        cfg,
    )
}

/// Applies an already-preflighted composed config: atomic effective-config
/// write, optional hot reload, and last-good update.
pub fn commit_composed_config(
    paths: &RuntimePaths,
    composed_text: &str,
    cfg: &PipelineConfig,
) -> PipelineResult {
    let (file_name, _) = override_file_format(&paths.active_override());
    commit_composed_named(paths, composed_text, cfg, &file_name)
}

#[derive(Clone, Debug)]
pub struct PreflightReport {
    pub valid: bool,
    pub issue: Option<ConfigIssueSnapshot>,
    pub duration_ms: u32,
    /// Composed config text when the preflight passed (used for rule-target
    /// warnings and diagnostics; never written by the preflight itself).
    pub composed: Option<String>,
}

/// Read-only preflight for a candidate override document. Never writes
/// `run/config.json`, never touches the live core, and never mutates the
/// managed override file. Used by `config validate` and `config patch --dry-run`.
pub fn preflight_override_text(
    paths: &RuntimePaths,
    slot_bin: &Path,
    override_raw: &str,
    file_name: &str,
    is_yaml: bool,
    cfg: &PipelineConfig,
) -> PreflightReport {
    let started = Instant::now();
    let result = compose_and_preflight(
        paths,
        slot_bin,
        &paths.override_json,
        Some(override_raw),
        None,
        None,
        file_name,
        is_yaml,
        cfg,
    )
    .map(|prepared| prepared.text);
    finish_preflight(result, started)
}

fn finish_preflight(
    result: Result<String, ConfigIssueSnapshot>,
    started: Instant,
) -> PreflightReport {
    let (valid, issue, composed) = match result {
        Ok(text) => (true, None, Some(text)),
        Err(issue) => (false, Some(issue), None),
    };
    PreflightReport {
        valid,
        issue,
        duration_ms: started.elapsed().as_millis().max(1) as u32,
        composed,
    }
}

pub fn preflight_active(
    paths: &RuntimePaths,
    slot_bin: &Path,
    cfg: &PipelineConfig,
) -> PreflightReport {
    let override_path = paths.active_override();
    let file_name = override_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("override.json")
        .to_string();
    let is_yaml = override_path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("yaml") || e.eq_ignore_ascii_case("yml"))
        .unwrap_or(false);
    let started = Instant::now();
    let result = compose_and_preflight(
        paths,
        slot_bin,
        &override_path,
        None,
        None,
        None,
        &file_name,
        is_yaml,
        cfg,
    )
    .map(|prepared| prepared.text);
    finish_preflight(result, started)
}

/// Sandbox preflight for a candidate subscription/profile document without
/// touching the installed `profile.yaml` or the live core.
pub fn preflight_profile_text(
    paths: &RuntimePaths,
    slot_bin: &Path,
    profile_raw: &str,
    cfg: &PipelineConfig,
) -> PreflightReport {
    let override_path = paths.active_override();
    let file_name = override_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("override.json")
        .to_string();
    let is_yaml = override_path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("yaml") || e.eq_ignore_ascii_case("yml"))
        .unwrap_or(false);
    let started = Instant::now();
    let result = compose_and_preflight(
        paths,
        slot_bin,
        &override_path,
        None,
        Some(profile_raw),
        None,
        &file_name,
        is_yaml,
        cfg,
    )
    .map(|prepared| prepared.text);
    finish_preflight(result, started)
}

#[allow(clippy::too_many_arguments)]
fn compose_and_preflight(
    paths: &RuntimePaths,
    slot_bin: &Path,
    override_path: &Path,
    override_raw: Option<&str>,
    profile_override: Option<&str>,
    profile_preloaded: Option<&str>,
    file_name: &str,
    is_yaml: bool,
    cfg: &PipelineConfig,
) -> Result<PreparedConfig, ConfigIssueSnapshot> {
    let owned_raw;
    let raw = match override_raw {
        Some(raw) => raw,
        None => {
            owned_raw = match fs::read_to_string(override_path) {
                Ok(raw) => raw,
                Err(err) => {
                    return Err(issue(
                        file_name,
                        1,
                        1,
                        format!("cannot read override: {err}"),
                        err.to_string(),
                    ));
                }
            };
            owned_raw.as_str()
        }
    };

    let parsed = parse_override_named(raw, is_yaml, file_name)?;
    if !parsed.is_object() {
        return Err(issue(
            file_name,
            1,
            1,
            "top-level override must be an object".to_string(),
            "Contract v1 override is a JSON/YAML object of allowed top-level keys.".to_string(),
        ));
    }
    let doc = override_doc::validate_document(&parsed).map_err(|err| {
        let locate = err.field.as_deref().unwrap_or("schema_version");
        let (line, column) = locate_key(raw, locate, is_yaml);
        issue(
            file_name,
            line,
            column,
            err.summary.clone(),
            format!("{} [{}]", err.detail, err.code),
        )
    })?;

    // Optional external profile.yaml (user nodes / subscription export). Its
    // protected fields are stripped rather than rejected because real clients
    // ship them by default; Weir always re-locks them after composition.
    let mut profile_root: Option<Map<String, Value>> = None;
    let mut profile_name = String::new();
    let mut profile_raw: Cow<'_, str> = Cow::Borrowed("");
    let mut profile_yaml = false;
    if let Some(candidate) = profile_override {
        profile_name = "subscription-candidate.yaml".to_string();
        profile_yaml = true;
        profile_raw = Cow::Borrowed(candidate);
    } else if let Some(profile_path) = paths.active_profile() {
        profile_name = profile_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("profile.yaml")
            .to_string();
        profile_yaml = profile_path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.eq_ignore_ascii_case("yaml") || e.eq_ignore_ascii_case("yml"))
            .unwrap_or(true);
        profile_raw = match profile_preloaded {
            Some(preloaded) => Cow::Borrowed(preloaded),
            None => match fs::read_to_string(&profile_path) {
                Ok(raw) => Cow::Owned(raw),
                Err(err) => {
                    return Err(issue(
                        &profile_name,
                        1,
                        1,
                        format!("cannot read profile: {err}"),
                        err.to_string(),
                    ));
                }
            },
        };
    }
    if !profile_name.is_empty() {
        match parse_override_named(&profile_raw, profile_yaml, &profile_name) {
            Ok(Value::Object(map)) => profile_root = Some(map),
            Ok(_) => {
                return Err(issue(
                    &profile_name,
                    1,
                    1,
                    "profile must be a YAML/JSON object".to_string(),
                    if profile_override.is_some() {
                        "The subscription must be a YAML object with proxies."
                    } else {
                        "profile.yaml is the user-owned proxy/profile document."
                    }
                    .to_string(),
                ));
            }
            Err(issue) => return Err(issue),
        }
    }

    if let Some(root) = profile_root.as_ref()
        && let Err((section, detail)) = crate::subscription::validate_provider_sections_json(root)
    {
        let (line, column) = locate_key(&profile_raw, section, profile_yaml);
        return Err(issue(
            &profile_name,
            line,
            column,
            format!("unsafe provider configuration: {detail}"),
            "Provider entries in profile.yaml must use type: http with a public http(s) URL; local, private and reserved hosts are rejected.".to_string(),
        ));
    }

    let whitelist = app_whitelist::load_for(paths);
    let composed = match compose_config(profile_root.as_ref(), &doc, &whitelist, cfg) {
        Ok(map) => map,
        Err(detail) => {
            let (line, column) = locate_key(raw, "overrides", is_yaml);
            return Err(issue(
                file_name,
                line,
                column,
                format!("controlled override rejected: {detail}"),
                "Controlled overrides may tune listener ports and allow-lan but never the control API."
                    .to_string(),
            ));
        }
    };
    // Safe relative provider cache paths resolve below the core `-d` sandbox;
    // create their parent directories for preflight and runtime data dirs.
    ensure_provider_dirs(
        &[paths.preflight_data.as_path(), paths.run.as_path()],
        &composed,
    );
    let composed_text = match serde_json::to_string_pretty(&Value::Object(composed)) {
        Ok(text) => text,
        Err(err) => {
            return Err(issue(
                file_name,
                1,
                1,
                "cannot serialize composed config".to_string(),
                err.to_string(),
            ));
        }
    };

    let _ = fs::create_dir_all(&paths.tmp);
    let temp_files = PreflightTempGuard::new(paths);
    let temp_path = &temp_files.config;
    if let Err(err) = fs::write(temp_path, composed_text.as_bytes()) {
        return Err(issue(
            file_name,
            1,
            1,
            "cannot write preflight config".to_string(),
            err.to_string(),
        ));
    }
    let _ = crate::tun::protect_private_file(temp_path);
    if !slot_bin.exists() {
        let core_source = slot_bin
            .file_name()
            .and_then(|name| name.to_str())
            .filter(|name| !name.is_empty())
            .unwrap_or("mihomo.exe");
        return Err(issue(
            core_source,
            1,
            1,
            "core binary missing for preflight".to_string(),
            format!("expected {}", slot_bin.display()),
        ));
    }

    let log_path = &temp_files.log;
    let _ = fs::remove_file(log_path);
    let run_result: Result<(bool, String), std::io::Error> = (|| {
        let log_file = fs::File::create(log_path)?;
        let mut cmd = Command::new(slot_bin);
        cmd.arg("-t")
            .arg("-f")
            .arg(temp_path)
            .arg("-d")
            .arg(&paths.preflight_data)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::from(log_file.try_clone()?))
            .stderr(std::process::Stdio::from(log_file));
        #[cfg(target_os = "windows")]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000);
        }
        let mut child = cmd.spawn()?;
        let deadline = Instant::now() + PREFLIGHT_TIMEOUT;
        let (exit_success, timed_out) = loop {
            if let Some(status) = child.try_wait()? {
                break (status.success(), false);
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                break (false, true);
            }
            std::thread::sleep(Duration::from_millis(100));
        };
        let combined = fs::read_to_string(log_path).unwrap_or_default();
        let _ = fs::remove_file(log_path);
        if timed_out {
            return Ok((
                false,
                format!(
                    "PREFLIGHT_TIMEOUT: mihomo -t exceeded {}s",
                    PREFLIGHT_TIMEOUT.as_secs()
                ),
            ));
        }
        Ok((exit_success, combined))
    })();
    let (success, combined) = match run_result {
        Ok(result) => result,
        Err(err) => {
            return Err(issue(
                file_name,
                1,
                1,
                "mihomo -t could not start".to_string(),
                err.to_string(),
            ));
        }
    };
    if !success {
        if combined.starts_with("PREFLIGHT_TIMEOUT:") {
            let seconds = PREFLIGHT_TIMEOUT.as_secs();
            return Err(issue(
                file_name,
                1,
                1,
                format!("mihomo -t timed out after {seconds}s"),
                weir_text!(
                    "配置校验超时：通常是首次下载 GeoSite/GeoIP 被网络阻塞。Weir 已默认使用 jsDelivr 镜像；若仍失败，可在 override.json 的 geox-url 中指定可访问的镜像后重试。",
                    "Config validation timed out: usually the first GeoSite/GeoIP download is blocked by the network. Weir uses the jsDelivr mirror by default; if it still fails, set a reachable mirror in override.json under geox-url and retry."
                )
                .to_string(),
            ));
        }
        let mapped = if profile_root.is_some() {
            map_preflight_issue_with_profile(
                &combined,
                &composed_text,
                raw,
                file_name,
                is_yaml,
                &profile_raw,
                &profile_name,
                profile_yaml,
            )
        } else {
            map_preflight_issue(&combined, &composed_text, raw, file_name, is_yaml)
        };
        return Err(mapped);
    }
    share_preflight_geodata(paths);
    Ok(PreparedConfig {
        text: composed_text,
        mixed_port: if cfg.lock_mixed_port {
            Some(cfg.mixed_port)
        } else {
            doc.overrides.mixed_port
        },
    })
}

/// Neutral resolver fallback; `WEIR_DEFAULT_NAMESERVER` may provide a
/// comma-separated list of IP/host tokens.
pub fn neutral_nameservers() -> Vec<String> {
    let parsed: Vec<String> = std::env::var("WEIR_DEFAULT_NAMESERVER")
        .ok()
        .map(|value| {
            value
                .split(',')
                .map(str::trim)
                .filter(|item| {
                    !item.is_empty()
                        && item.len() <= 64
                        && item
                            .chars()
                            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | ':' | '-'))
                })
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    if parsed.is_empty() {
        NEUTRAL_NAMESERVERS.iter().map(|s| s.to_string()).collect()
    } else {
        parsed
    }
}

fn failed(issue: ConfigIssueSnapshot) -> PipelineResult {
    PipelineResult {
        issue: Some(issue),
        duration_ms: 0,
        hot_reloaded: false,
        mixed_port: None,
        config_warning: None,
    }
}

fn issue(
    file: &str,
    line: u32,
    column: u32,
    summary: String,
    detail: String,
) -> ConfigIssueSnapshot {
    ConfigIssueSnapshot {
        file: file.to_string(),
        line,
        column,
        summary,
        detail,
    }
}

/// Pure composition step shared by live pipeline runs and unit tests:
/// base defaults, subscription profile (protected fields stripped), override
/// legacy keys, three-slot rules, controlled DNS/TUN overrides, whitelist
/// policy, geodata/TUN defaults and the final locked control-plane fields.
pub(crate) fn compose_config(
    profile_root: Option<&Map<String, Value>>,
    doc: &override_doc::OverrideDocument,
    whitelist: &app_whitelist::AppWhitelistConfig,
    cfg: &PipelineConfig,
) -> Result<Map<String, Value>, String> {
    let mut composed = Map::new();
    apply_base_defaults(&mut composed, cfg);
    if let Some(profile) = profile_root {
        if let Err((_, detail)) = crate::subscription::validate_provider_sections_json(profile) {
            return Err(format!("unsafe provider URL: {detail}"));
        }
        for (key, value) in profile {
            if is_external_protected_field(key) {
                continue;
            }
            composed.insert(key.clone(), value.clone());
        }
        // Profile DNS is external input: never let `dns.listen` survive.
        strip_dns_listen(&mut composed);
    }
    // Keep the RTT measurement default even when a subscription embeds a
    // conflicting flag; explicit user override fields below still win.
    composed.insert("unified-delay".into(), json!(true));
    for (key, value) in &doc.legacy {
        if matches!(key.as_str(), "rule-providers" | "proxy-providers") {
            crate::subscription::validate_provider_section_json(key, value)
                .map_err(|detail| format!("unsafe provider URL: {detail}"))?;
        }
        composed.insert(key.clone(), value.clone());
    }
    // Legacy DNS is external input too; structured overlays are merged below
    // and stripped the same way. Provider cache paths are normalized to safe
    // relative paths (unsafe paths removed, provider kept).
    strip_dns_listen(&mut composed);
    crate::subscription::sanitize_composed_provider_paths(&mut composed);
    // Rules: a legacy flat array replaces the subscription rules; structured
    // slots compose as prepend + (upstream minus exact-match disable) + append.
    if doc.rule_slots.is_some() {
        let upstream: Vec<String> = composed
            .get("rules")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let effective = override_doc::effective_rules(&upstream, doc);
        composed.insert(
            "rules".into(),
            json!(
                effective
                    .entries
                    .into_iter()
                    .map(|entry| entry.rule)
                    .collect::<Vec<_>>()
            ),
        );
    } else if let Some(legacy_rules) = &doc.legacy_rules {
        composed.insert("rules".into(), json!(legacy_rules));
    }
    // Structured controlled DNS/TUN overlays are merged on top of the
    // subscription and legacy override objects.
    override_doc::merge_dns_into_composed(&mut composed, doc);
    override_doc::merge_tun_into_composed(&mut composed, doc);
    strip_dns_listen(&mut composed);
    let override_root = override_doc::effective_override_root(doc);
    // Whitelist policy owns routing only while explicitly enabled with at
    // least one application in TUN rule mode; otherwise existing
    // profile/override rules remain byte-for-byte untouched.
    let _ = app_whitelist::apply_to_composed(&mut composed, whitelist, cfg.tun_enabled, &cfg.mode);
    apply_geodata_defaults(&mut composed, &override_root, profile_root);
    apply_tun_linkage(&mut composed, &override_root, profile_root, cfg.tun_enabled);
    // Metadata rows from an airport never become the default selector target.
    sink_informational_entries(&mut composed);
    // Locked fields are written as a structural guarantee: no override can
    // ever win over the controller, secret, mode or log level.
    apply_locked_fields(&mut composed, cfg);
    // Controlled listener/allow-lan overrides apply only after the locked
    // fields and still reject control-API port collisions.
    override_doc::apply_controlled_network_fields(
        &mut composed,
        doc,
        cfg.mixed_port,
        cfg.api_port,
    )?;
    if cfg.lock_mixed_port {
        composed.insert("mixed-port".into(), json!(cfg.mixed_port));
    }
    Ok(composed)
}

#[cfg(test)]
mod tests;
