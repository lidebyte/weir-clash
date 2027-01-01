use super::render::*;
use super::*;

/// Classification of a hot reload rejection used for the localized summary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ReloadFailureCategory {
    Timeout,
    PortInUse,
    ProviderDownload,
    InvalidConfig,
    ApiUnreachable,
    HttpStatus(u16),
}

pub(super) fn indicates_port_in_use(lower: &str) -> bool {
    [
        "address already in use",
        "only one usage of each socket address",
        "port is in use",
        "ports are in use",
        "failed to bind",
        "cannot assign requested address",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
        || (lower.contains("listen tcp") && lower.contains("bind"))
}

pub(super) fn indicates_provider_failure(lower: &str) -> bool {
    let provider_topic = [
        "rule-provider",
        "proxy-provider",
        "rule provider",
        "proxy provider",
        "provider",
        "ruleset",
    ]
    .iter()
    .any(|needle| lower.contains(needle));
    if !provider_topic {
        return false;
    }
    [
        "fetch",
        "download",
        "pull error",
        "dial tcp",
        "connection refused",
        "connectex",
        "timeout",
        "timed out",
        "deadline exceeded",
        "eof",
        "status code",
        "http 500",
        "failed",
        "error",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

pub(super) fn indicates_invalid_config(lower: &str) -> bool {
    [
        "invalid",
        "unsupport",
        "unknown field",
        "cannot unmarshal",
        "yaml:",
        "json:",
        "did not find expected",
        "parse",
        "syntax",
        "field",
        "proxy 0:",
        "missing",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

pub(super) fn classify_hot_reload_failure(err: &str) -> ReloadFailureCategory {
    let kind = mihomo_api::classify_reload_error(err);
    let lower = err.to_ascii_lowercase();
    if matches!(kind, mihomo_api::ReloadErrorKind::Timeout) {
        return ReloadFailureCategory::Timeout;
    }
    if matches!(kind, mihomo_api::ReloadErrorKind::Connect) {
        return ReloadFailureCategory::ApiUnreachable;
    }
    if indicates_port_in_use(&lower) {
        return ReloadFailureCategory::PortInUse;
    }
    if indicates_provider_failure(&lower) {
        return ReloadFailureCategory::ProviderDownload;
    }
    if lower.contains("timeout")
        || lower.contains("timed out")
        || lower.contains("deadline exceeded")
    {
        return ReloadFailureCategory::Timeout;
    }
    if indicates_invalid_config(&lower) {
        return ReloadFailureCategory::InvalidConfig;
    }
    match kind {
        mihomo_api::ReloadErrorKind::Http(status) if status > 0 => {
            ReloadFailureCategory::HttpStatus(status)
        }
        mihomo_api::ReloadErrorKind::Transport
        | mihomo_api::ReloadErrorKind::Protocol
        | mihomo_api::ReloadErrorKind::Http(_) => ReloadFailureCategory::ApiUnreachable,
        mihomo_api::ReloadErrorKind::Timeout => ReloadFailureCategory::Timeout,
        mihomo_api::ReloadErrorKind::Connect => ReloadFailureCategory::ApiUnreachable,
    }
}

pub(super) fn hot_reload_failure_summary(category: ReloadFailureCategory, snippet: &str) -> String {
    let base = match category {
        ReloadFailureCategory::Timeout => weir_text!(
            "热载失败：内核重载超时（20 秒）",
            "Hot reload failed: core reload timed out after 20s"
        )
        .to_string(),
        ReloadFailureCategory::PortInUse => weir_text!(
            "热载失败：端口已被占用，内核无法监听",
            "Hot reload failed: a listener port is already in use"
        )
        .to_string(),
        ReloadFailureCategory::ProviderDownload => weir_text!(
            "热载失败：规则或代理提供者下载失败或超时",
            "Hot reload failed: rule/proxy provider download failed or timed out"
        )
        .to_string(),
        ReloadFailureCategory::InvalidConfig => weir_text!(
            "热载失败：配置或字段无效，内核拒绝加载",
            "Hot reload failed: invalid config or field rejected by the core"
        )
        .to_string(),
        ReloadFailureCategory::ApiUnreachable => weir_text!(
            "热载失败：无法连接内核控制 API",
            "Hot reload failed: cannot reach the core control API"
        )
        .to_string(),
        ReloadFailureCategory::HttpStatus(status) => format!(
            weir_text!(
                "热载失败：内核返回 HTTP {status}",
                "Hot reload failed: core returned HTTP {status}"
            ),
            status = status
        ),
    };
    if snippet.is_empty() {
        base
    } else {
        format!("{base} · {}", truncate(snippet, 180))
    }
}

pub(super) fn hot_reload_snippet(err: &str) -> String {
    let without_http = err
        .split_once("HTTP ")
        .and_then(|(_, rest)| rest.split_once(": ").map(|(_, tail)| tail))
        .unwrap_or(err);
    let raw = without_http
        .strip_prefix("PUT /configs -> ")
        .unwrap_or(without_http);
    let redacted = weir_diagnostics::redact_text(raw);
    truncate(&collapse_whitespace(&redacted), 180)
}

pub(super) fn sanitize_hot_reload_detail(err: &str, secret: &str) -> String {
    let mut text = weir_diagnostics::redact_text(err);
    let secret = secret.trim();
    if secret.len() >= 8 {
        text = text.replace(secret, "[secret-redacted]");
    }
    let collapsed = collapse_whitespace(&text);
    if collapsed.is_empty() {
        "hot reload rejected by core API".to_string()
    } else {
        truncate(&collapsed, 900)
    }
}

/// File attributed when a hot reload fails: the active profile when one
/// exists (the composed config is driven by it), otherwise the composed
/// runtime config. The override file is never blamed for a core rejection.
pub(super) fn hot_reload_attribution(paths: &RuntimePaths) -> String {
    paths
        .active_profile()
        .and_then(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .map(str::to_string)
        })
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| "config.json".to_string())
}

pub(super) fn log_config_warning(paths: &RuntimePaths, message: &str) {
    let line = weir_diagnostics::redact_text(&format!("[config] {message}\n"));
    let _ =
        weir_diagnostics::append_rotating(&paths.supervisor_log, line.as_bytes(), 1024 * 1024, 3);
}

pub(super) fn commit_composed_named(
    paths: &RuntimePaths,
    composed_text: &str,
    cfg: &PipelineConfig,
    file_name: &str,
) -> PipelineResult {
    let previous = fs::read(&paths.effective_config).ok();
    if let Err(err) = weir_contract::write_bytes_atomic_with(
        &paths.effective_config,
        composed_text.as_bytes(),
        |staged| {
            let _ = crate::tun::protect_private_file(staged);
        },
    ) {
        return failed(issue(
            file_name,
            1,
            1,
            "atomic config replace failed".to_string(),
            err.to_string(),
        ));
    }
    let _ = crate::tun::protect_private_file(&paths.effective_config);

    let mut hot_reloaded = false;
    let mut config_warning: Option<String> = None;
    if cfg.core_running {
        let effective = paths.effective_config.to_string_lossy().to_string();
        match mihomo_api::put_configs(cfg.api_port, &cfg.secret, &effective) {
            Ok(_) => {
                hot_reloaded = true;
                if let Err(err) = mihomo_api::patch_configs(
                    cfg.api_port,
                    &cfg.secret,
                    &json!({ "mode": cfg.mode }),
                ) {
                    let detail = sanitize_hot_reload_detail(&err, &cfg.secret);
                    let warning = format!("hot reload mode sync failed: {detail}");
                    log_config_warning(paths, &warning);
                    config_warning = Some(warning);
                }
            }
            Err(err) => {
                // Restore the previous healthy effective file byte-for-byte;
                // the running core was never asked to drop its old config.
                match previous {
                    Some(bytes) => {
                        if let Err(restore_err) = weir_contract::write_bytes_atomic_with(
                            &paths.effective_config,
                            &bytes,
                            |staged| {
                                let _ = crate::tun::protect_private_file(staged);
                            },
                        ) {
                            log_config_warning(
                                paths,
                                &format!("effective config rollback failed: {restore_err}"),
                            );
                        }
                    }
                    None => {
                        let _ = fs::remove_file(&paths.effective_config);
                    }
                }
                let _ = crate::tun::protect_private_file(&paths.effective_config);
                let attribution = hot_reload_attribution(paths);
                let category = classify_hot_reload_failure(&err);
                let snippet = hot_reload_snippet(&err);
                let summary = hot_reload_failure_summary(category, &snippet);
                let detail = sanitize_hot_reload_detail(&err, &cfg.secret);
                return failed(issue(&attribution, 1, 1, summary, detail));
            }
        }
    }

    if let Err(err) = weir_contract::write_bytes_atomic_with(
        &paths.last_good_config,
        composed_text.as_bytes(),
        |staged| {
            let _ = crate::tun::protect_private_file(staged);
        },
    ) {
        log_config_warning(paths, &format!("last-good config write failed: {err}"));
    }
    let _ = crate::tun::protect_private_file(&paths.last_good_config);
    PipelineResult {
        issue: None,
        duration_ms: 0,
        hot_reloaded,
        mixed_port: None,
        config_warning,
    }
}

pub(super) fn run_pipeline_inner(
    paths: &RuntimePaths,
    slot_bin: &Path,
    override_path: &Path,
    cfg: &PipelineConfig,
) -> PipelineResult {
    run_pipeline_inner_preloaded(paths, slot_bin, override_path, None, None, cfg)
}

pub(super) fn run_pipeline_inner_preloaded(
    paths: &RuntimePaths,
    slot_bin: &Path,
    override_path: &Path,
    override_raw: Option<&str>,
    profile_preloaded: Option<&str>,
    cfg: &PipelineConfig,
) -> PipelineResult {
    let (file_name, _) = override_file_format(override_path);
    match prepare_active_config_preloaded(
        paths,
        slot_bin,
        override_path,
        override_raw,
        profile_preloaded,
        cfg,
    ) {
        Ok(prepared) => {
            let mut result = commit_composed_named(paths, &prepared.text, cfg, &file_name);
            if result.issue.is_none() {
                result.mixed_port = prepared.mixed_port;
            }
            result
        }
        Err(issue) => failed(issue),
    }
}
