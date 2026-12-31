//! `weir audit` — network security & leak audit (connectivity, DNS leak,
//! system-level UDP/STUN, exit IP cleanliness). Pure Rust probes; all output is
//! redacted before leaving the process.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde_json::{Map, Value, json};
use weir_contract::{RuntimePaths, weir_text};

use crate::agent::{AgentError, sanitize_external};
use crate::probe::{
    self, AuditConfig, EgressGeo, ProbeError, ProbeErrorKind, Progress, RuntimeContext,
};

pub const CHECKS: [&str; 4] = ["connectivity", "dns", "stun", "ip"];
pub const WEBRTC_PAGE: &str = "https://browserleaks.com/webrtc";

fn item(key: &str, label: &str, status: &str, detail: impl AsRef<str>) -> Value {
    json!({
        "key": key,
        "label": sanitize_external(label, 64),
        "status": status,
        "detail": sanitize_external(&probe::mask_ips_in_text(detail.as_ref()), 320),
    })
}

fn mask_json_ips(value: &mut Value) {
    match value {
        Value::String(text) => {
            if text.contains('.') || text.contains(':') {
                *text = probe::mask_ips_in_text(text);
            }
        }
        Value::Array(items) => {
            for item in items {
                mask_json_ips(item);
            }
        }
        Value::Object(map) => {
            for item in map.values_mut() {
                mask_json_ips(item);
            }
        }
        _ => {}
    }
}

fn worst_status<'a>(statuses: impl IntoIterator<Item = &'a str>) -> &'static str {
    let mut worst = "PASS";
    for status in statuses {
        match status {
            "FAIL" => return "FAIL",
            "LEAK" => worst = "LEAK",
            "WARN" if worst == "PASS" => worst = "WARN",
            _ => {}
        }
    }
    worst
}

fn error_text(err: &ProbeError) -> String {
    match err.kind {
        ProbeErrorKind::Timeout => format!(
            weir_text!("超时（{} ms）", "Timed out ({} ms)"),
            err.elapsed_ms
        ),
        ProbeErrorKind::Dns => format!(
            weir_text!("DNS 解析失败（{}）", "DNS resolution failed ({})"),
            err.message
        ),
        ProbeErrorKind::FakeIp => format!(
            weir_text!(
                "DNS 被 Fake-IP 虚拟网卡拦截（{}）",
                "DNS intercepted by a Fake-IP virtual adapter ({})"
            ),
            err.message
        ),
        ProbeErrorKind::Tls => format!(
            weir_text!("TLS 握手失败（{}）", "TLS handshake failed ({})"),
            err.message
        ),
        ProbeErrorKind::Connection => format!(
            weir_text!("连接失败/被重置（{}）", "Connection failed/reset ({})"),
            err.message
        ),
        ProbeErrorKind::Proxy => format!(
            weir_text!("本地代理不可用（{}）", "Local proxy unavailable ({})"),
            err.message
        ),
        ProbeErrorKind::Protocol => format!(
            weir_text!("响应异常（{}）", "Abnormal response ({})"),
            err.message
        ),
        ProbeErrorKind::Other => format!(
            weir_text!("探测失败（{}）", "Probe failed ({})"),
            err.message
        ),
    }
}

pub fn parse_checks(raw: Option<&Value>) -> Result<Vec<&'static str>, AgentError> {
    let mut wanted: Vec<String> = match raw {
        None | Some(Value::Null) => CHECKS.iter().map(|s| s.to_string()).collect(),
        Some(Value::String(text)) => text
            .split(',')
            .map(|part| part.trim().to_ascii_lowercase())
            .filter(|part| !part.is_empty())
            .collect(),
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(Value::as_str)
            .map(|part| part.trim().to_ascii_lowercase())
            .filter(|part| !part.is_empty())
            .collect(),
        Some(_) => {
            return Err(AgentError::new(
                "BAD_PARAM",
                "checks must be a comma-separated string",
            ));
        }
    };
    if wanted.is_empty() {
        return Err(AgentError::new(
            "BAD_PARAM",
            "checks must select at least one of connectivity,dns,stun,ip",
        ));
    }
    for check in &wanted {
        if !CHECKS.contains(&check.as_str()) {
            return Err(AgentError::new(
                "BAD_PARAM",
                format!("unknown audit check: {}", sanitize_external(check, 32)),
            ));
        }
    }
    wanted.sort();
    wanted.dedup();
    Ok(CHECKS
        .iter()
        .filter(|check| wanted.iter().any(|w| w == *check))
        .copied()
        .collect())
}

type EgressProbeResult = Result<(String, String), ProbeError>;
type HttpProbeResult = Result<probe::HttpResult, ProbeError>;

trait AuditProbe: Sync {
    fn http(
        &self,
        url: &str,
        proxy: Option<&str>,
        timeout_ms: u64,
        max_body: usize,
        policy: probe::ProbePolicy,
    ) -> Result<probe::HttpResult, ProbeError>;
    fn fetch_ip_echo(
        &self,
        urls: &[String],
        proxy: Option<&str>,
        timeout_ms: u64,
        policy: probe::ProbePolicy,
    ) -> Result<(String, String), ProbeError>;
    fn fetch_ip_geo(
        &self,
        urls: &[String],
        proxy: Option<&str>,
        timeout_ms: u64,
        policy: probe::ProbePolicy,
    ) -> Result<EgressGeo, ProbeError>;
    fn dns_udp(&self, server: &str, qname: &str, timeout_ms: u64) -> probe::DnsUdpProbe;
    fn system_dns_servers(&self) -> Vec<String>;
}

struct SystemAuditProbe;

impl AuditProbe for SystemAuditProbe {
    fn http(
        &self,
        url: &str,
        proxy: Option<&str>,
        timeout_ms: u64,
        max_body: usize,
        policy: probe::ProbePolicy,
    ) -> Result<probe::HttpResult, ProbeError> {
        probe::http_probe_with_policy(url, proxy, timeout_ms, max_body, policy)
    }

    fn fetch_ip_echo(
        &self,
        urls: &[String],
        proxy: Option<&str>,
        timeout_ms: u64,
        policy: probe::ProbePolicy,
    ) -> Result<(String, String), ProbeError> {
        probe::fetch_ip_echo_with_policy(urls, proxy, timeout_ms, policy)
    }

    fn fetch_ip_geo(
        &self,
        urls: &[String],
        proxy: Option<&str>,
        timeout_ms: u64,
        policy: probe::ProbePolicy,
    ) -> Result<EgressGeo, ProbeError> {
        probe::fetch_ip_geo_with_policy(urls, proxy, timeout_ms, policy)
    }

    fn dns_udp(&self, server: &str, qname: &str, timeout_ms: u64) -> probe::DnsUdpProbe {
        probe::dns_udp_probe(server, qname, timeout_ms)
    }

    fn system_dns_servers(&self) -> Vec<String> {
        probe::system_dns_servers()
    }
}

fn fetch_egress_pair(
    cfg: &AuditConfig,
    ctx: &RuntimeContext,
    audit_probe: &dyn AuditProbe,
) -> (EgressProbeResult, EgressProbeResult) {
    let policy = probe::ProbePolicy::for_audit_takeover(ctx.takeover);
    std::thread::scope(|scope| {
        let direct_job = scope
            .spawn(|| audit_probe.fetch_ip_echo(&cfg.ip_echo_urls, None, cfg.timeout_ms, policy));
        let proxy_job = scope.spawn(|| {
            audit_probe.fetch_ip_echo(
                &cfg.ip_echo_urls,
                ctx.proxy_usable(),
                cfg.timeout_ms,
                policy,
            )
        });
        (
            direct_job
                .join()
                .unwrap_or_else(|_| Err(ProbeError::new(ProbeErrorKind::Other, "thread panic", 0))),
            proxy_job
                .join()
                .unwrap_or_else(|_| Err(ProbeError::new(ProbeErrorKind::Other, "thread panic", 0))),
        )
    })
}

pub fn run_audit(home: &Path, args: &Value, progress_enabled: bool) -> Result<Value, AgentError> {
    let Some(map) = args.as_object() else {
        return Err(AgentError::new(
            "BAD_PARAM",
            "arguments must be a JSON object",
        ));
    };
    for key in map.keys() {
        if !matches!(key.as_str(), "checks" | "open_browser") {
            return Err(AgentError::new(
                "BAD_PARAM",
                format!("unknown argument: {}", sanitize_external(key, 32)),
            ));
        }
    }
    let checks = parse_checks(map.get("checks"))?;
    let open_browser = map
        .get("open_browser")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let cfg = probe::load_audit_config(home);
    let ctx = probe::runtime_context(home);
    let mut progress = Progress::new(progress_enabled, "audit.run");
    progress.emit(
        "session",
        "RUNNING",
        &format!(
            weir_text!(
                "开始安全体检：checks={}",
                "Starting security audit: checks={}"
            ),
            checks.join(",")
        ),
    );

    let (direct_egress, proxy_egress) = if checks.iter().any(|c| *c != "dns") {
        progress.emit(
            "egress",
            "RUNNING",
            weir_text!(
                "对比直连出口与代理出口 IP…",
                "Comparing direct and proxied egress IPs…"
            ),
        );
        let (direct, proxied) = fetch_egress_pair(&cfg, &ctx, &SystemAuditProbe);
        let mut parts = Vec::new();
        match &direct {
            Ok((ip, host)) => parts.push(format!(
                weir_text!("直连 {ip}（{host}）", "Direct {ip} ({host})"),
                ip = ip,
                host = host
            )),
            Err(err) => parts.push(format!(
                weir_text!("直连失败：{}", "Direct failed: {}"),
                error_text(err)
            )),
        }
        match &proxied {
            Ok((ip, host)) => parts.push(format!(
                weir_text!("代理 {ip}（{host}）", "Proxy {ip} ({host})"),
                ip = ip,
                host = host
            )),
            Err(err) => parts.push(format!(
                weir_text!("代理失败：{}", "Proxy failed: {}"),
                error_text(err)
            )),
        }
        progress.emit("egress", "PASS", &parts.join(" · "));
        (Some(direct), Some(proxied))
    } else {
        (None, None)
    };

    let mut reports: Vec<Value> = Vec::new();
    let mut advice: Vec<String> = Vec::new();
    for check in &checks {
        progress.emit(
            check,
            "RUNNING",
            &format!(
                weir_text!("开始检测：{}", "Starting check: {}"),
                check_title(check)
            ),
        );
        let (report, check_advice) = match *check {
            "connectivity" => check_connectivity(
                &cfg,
                &ctx,
                direct_egress.as_ref(),
                proxy_egress.as_ref(),
                &mut progress,
            ),
            "dns" => check_dns(&cfg, &ctx, &mut progress),
            "stun" => check_stun(&cfg, &ctx, proxy_egress.as_ref(), &mut progress),
            _ => check_ip(
                home,
                &cfg,
                &ctx,
                direct_egress.as_ref(),
                proxy_egress.as_ref(),
                &mut progress,
            ),
        };
        let status = report["status"].as_str().unwrap_or("WARN");
        let summary = report["summary"].as_str().unwrap_or("").to_string();
        if let Some(items) = report["items"].as_array() {
            for entry in items {
                let label = entry["label"].as_str().unwrap_or("");
                let detail = entry["detail"].as_str().unwrap_or("");
                let item_status = entry["status"].as_str().unwrap_or("INFO");
                progress.emit(
                    check,
                    item_status,
                    &format!(
                        weir_text!("{label}：{detail}", "{label}: {detail}"),
                        label = label,
                        detail = detail
                    ),
                );
            }
        }
        progress.emit(check, status, &summary);
        for line in check_advice {
            if !advice.contains(&line) {
                advice.push(line);
            }
        }
        reports.push(report);
    }

    let mut counts = BTreeMap::new();
    for key in ["pass", "warn", "leak", "fail"] {
        counts.insert(key, 0usize);
    }
    for report in &reports {
        match report["status"].as_str().unwrap_or("") {
            "PASS" => *counts.get_mut("pass").unwrap_or(&mut 0) += 1,
            "WARN" => *counts.get_mut("warn").unwrap_or(&mut 0) += 1,
            "LEAK" => *counts.get_mut("leak").unwrap_or(&mut 0) += 1,
            "FAIL" => *counts.get_mut("fail").unwrap_or(&mut 0) += 1,
            _ => {}
        }
    }
    let overall = if counts["leak"] > 0 {
        "LEAK"
    } else if counts["fail"] > 0 {
        "FAIL"
    } else if counts["warn"] > 0 {
        "WARN"
    } else {
        "PASS"
    };
    let headline = match overall {
        "LEAK" => weir_text!(
            "发现泄露风险：请查看下方明细并立即处理",
            "Leak risk detected: review the details below and act immediately"
        ),
        "FAIL" => weir_text!(
            "体检未完全通过：部分关键探测失败",
            "Audit did not fully pass: some key probes failed"
        ),
        "WARN" => weir_text!(
            "体检完成：存在需要关注的项目",
            "Audit complete: some items need attention"
        ),
        _ => weir_text!(
            "体检通过：未发现明显泄露或阻断",
            "Audit passed: no obvious leaks or blocks found"
        ),
    };
    if advice.is_empty() {
        advice.push(match overall {
            "PASS" => weir_text!(
                "当前接管路径与出口状态正常；建议定期复检并保持核心健康",
                "Current takeover path and egress are normal; re-check regularly and keep the core healthy"
            )
            .to_string(),
            "LEAK" => weir_text!(
                "请按泄露项建议修复后重新运行 weir audit run 验证",
                "Fix the leak items as advised, then re-run weir audit run to verify"
            )
            .to_string(),
            _ => weir_text!(
                "查看各检测项明细并按建议调整后复检",
                "Review each check's details, adjust as advised and re-run"
            )
            .to_string(),
        });
    }

    let mut data = json!({
        "schema": 1,
        "kind": "audit",
        "generated_at": probe::now_string(),
        "context": ctx.to_json(),
        "checks": reports,
        "summary": {
            "status": overall,
            "counts": counts,
            "headline": headline,
            "advice": advice,
        },
        "saved_report": Value::Null,
    });
    mask_json_ips(&mut data);
    let saved = probe::write_redacted_report(home, "audit", "weir-audit", &data);
    if let Some(map) = data.as_object_mut() {
        map.insert(
            "saved_report".into(),
            saved.map(Value::String).unwrap_or(Value::Null),
        );
    }
    if open_browser {
        let opened = probe::open_default_browser(WEBRTC_PAGE);
        let note = match &opened {
            Ok(()) => weir_text!(
                "已在系统默认浏览器打开只读 WebRTC 检测页（Weir 不内嵌 WebView，也不代发该页请求）",
                "Opened the read-only WebRTC test page in the system default browser (Weir embeds no WebView and does not send requests for that page)"
            )
            .to_string(),
            Err(err) => format!(weir_text!(
                "打开系统浏览器失败：{err}",
                "Failed to open the system browser: {err}"
            ),
                err = err
            ),
        };
        let opened_ok = opened.is_ok();
        progress.emit("webrtc", if opened_ok { "PASS" } else { "WARN" }, &note);
        if let Some(map) = data.as_object_mut() {
            map.insert(
                "webrtc_page".into(),
                json!({
                    "url": WEBRTC_PAGE,
                    "opened": opened_ok,
                    "note": sanitize_external(&note, 200),
                }),
            );
        }
    }
    probe::append_log_line(
        home,
        "audit.log",
        &format!(
            "audit status={} checks={} saved={}",
            overall,
            checks.join(","),
            data["saved_report"].as_str().unwrap_or("")
        ),
    );
    progress.emit(
        "session",
        overall,
        &format!(
            weir_text!(
                "{headline}（{} 项：通过 {} / 关注 {} / 泄露 {} / 失败 {}）",
                "{headline} ({} checks: pass {} / warn {} / leak {} / fail {})"
            ),
            reports.len(),
            counts["pass"],
            counts["warn"],
            counts["leak"],
            counts["fail"],
            headline = headline
        ),
    );
    Ok(data)
}

pub fn open_webrtc_page() -> Result<Value, AgentError> {
    match probe::open_default_browser(WEBRTC_PAGE) {
        Ok(()) => Ok(json!({
            "opened": true,
            "url": WEBRTC_PAGE,
            "note": weir_text!(
                "已在系统默认浏览器打开只读 WebRTC 检测页；Weir 不内嵌 WebView，也不代理该页面请求",
                "Opened the read-only WebRTC test page in the system default browser; Weir embeds no WebView and does not proxy requests for that page"
            ),
        })),
        Err(err) => Err(AgentError::new(
            "BROWSER_OPEN_FAILED",
            format!(
                weir_text!(
                    "无法打开系统默认浏览器：{}",
                    "Cannot open the system default browser: {}"
                ),
                sanitize_external(&err, 120)
            ),
        )),
    }
}

fn check_title(check: &str) -> &'static str {
    match check {
        "connectivity" => weir_text!("网络与分流连通性", "Network and split-tunnel connectivity"),
        "dns" => weir_text!("DNS 泄露检测", "DNS leak check"),
        "stun" => weir_text!("系统级 UDP / STUN 检测", "System-level UDP / STUN check"),
        _ => weir_text!("出口 IP 纯净度摘要", "Exit IP cleanliness summary"),
    }
}

// ---------------------------------------------------------------------------
// connectivity
// ---------------------------------------------------------------------------

struct HttpJob {
    kind: &'static str,
    url: String,
    proxy: Option<String>,
}

struct DomesticDirectOutcome {
    status: &'static str,
    detail: String,
    reachable: bool,
    fake_ip_blocked: bool,
}

fn classify_domestic_direct(
    result: &Result<probe::HttpResult, ProbeError>,
    takeover: &str,
) -> DomesticDirectOutcome {
    match result {
        Ok(res) if (200..400).contains(&res.status) => DomesticDirectOutcome {
            status: "PASS",
            detail: format!(
                weir_text!("HTTP {} · {} ms · 直连", "HTTP {} · {} ms · direct"),
                res.status, res.ttfb_ms
            ),
            reachable: true,
            fake_ip_blocked: false,
        },
        Ok(res) => DomesticDirectOutcome {
            status: "FAIL",
            detail: format!(
                weir_text!("HTTP {} · {} ms · 直连", "HTTP {} · {} ms · direct"),
                res.status, res.ttfb_ms
            ),
            reachable: false,
            fake_ip_blocked: false,
        },
        Err(err) if err.kind == ProbeErrorKind::FakeIp => {
            let scope = if takeover == "tun" {
                weir_text!("TUN + Fake-IP 接管态", "TUN + Fake-IP takeover")
            } else {
                weir_text!("Fake-IP 虚拟网卡接管态", "Fake-IP virtual adapter takeover")
            };
            DomesticDirectOutcome {
                status: "WARN",
                detail: format!(
                    weir_text!(
                        "{}；直连基线被虚拟网卡拦截属预期行为（{}）",
                        "{}; the direct baseline is intercepted by the virtual adapter as expected ({})"
                    ),
                    error_text(err),
                    scope
                ),
                reachable: false,
                fake_ip_blocked: true,
            }
        }
        Err(err) => DomesticDirectOutcome {
            status: "FAIL",
            detail: format!(weir_text!("{} · 直连", "{} · direct"), error_text(err)),
            reachable: false,
            fake_ip_blocked: false,
        },
    }
}

fn check_connectivity(
    cfg: &AuditConfig,
    ctx: &RuntimeContext,
    direct_egress: Option<&Result<(String, String), ProbeError>>,
    proxy_egress: Option<&Result<(String, String), ProbeError>>,
    progress: &mut Progress,
) -> (Value, Vec<String>) {
    check_connectivity_with_probe(
        cfg,
        ctx,
        direct_egress,
        proxy_egress,
        progress,
        &SystemAuditProbe,
    )
}

fn check_connectivity_with_probe(
    cfg: &AuditConfig,
    ctx: &RuntimeContext,
    direct_egress: Option<&Result<(String, String), ProbeError>>,
    proxy_egress: Option<&Result<(String, String), ProbeError>>,
    _progress: &mut Progress,
    audit_probe: &dyn AuditProbe,
) -> (Value, Vec<String>) {
    let proxy = ctx.proxy_url.clone();
    let policy = probe::ProbePolicy::for_audit_takeover(ctx.takeover);
    let mut jobs: Vec<HttpJob> = Vec::new();
    for url in &cfg.domestic_urls {
        jobs.push(HttpJob {
            kind: "domestic",
            url: url.clone(),
            proxy: None,
        });
    }
    for url in &cfg.overseas_urls {
        jobs.push(HttpJob {
            kind: "overseas",
            url: url.clone(),
            proxy: proxy.clone(),
        });
    }
    for url in &cfg.ai_urls {
        jobs.push(HttpJob {
            kind: "ai",
            url: url.clone(),
            proxy: proxy.clone(),
        });
    }
    let results: Vec<Result<probe::HttpResult, ProbeError>> = std::thread::scope(|scope| {
        let handles: Vec<_> = jobs
            .iter()
            .map(|job| {
                let url = job.url.clone();
                let job_proxy = job.proxy.clone();
                let timeout = cfg.timeout_ms;
                scope.spawn(move || {
                    audit_probe.http(&url, job_proxy.as_deref(), timeout, 4096, policy)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| {
                handle.join().unwrap_or_else(|_| {
                    Err(ProbeError::new(
                        ProbeErrorKind::Other,
                        "probe thread panic",
                        0,
                    ))
                })
            })
            .collect()
    });

    let mut items: Vec<Value> = Vec::new();
    let mut dom_ok = 0usize;
    let mut dom_n = 0usize;
    let mut dom_fake_ip = 0usize;
    let mut ov_ok = 0usize;
    let mut ov_n = 0usize;
    let mut ai_ok = 0usize;
    let mut ai_n = 0usize;
    let via_proxy = proxy.is_some();
    for (job, result) in jobs.iter().zip(results.iter()) {
        let host = probe::host_of(&job.url);
        match job.kind {
            "domestic" => {
                dom_n += 1;
                let outcome = classify_domestic_direct(result, ctx.takeover);
                if outcome.reachable {
                    dom_ok += 1;
                }
                if outcome.fake_ip_blocked {
                    dom_fake_ip += 1;
                }
                items.push(item(
                    &format!("domestic:{host}"),
                    &format!(
                        weir_text!("国内直连 · {host}", "Domestic direct · {host}"),
                        host = host
                    ),
                    outcome.status,
                    outcome.detail,
                ));
            }
            "overseas" => {
                ov_n += 1;
                let via = if via_proxy {
                    weir_text!("经本地代理", "via local proxy")
                } else {
                    weir_text!("直连（核心离线）", "direct (core offline)")
                };
                let (status, detail) = match result {
                    Ok(res) if (200..400).contains(&res.status) => {
                        ov_ok += 1;
                        (
                            "PASS",
                            format!(
                                weir_text!("HTTP {} · {} ms · {via}", "HTTP {} · {} ms · {via}"),
                                res.status,
                                res.ttfb_ms,
                                via = via
                            ),
                        )
                    }
                    Ok(res) => (
                        "FAIL",
                        format!(
                            weir_text!("HTTP {} · {} ms · {via}", "HTTP {} · {} ms · {via}"),
                            res.status,
                            res.ttfb_ms,
                            via = via
                        ),
                    ),
                    Err(err) => (
                        "FAIL",
                        format!(
                            weir_text!("{} · {via}", "{} · {via}"),
                            error_text(err),
                            via = via
                        ),
                    ),
                };
                items.push(item(
                    &format!("overseas:{host}"),
                    &format!(
                        weir_text!("海外常规 · {host}", "Overseas general · {host}"),
                        host = host
                    ),
                    status,
                    detail,
                ));
            }
            _ => {
                ai_n += 1;
                let via = if via_proxy {
                    weir_text!("经本地代理", "via local proxy")
                } else {
                    weir_text!("直连（核心离线）", "direct (core offline)")
                };
                let (status, detail) = match result {
                    Ok(res) if res.status < 500 => {
                        ai_ok += 1;
                        let note = match res.status {
                            401 | 403 | 429 => weir_text!(
                                "（已到达，鉴权/风控状态见 weir ai doctor）",
                                " (reachable; see weir ai doctor for auth/risk status)"
                            ),
                            _ => "",
                        };
                        (
                            "PASS",
                            format!(
                                weir_text!(
                                    "HTTP {} · {} ms · {via}{note}",
                                    "HTTP {} · {} ms · {via}{note}"
                                ),
                                res.status,
                                res.ttfb_ms,
                                via = via,
                                note = note
                            ),
                        )
                    }
                    Ok(res) => (
                        "FAIL",
                        format!(
                            weir_text!("HTTP {} · {} ms · {via}", "HTTP {} · {} ms · {via}"),
                            res.status,
                            res.ttfb_ms,
                            via = via
                        ),
                    ),
                    Err(err) => (
                        "FAIL",
                        format!(
                            weir_text!("{} · {via}", "{} · {via}"),
                            error_text(err),
                            via = via
                        ),
                    ),
                };
                items.push(item(
                    &format!("ai:{host}"),
                    &format!(
                        weir_text!("AI 端点 · {host}", "AI endpoint · {host}"),
                        host = host
                    ),
                    status,
                    detail,
                ));
            }
        }
    }

    let direct_ip =
        direct_egress.and_then(|r| r.as_ref().ok().map(|(ip, host)| (ip.clone(), host.clone())));
    let proxy_ip =
        proxy_egress.and_then(|r| r.as_ref().ok().map(|(ip, host)| (ip.clone(), host.clone())));
    match (&direct_ip, proxy_egress) {
        (Some((ip, host)), _) => items.push(item(
            "direct_egress",
            weir_text!("直连出口 IP", "Direct egress IP"),
            "INFO",
            format!(
                weir_text!("{ip}（回显：{host}）", "{ip} (echo: {host})"),
                ip = ip,
                host = host
            ),
        )),
        (None, _) => {
            let detail = direct_egress
                .and_then(|r| r.as_ref().err())
                .map(error_text)
                .unwrap_or_else(|| weir_text!("未探测", "Not probed").to_string());
            items.push(item(
                "direct_egress",
                weir_text!("直连出口 IP", "Direct egress IP"),
                "WARN",
                format!(
                    weir_text!("探测失败：{detail}", "Probe failed: {detail}"),
                    detail = detail
                ),
            ));
        }
    }
    match (&proxy_ip, ctx.proxy_usable()) {
        (Some((ip, host)), _) => items.push(item(
            "proxy_egress",
            weir_text!("代理出口 IP", "Proxy egress IP"),
            "INFO",
            format!(
                weir_text!(
                    "{ip}（经 {} · 回显：{host}）",
                    "{ip} (via {} · echo: {host})"
                ),
                ctx.proxy_url.clone().unwrap_or_default(),
                ip = ip,
                host = host
            ),
        )),
        (None, Some(proxy_url)) => {
            let detail = proxy_egress
                .and_then(|r| r.as_ref().err())
                .map(error_text)
                .unwrap_or_else(|| weir_text!("未探测", "Not probed").to_string());
            items.push(item(
                "proxy_egress",
                weir_text!("代理出口 IP", "Proxy egress IP"),
                "WARN",
                format!(
                    weir_text!(
                        "经 {proxy_url} 探测失败：{detail}",
                        "Probe via {proxy_url} failed: {detail}"
                    ),
                    proxy_url = proxy_url,
                    detail = detail
                ),
            ));
        }
        (None, None) => items.push(item(
            "proxy_egress",
            weir_text!("代理出口 IP", "Proxy egress IP"),
            "WARN",
            weir_text!(
                "本地核心离线，未取得代理出口",
                "Core offline; no proxy egress obtained"
            ),
        )),
    }

    let mut split_active: Option<bool> = None;
    let mut tun_captures_all = false;
    let (split_status, split_detail): (&str, String) = match (ctx.takeover, &direct_ip, &proxy_ip) {
        (_, None, _) => (
            "WARN",
            weir_text!(
                "直连出口未知，无法确认分流状态",
                "Direct egress unknown; cannot confirm split routing"
            )
            .to_string(),
        ),
        (_, _, None) => (
            "WARN",
            weir_text!(
                "代理出口未知，无法验证分流是否生效",
                "Proxy egress unknown; cannot verify split routing"
            )
            .to_string(),
        ),
        ("system_proxy", Some((d, _)), Some((p, _))) => {
            if d != p {
                split_active = Some(true);
                (
                    "PASS",
                    format!(
                        weir_text!(
                            "直连出口 {d} ≠ 代理出口 {p}，系统代理分流生效",
                            "Direct egress {d} ≠ proxy egress {p}; system proxy split routing is active"
                        ),
                        d = d,
                        p = p
                    ),
                )
            } else {
                split_active = Some(false);
                (
                    "WARN",
                    format!(
                        weir_text!(
                            "直连出口与代理出口相同（{d}），分流可能未生效",
                            "Direct and proxy egress are identical ({d}); split routing may not be active"
                        ),
                        d = d
                    ),
                )
            }
        }
        ("tun", Some((d, _)), Some((p, _))) => {
            tun_captures_all = true;
            if d == p {
                split_active = Some(true);
                (
                    "PASS",
                    format!(
                        weir_text!(
                            "TUN 全流量接管：直连路径同样经 TUN，出口一致（{d}）",
                            "TUN captures all traffic: the direct path also goes through TUN, egress matches ({d})"
                        ),
                        d = d
                    ),
                )
            } else {
                split_active = Some(false);
                (
                    "WARN",
                    format!(
                        weir_text!(
                            "TUN 接管下直连路径出口 {d} 与代理出口 {p} 不一致，请检查分流规则",
                            "Under TUN the direct path egress {d} differs from proxy egress {p}; check split routing rules"
                        ),
                        d = d,
                        p = p
                    ),
                )
            }
        }
        (_, Some((d, _)), Some((p, _))) => {
            split_active = Some(d != p);
            (
                "WARN",
                format!(
                    weir_text!(
                        "系统流量未被接管（系统代理与 TUN 均关闭）；直连 {d}，代理端口出口 {p}",
                        "System traffic is not captured (system proxy and TUN are both off); direct {d}, proxy port egress {p}"
                    ),
                    d = d,
                    p = p
                ),
            )
        }
    };
    items.push(item(
        "split_check",
        weir_text!("分流状态", "Split routing status"),
        split_status,
        split_detail.clone(),
    ));

    let status = worst_status(items.iter().filter_map(|v| v["status"].as_str()));
    let summary = format!(
        weir_text!(
            "国内直连 {dom_ok}/{dom_n}，海外常规 {ov_ok}/{ov_n}，AI 端点 {ai_ok}/{ai_n}；{split_detail}",
            "Domestic direct {dom_ok}/{dom_n}, overseas general {ov_ok}/{ov_n}, AI endpoints {ai_ok}/{ai_n}; {split_detail}"
        ),
        dom_ok = dom_ok,
        dom_n = dom_n,
        ov_ok = ov_ok,
        ov_n = ov_n,
        ai_ok = ai_ok,
        ai_n = ai_n,
        split_detail = split_detail
    );
    let mut advice = Vec::new();
    if dom_fake_ip > 0 {
        advice.push(
            weir_text!(
                "检测到 Fake-IP 虚拟网卡接管：国内直连基线被拦截属预期行为，已按 WARN 记录而非 FAIL",
                "Fake-IP virtual adapter takeover detected: the domestic direct baseline is intercepted as expected and recorded as WARN rather than FAIL"
            )
            .to_string(),
        );
    }
    if items.iter().any(|v| v["status"] == "FAIL") {
        advice.push(
            weir_text!(
                "存在不可达端点：检查 Weir 核心与节点健康，并用 weir ai doctor / weir ai route --dry-run 排查 AI 分流",
                "Some endpoints are unreachable: check the Weir core and node health, and diagnose AI routing with weir ai doctor / weir ai route --dry-run"
            )
            .to_string(),
        );
    }
    if ctx.takeover == "none" && proxy_ip.is_some() {
        advice.push(
            weir_text!(
                "系统流量尚未接管：请在概览右卡二选一开启系统代理或虚拟网卡 (TUN)",
                "System traffic is not captured yet: enable the system proxy or the virtual adapter (TUN) from the right card on the Overview page"
            )
            .to_string(),
        );
    }
    if matches!(ctx.takeover, "system_proxy") && split_active == Some(false) {
        advice.push(
            weir_text!(
                "系统代理出口与直连相同：确认核心已健康运行且节点可用，必要时切换节点",
                "System proxy egress equals direct egress: confirm the core is healthy and a node is available; switch nodes if needed"
            )
            .to_string(),
        );
    }
    let metrics = json!({
        "takeover": ctx.takeover,
        "direct_ip": direct_ip.as_ref().map(|(ip, _)| ip.clone()),
        "proxy_ip": proxy_ip.as_ref().map(|(ip, _)| ip.clone()),
        "split_active": split_active,
        "tun_captures_all": tun_captures_all,
    });
    (
        json!({
            "id": "connectivity",
            "title": check_title("connectivity"),
            "status": status,
            "summary": sanitize_external(&probe::mask_ips_in_text(&summary), 320),
            "items": items,
            "metrics": metrics,
        }),
        advice,
    )
}

// ---------------------------------------------------------------------------
// dns
// ---------------------------------------------------------------------------

fn parse_dns_echo(body: &str) -> Option<(String, String)> {
    if let Ok(value) = serde_json::from_str::<Value>(body)
        && let Some(dns) = value.get("dns")
    {
        let ip = dns.get("ip").and_then(Value::as_str)?.trim().to_string();
        if !ip.is_empty() {
            let geo = dns
                .get("geo")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            return Some((ip, geo));
        }
    }
    // Plain-text variant returned by the same echo service through some
    // request paths: "dns: 203.0.113.54 (United States - Example DNS)".
    let trimmed = body.trim();
    if let Some(rest) = trimmed.strip_prefix("dns:") {
        let rest = rest.trim();
        if let Some((ip, geo_part)) = rest.split_once('(') {
            let ip = ip.trim().to_string();
            let geo = geo_part.trim_end().trim_end_matches(')').trim().to_string();
            if !ip.is_empty() {
                return Some((ip, geo));
            }
        } else if !rest.is_empty() {
            return Some((rest.to_string(), String::new()));
        }
    }
    None
}

fn geo_looks_cn(geo: &str) -> bool {
    probe::resolver_looks_local(geo, "", "")
}

fn dns_echo_identity_url(base: &str, role: &str, probe_tag: &str) -> String {
    // edns.ip-api.com redirects the base host to a per-resolver label and
    // rejects arbitrary subdomains with 404, so role isolation uses the query
    // string for every echo endpoint.
    let (prefix, fragment) = match base.split_once('#') {
        Some((prefix, fragment)) => (prefix, Some(fragment)),
        None => (base, None),
    };
    let separator = if prefix.contains('?') { '&' } else { '?' };
    let mut url = format!("{prefix}{separator}weir_echo={role}-{probe_tag}");
    if let Some(fragment) = fragment {
        url.push('#');
        url.push_str(fragment);
    }
    url
}

fn probe_dns_echo_pair(
    cfg: &AuditConfig,
    ctx: &RuntimeContext,
    audit_probe: &dyn AuditProbe,
    probe_tag: &str,
) -> (Option<HttpProbeResult>, Option<HttpProbeResult>) {
    let direct_policy = probe::ProbePolicy::for_audit_takeover(ctx.takeover);
    let direct_url = dns_echo_identity_url(&cfg.dns_echo_url, "direct", probe_tag);
    let direct = Some(audit_probe.http(&direct_url, None, cfg.timeout_ms, 8 * 1024, direct_policy));
    let proxy = ctx.proxy_url.as_deref().map(|proxy_url| {
        let proxy_policy = probe::ProbePolicy::for_audit_dns_echo(ctx.takeover);
        let proxy_echo_url = dns_echo_identity_url(&cfg.dns_echo_url, "proxy", probe_tag);
        audit_probe.http(
            &proxy_echo_url,
            Some(proxy_url),
            cfg.timeout_ms,
            8 * 1024,
            proxy_policy,
        )
    });
    (direct, proxy)
}

fn check_dns(
    cfg: &AuditConfig,
    ctx: &RuntimeContext,
    progress: &mut Progress,
) -> (Value, Vec<String>) {
    check_dns_with_probe(cfg, ctx, progress, &SystemAuditProbe)
}

fn check_dns_with_probe(
    cfg: &AuditConfig,
    ctx: &RuntimeContext,
    _progress: &mut Progress,
    audit_probe: &dyn AuditProbe,
) -> (Value, Vec<String>) {
    let proxy = ctx.proxy_url.clone();
    let dns_servers = audit_probe.system_dns_servers();
    let probe_tag = probe::random_hex(4);
    let (direct_res, proxy_res) = probe_dns_echo_pair(cfg, ctx, audit_probe, &probe_tag);
    let direct_err = direct_res
        .as_ref()
        .and_then(|r| r.as_ref().err())
        .map(error_text);
    let proxy_err = proxy_res
        .as_ref()
        .and_then(|r| r.as_ref().err())
        .map(error_text);
    let direct_parsed = direct_res
        .and_then(|r| r.ok())
        .filter(|r| (200..300).contains(&r.status))
        .and_then(|r| parse_dns_echo(&r.body));
    let proxy_parsed = proxy_res
        .and_then(|r| r.ok())
        .filter(|r| (200..300).contains(&r.status))
        .and_then(|r| parse_dns_echo(&r.body));

    let qname = format!("weir-{}.{}", probe::random_hex(4), cfg.dns_probe_domain);
    let udp_results: Vec<probe::DnsUdpProbe> = std::thread::scope(|scope| {
        let handles: Vec<_> = dns_servers
            .iter()
            .take(3)
            .map(|server| {
                let server = server.clone();
                let qname = qname.clone();
                let timeout = cfg.timeout_ms.min(2_500);
                scope.spawn(move || audit_probe.dns_udp(&server, &qname, timeout))
            })
            .collect();
        handles.into_iter().filter_map(|h| h.join().ok()).collect()
    });

    let mut items: Vec<Value> = Vec::new();
    match &direct_parsed {
        Some((ip, geo)) => items.push(item(
            "direct_resolver",
            weir_text!("直连 DNS 出口", "Direct DNS egress"),
            "INFO",
            format!("{ip} · {geo}"),
        )),
        None => items.push(item(
            "direct_resolver",
            weir_text!("直连 DNS 出口", "Direct DNS egress"),
            "WARN",
            format!(
                weir_text!(
                    "回显端点不可达或响应异常{}",
                    "Echo endpoint unreachable or responded abnormally{}"
                ),
                direct_err
                    .map(|e| format!(weir_text!("：{e}", ": {e}"), e = e))
                    .unwrap_or_default()
            ),
        )),
    }
    if proxy.is_some() {
        match &proxy_parsed {
            Some((ip, geo)) => items.push(item(
                "proxy_resolver",
                weir_text!("代理 DNS 出口", "Proxy DNS egress"),
                "INFO",
                format!("{ip} · {geo}"),
            )),
            None => items.push(item(
                "proxy_resolver",
                weir_text!("代理 DNS 出口", "Proxy DNS egress"),
                "WARN",
                format!(
                    weir_text!(
                        "经代理请求回显端点失败{}",
                        "Echo endpoint request via proxy failed{}"
                    ),
                    proxy_err
                        .map(|e| format!(weir_text!("：{e}", ": {e}"), e = e))
                        .unwrap_or_default()
                ),
            )),
        }
    } else {
        items.push(item(
            "proxy_resolver",
            weir_text!("代理 DNS 出口", "Proxy DNS egress"),
            "WARN",
            weir_text!(
                "本地核心离线，未取得代理解析器",
                "Core offline; no proxy resolver obtained"
            ),
        ));
    }

    let (active_label, active): (&str, Option<&(String, String)>) = match ctx.takeover {
        "tun" => (
            weir_text!("系统路径（TUN 接管）", "System path (TUN captured)"),
            direct_parsed.as_ref(),
        ),
        "system_proxy" => (
            weir_text!("代理路径（系统代理）", "Proxy path (system proxy)"),
            proxy_parsed.as_ref(),
        ),
        _ => (
            weir_text!("直连路径（未接管）", "Direct path (not captured)"),
            direct_parsed.as_ref(),
        ),
    };
    let baseline_ip = direct_parsed
        .as_ref()
        .map(|(ip, _)| ip.as_str())
        .unwrap_or("");
    let proxy_ip = proxy_parsed
        .as_ref()
        .map(|(ip, _)| ip.as_str())
        .unwrap_or("");

    let (status, mut summary, active_item_detail): (&str, String, String) = match active {
        None => (
            "WARN",
            format!(
                weir_text!(
                    "无法完成 DNS 出口检测：{active_label}回显不可达",
                    "Cannot complete DNS egress check: {active_label} echo unreachable"
                ),
                active_label = active_label
            ),
            weir_text!("未取得结果", "No result obtained").to_string(),
        ),
        Some((ip, geo)) => {
            let local = if ctx.takeover == "system_proxy" {
                geo_looks_cn(geo)
                    || (!proxy_ip.is_empty()
                        && ip == proxy_ip
                        && ip == baseline_ip
                        && geo_looks_cn(geo))
            } else {
                geo_looks_cn(geo)
            };
            let detail = format!(
                weir_text!(
                    "{ip} · {geo}（{active_label}）",
                    "{ip} · {geo} ({active_label})"
                ),
                ip = ip,
                geo = geo,
                active_label = active_label
            );
            match ctx.takeover {
                "none" => {
                    if local {
                        (
                            "WARN",
                            format!(
                                weir_text!(
                                    "未接管系统流量；系统 DNS 由本地解析器 {ip}（{geo}）处理",
                                    "System traffic is not captured; system DNS is handled by local resolver {ip} ({geo})"
                                ),
                                ip = ip,
                                geo = geo
                            ),
                            detail,
                        )
                    } else {
                        (
                            "PASS",
                            format!(
                                weir_text!(
                                    "DNS 出口正常：显式解析器 {ip}（{geo}）非本地运营商",
                                    "DNS egress normal: explicit resolver {ip} ({geo}) is not a local ISP"
                                ),
                                ip = ip,
                                geo = geo
                            ),
                            detail,
                        )
                    }
                }
                _ => {
                    if local {
                        (
                            "LEAK",
                            format!(
                                weir_text!(
                                    "DNS 泄露：当前生效路径（{active_label}）解析器 {ip}（{geo}）落入本地运营商/中国大陆",
                                    "DNS leak: active path ({active_label}) resolver {ip} ({geo}) belongs to a local ISP / mainland China"
                                ),
                                active_label = active_label,
                                ip = ip,
                                geo = geo
                            ),
                            detail,
                        )
                    } else {
                        (
                            "PASS",
                            format!(
                                weir_text!(
                                    "DNS 出口正常：生效路径（{active_label}）解析器 {ip}（{geo}）非本地运营商",
                                    "DNS egress normal: active path ({active_label}) resolver {ip} ({geo}) is not a local ISP"
                                ),
                                active_label = active_label,
                                ip = ip,
                                geo = geo
                            ),
                            detail,
                        )
                    }
                }
            }
        }
    };
    items.push(item(
        "active_resolver",
        weir_text!("生效路径 DNS 解析器", "Active DNS resolver"),
        status,
        active_item_detail,
    ));

    let tun_fake_ip_allowed = ctx.takeover == "tun";
    let udp_pass = !udp_results.is_empty()
        && udp_results
            .iter()
            .all(|r| r.is_expected_nxdomain() || (tun_fake_ip_allowed && r.is_fake_ip_synthetic()));
    let udp_hijacked = udp_results.iter().any(|r| {
        r.responded
            && r.source_matches
            && r.question_matches
            && (r.rcode == Some(0) || !r.answers.is_empty())
            && !(tun_fake_ip_allowed && r.is_fake_ip_synthetic())
    });
    let udp_detail = if dns_servers.is_empty() {
        weir_text!("未发现系统 DNS 服务器", "No system DNS servers found").to_string()
    } else {
        let mut parts: Vec<String> = udp_results
            .iter()
            .map(|r| {
                if !r.responded {
                    return format!(
                        weir_text!("{} → 无响应或响应无效", "{} → no response or invalid reply"),
                        r.server
                    );
                }
                if !r.source_matches {
                    return format!(
                        weir_text!(
                            "{} → 来源不匹配（期望 {}:53，实际 {}）",
                            "{} → source mismatch (expected {}:53, got {})"
                        ),
                        r.server,
                        r.server,
                        r.from.clone().unwrap_or_default()
                    );
                }
                if !r.question_matches {
                    return format!(
                        weir_text!(
                            "{} → 应答问题区不匹配（{}）",
                            "{} → response question mismatch ({})"
                        ),
                        r.server,
                        r.from.clone().unwrap_or_default()
                    );
                }
                let rcode = r.rcode.unwrap_or(255);
                let fake_ip_synthetic = tun_fake_ip_allowed && r.is_fake_ip_synthetic();
                let label = match rcode {
                    3 if r.answer_count == 0 && r.answers.is_empty() => "NXDOMAIN".to_string(),
                    3 => format!(
                        weir_text!(
                            "NXDOMAIN 但包含异常应答记录（{} 条）",
                            "NXDOMAIN with unexpected answer records ({})"
                        ),
                        r.answer_count
                    ),
                    0 if fake_ip_synthetic => weir_text!(
                        "Fake-IP 合成应答（198.18.0.0/15，正常）",
                        "Fake-IP synthetic reply (198.18.0.0/15, expected)"
                    )
                    .to_string(),
                    0 if r.answers.is_empty() => weir_text!(
                        "NOERROR 空应答（疑似路由器/运营商 DNS 劫持或通配应答）",
                        "NOERROR empty reply (suspected router/ISP DNS hijack or wildcard answer)"
                    )
                    .to_string(),
                    0 => format!(
                        weir_text!(
                            "NOERROR 且返回 A/AAAA 记录（{}；疑似路由器/运营商 DNS 劫持或通配应答）",
                            "NOERROR with A/AAAA records ({}; suspected router/ISP DNS hijack or wildcard answer)"
                        ),
                        r.answers.join(", ")
                    ),
                    other => format!("RCODE {other}"),
                };
                format!(
                    weir_text!("{} → {}（{}，{} ms）", "{} → {} ({}, {} ms)"),
                    r.server,
                    label,
                    r.from.clone().unwrap_or_default(),
                    r.rtt_ms
                )
            })
            .collect();
        if parts.is_empty() {
            parts.push(weir_text!("未执行", "Not run").to_string());
        }
        format!(
            weir_text!(
                "系统 DNS 服务器 [{}]；随机域名探测 {qname}：{}",
                "System DNS servers [{}]; random-domain probe {qname}: {}"
            ),
            dns_servers.join(", "),
            parts.join(weir_text!("；", "; ")),
            qname = qname
        )
    };
    items.push(item(
        "udp_dns_probe",
        weir_text!("随机域名 UDP 探测", "Random-domain UDP probe"),
        if udp_pass { "PASS" } else { "WARN" },
        udp_detail,
    ));

    let report_status = if status == "LEAK" {
        "LEAK"
    } else if status == "PASS" && !udp_pass {
        "WARN"
    } else {
        status
    };
    if status == "PASS" && !udp_pass {
        summary = format!(
            "{}；{}",
            summary,
            weir_text!(
                "随机域名 UDP 探测异常（疑似 DNS 劫持或来源不匹配）",
                "random-domain UDP probe abnormal (suspected DNS hijacking or source mismatch)"
            )
        );
    }
    let mut advice = Vec::new();
    if udp_hijacked {
        advice.push(
            weir_text!(
                "系统 DNS 对随机不存在域名返回了 NOERROR 或异常应答，疑似路由器/运营商 DNS 劫持或通配应答；请检查路由器和网卡 DNS 设置，并在 TUN 中启用 fake-ip/dns-hijack 与可信 DoH",
                "System DNS returned NOERROR or unexpected answers for a random nonexistent domain, suggesting router/ISP DNS hijacking or wildcard answers; check router and adapter DNS settings and enable fake-ip/dns-hijack with trusted DoH in TUN"
            )
            .to_string(),
        );
    }
    if status == "LEAK" {
        advice.push(
            weir_text!(
                "修复 DNS 泄露：在 managed override 的 dns 段启用 fake-ip / dns-hijack，并将 nameserver 指向可信海外 DoH（例如 https://dns.google/dns-query），随后重新运行 weir audit run --checks dns 验证",
                "Fix the DNS leak: enable fake-ip / dns-hijack in the managed override dns section and point nameserver to a trusted overseas DoH (e.g. https://dns.google/dns-query), then re-run weir audit run --checks dns to verify"
            )
            .to_string(),
        );
    } else if status == "WARN" && ctx.takeover == "none" {
        advice.push(
            weir_text!(
                "系统流量未接管：开启系统代理或虚拟网卡 (TUN) 后再检测 DNS 出口",
                "System traffic is not captured: enable the system proxy or virtual adapter (TUN) before checking DNS egress"
            )
            .to_string(),
        );
    }
    let metrics = json!({
        "active_path": active_label,
        "direct_resolver": direct_parsed.as_ref().map(|(ip, geo)| json!({"ip": ip, "geo": geo})),
        "proxy_resolver": proxy_parsed.as_ref().map(|(ip, geo)| json!({"ip": ip, "geo": geo})),
        "active_resolver": active.map(|(ip, geo)| json!({"ip": ip, "geo": geo})),
        "system_dns_servers": dns_servers,
        "random_domain": qname,
    });
    (
        json!({
            "id": "dns",
            "title": check_title("dns"),
            "status": report_status,
            "summary": sanitize_external(&probe::mask_ips_in_text(&summary), 320),
            "items": items,
            "metrics": metrics,
        }),
        advice,
    )
}

// ---------------------------------------------------------------------------
// stun
// ---------------------------------------------------------------------------

fn check_stun(
    cfg: &AuditConfig,
    ctx: &RuntimeContext,
    proxy_egress: Option<&Result<(String, String), ProbeError>>,
    _progress: &mut Progress,
) -> (Value, Vec<String>) {
    let mut servers: Vec<(bool, String)> = Vec::new();
    for server in &cfg.stun_servers {
        servers.push((false, server.clone()));
    }
    for server in &cfg.stun_baseline_servers {
        servers.push((true, server.clone()));
    }
    let timeout = cfg.timeout_ms.clamp(1_000, 4_000);
    let results: Vec<Result<probe::StunResult, ProbeError>> = std::thread::scope(|scope| {
        let handles: Vec<_> = servers
            .iter()
            .map(|(_, server)| {
                let server = server.clone();
                scope.spawn(move || probe::stun_probe(&server, timeout))
            })
            .collect();
        handles
            .into_iter()
            .map(|h| {
                h.join().unwrap_or_else(|_| {
                    Err(ProbeError::new(
                        ProbeErrorKind::Other,
                        "stun thread panic",
                        0,
                    ))
                })
            })
            .collect()
    });

    let mut items: Vec<Value> = Vec::new();
    let mut overseas_egress: Option<(String, u16)> = None;
    let mut domestic_egress: Option<String> = None;
    let any_overseas_ok = servers
        .iter()
        .zip(results.iter())
        .any(|((baseline, _), result)| !*baseline && result.is_ok());
    for ((baseline, server), result) in servers.iter().zip(results.iter()) {
        match result {
            Ok(res) => {
                if *baseline {
                    if domestic_egress.is_none() {
                        domestic_egress = Some(res.mapped_ip.clone());
                    }
                    items.push(item(
                        &format!("stun_baseline:{server}"),
                        &format!(weir_text!("国内基线 · {server}", "Domestic baseline · {server}"),
                            server = server
                        ),
                        "INFO",
                        format!(
                            weir_text!(
                                "UDP 出口 {}:{} · {} ms（国内 STUN 通常经规则直连，仅供分流参考）",
                                "UDP egress {}:{} · {} ms (domestic STUN is usually routed direct by rules; for split routing reference only)"
                            ),
                            res.mapped_ip, res.mapped_port, res.rtt_ms
                        ),
                    ));
                } else {
                    if overseas_egress.is_none() {
                        overseas_egress = Some((res.mapped_ip.clone(), res.mapped_port));
                    }
                    items.push(item(
                        &format!("stun:{server}"),
                        &format!(
                            weir_text!("海外 STUN · {server}", "Overseas STUN · {server}"),
                            server = server
                        ),
                        "PASS",
                        format!(
                            weir_text!("UDP 出口 {}:{} · {} ms", "UDP egress {}:{} · {} ms"),
                            res.mapped_ip, res.mapped_port, res.rtt_ms
                        ),
                    ));
                }
            }
            Err(err) => {
                let status = if *baseline || any_overseas_ok {
                    "INFO"
                } else {
                    "WARN"
                };
                items.push(item(
                    &format!("stun:{server}"),
                    &format!(
                        weir_text!("{}· {server}", "{}· {server}"),
                        if *baseline {
                            weir_text!("国内基线 ", "Domestic baseline ")
                        } else {
                            weir_text!("海外 STUN ", "Overseas STUN ")
                        },
                        server = server
                    ),
                    status,
                    error_text(err),
                ));
            }
        }
    }

    let proxy_ip = proxy_egress.and_then(|r| r.as_ref().ok().map(|(ip, _)| ip.clone()));
    let (status, summary, matches_proxy): (&str, String, Option<bool>) = match &overseas_egress {
        None => (
            "WARN",
            weir_text!(
                "系统级 UDP/STUN 检测：海外 STUN 无响应（UDP 可能被阻断或节点不支持 UDP）；未发现泄露但无法确认",
                "System-level UDP/STUN check: no response from overseas STUN (UDP may be blocked or the node does not support UDP); no leak found but it cannot be confirmed"
            )
            .to_string(),
            None,
        ),
        Some((udp_ip, _)) => match &proxy_ip {
            Some(proxy_ip) if proxy_ip == udp_ip => (
                "PASS",
                format!(weir_text!(
                    "系统级 UDP/STUN 检测：UDP 出口 {udp_ip} 与代理出口一致，未发现真实公网 IP 泄露",
                    "System-level UDP/STUN check: UDP egress {udp_ip} matches the proxy egress; no real public IP leak found"
                ),
                    udp_ip = udp_ip
                ),
                Some(true),
            ),
            Some(proxy_ip) if ctx.takeover == "none" => (
                "WARN",
                format!(weir_text!(
                    "系统级 UDP/STUN 检测：系统流量未接管，UDP 直连出口为 {udp_ip}（代理出口 {proxy_ip}）",
                    "System-level UDP/STUN check: system traffic is not captured; UDP direct egress is {udp_ip} (proxy egress {proxy_ip})"
                ),
                    udp_ip = udp_ip,
                    proxy_ip = proxy_ip
                ),
                Some(false),
            ),
            Some(proxy_ip) => (
                "LEAK",
                format!(weir_text!(
                    "系统级 UDP/STUN 检测：UDP 出口 {udp_ip} 与代理出口 {proxy_ip} 不一致，可能泄露真实公网 IP",
                    "System-level UDP/STUN check: UDP egress {udp_ip} differs from proxy egress {proxy_ip}; the real public IP may leak"
                ),
                    udp_ip = udp_ip,
                    proxy_ip = proxy_ip
                ),
                Some(false),
            ),
            None => (
                "WARN",
                format!(weir_text!(
                    "系统级 UDP/STUN 检测：UDP 出口为 {udp_ip}，但代理出口未知，无法比对",
                    "System-level UDP/STUN check: UDP egress is {udp_ip}, but the proxy egress is unknown and cannot be compared"
                ),
                    udp_ip = udp_ip
                ),
                None,
            ),
        },
    };
    items.push(item(
        "udp_egress",
        weir_text!("系统级 UDP 出口", "System-level UDP egress"),
        status,
        &summary,
    ));
    if let Some(baseline) = &domestic_egress {
        items.push(item(
            "split_udp_note",
            weir_text!("分流说明", "Split routing note"),
            "INFO",
            format!(weir_text!(
                "国内 STUN 直连出口 {baseline}（若与代理出口不同，表示国内流量按规则直连）",
                "Domestic STUN direct egress {baseline} (if different from the proxy egress, domestic traffic is routed direct by rules)"
            ),
                baseline = baseline
            ),
        ));
    }

    let mut advice = Vec::new();
    if status == "LEAK" {
        advice.push(
            weir_text!(
                "UDP 出口与代理不一致：确认虚拟网卡 (TUN) 已开启并在节点侧开启 UDP 支持，或切换支持 UDP 的节点（如 TUIC / Hysteria2）",
                "UDP egress differs from the proxy: make sure the virtual adapter (TUN) is on and UDP is enabled on the node, or switch to a node that supports UDP (e.g. TUIC / Hysteria2)"
            )
            .to_string(),
        );
    } else if status == "WARN" && overseas_egress.is_none() {
        advice.push(
            weir_text!(
                "海外 STUN 无响应：UDP 可能被节点或网络阻断；如依赖 UDP/QUIC 建议切换支持 UDP 的节点",
                "Overseas STUN did not respond: UDP may be blocked by the node or network; if you rely on UDP/QUIC, switch to a node that supports UDP"
            )
            .to_string(),
        );
    }
    if ctx.takeover == "system_proxy" && status != "PASS" {
        advice.push(
            weir_text!(
                "系统代理仅接管 HTTP/HTTPS，不接管系统级 UDP：如需 UDP 走代理，请关闭系统代理后改开虚拟网卡 (TUN)",
                "The system proxy only captures HTTP/HTTPS, not system-level UDP: to route UDP through the proxy, turn off the system proxy and turn on the virtual adapter (TUN) instead"
            )
            .to_string(),
        );
    }
    let lead = if status == "PASS" {
        weir_text!(
            "系统级 UDP/STUN 检测通过",
            "System-level UDP/STUN check passed"
        )
    } else {
        summary.as_str()
    };
    let summary_with_scope = format!(
        weir_text!(
            "{lead}（范围：系统级 UDP/STUN 检测，非浏览器 WebRTC 检测；WebRTC 请用 weir audit webrtc 在系统浏览器中单独验证）",
            "{lead} (scope: system-level UDP/STUN check, not a browser WebRTC test; for WebRTC verification use weir audit webrtc in the system browser)"
        ),
        lead = lead
    );
    let metrics = json!({
        "scope": "system-udp-stun",
        "webrtc_browser_note": weir_text!(
            "浏览器 WebRTC 可能使用不同路径；本检测不替代 WebRTC 检测，使用 weir audit webrtc 打开只读检测页",
            "Browser WebRTC may use a different path; this check does not replace a WebRTC test; use weir audit webrtc to open the read-only test page"
        ),
        "udp_egress_ip": overseas_egress.as_ref().map(|(ip, _)| ip.clone()),
        "udp_egress_port": overseas_egress.as_ref().map(|(_, port)| *port),
        "proxy_egress_ip": proxy_ip,
        "domestic_direct_udp_ip": domestic_egress,
        "matches_proxy": matches_proxy,
    });
    (
        json!({
            "id": "stun",
            "title": check_title("stun"),
            "status": status,
            "summary": sanitize_external(&probe::mask_ips_in_text(&summary_with_scope), 320),
            "items": items,
            "metrics": metrics,
        }),
        advice,
    )
}

// ---------------------------------------------------------------------------
// ip
// ---------------------------------------------------------------------------

const HOSTING_KEYWORDS: &[&str] = &[
    "amazon",
    "aws",
    "google",
    "microsoft",
    "azure",
    "digitalocean",
    "hetzner",
    "vultr",
    "linode",
    "akamai",
    "ovh",
    "contabo",
    "oracle",
    "cloudflare",
    "alibaba",
    "aliyun",
    "tencent",
    "leaseweb",
    "m247",
    "choopa",
    "rackspace",
    "cogent",
    "hurricane electric",
];

fn risk_hints(geo: &EgressGeo) -> Vec<String> {
    let hay = format!("{} {} {}", geo.asn, geo.org, geo.isp).to_ascii_lowercase();
    let mut hints = Vec::new();
    if let Some(hit) = HOSTING_KEYWORDS.iter().find(|kw| hay.contains(**kw)) {
        hints.push(format!(weir_text!(
            "出口属于数据中心/云机房网络（命中关键词 {hit}），部分 AI 服务可能对这类 IP 触发 403/429 风控",
            "Egress belongs to a data center / cloud hosting network (matched keyword {hit}); some AI services may trigger 403/429 risk control for such IPs"
        ),
            hit = hit
        ));
    }
    let cn = geo.country_code.eq_ignore_ascii_case("CN")
        || geo.country.to_ascii_lowercase().contains("china");
    if cn {
        hints.push(
            weir_text!(
                "出口位于中国大陆，主流海外 AI 服务通常不可用或受限",
                "Egress is in mainland China; mainstream overseas AI services are usually unavailable or restricted"
            )
            .to_string(),
        );
    }
    if hints.is_empty() {
        hints.push(
            weir_text!(
                "未命中常见数据中心关键词（启发式判断，不代表住宅/原生属性）",
                "No common data center keywords matched (heuristic; does not imply residential/native status)"
            )
            .to_string(),
        );
    }
    hints
}

fn cache_path(home: &Path) -> PathBuf {
    RuntimePaths::new(home)
        .home
        .join("cache")
        .join("audit-ip.json")
}

fn read_cache(path: &Path) -> Map<String, Value> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|text| serde_json::from_str::<Value>(&text).ok())
        .and_then(|v| v.get("entries").and_then(Value::as_object).cloned())
        .unwrap_or_default()
}

fn cache_entry(
    entries: &Map<String, Value>,
    key: &str,
    ttl: u64,
    now: u64,
) -> Option<(EgressGeo, bool)> {
    let entry = entries.get(key)?;
    let cached_at = entry.get("cached_at").and_then(Value::as_u64).unwrap_or(0);
    let geo: EgressGeo = serde_json::from_value(entry.get("data")?.clone()).ok()?;
    let age = now.saturating_sub(cached_at);
    Some((geo, age <= ttl))
}

fn resolve_ip_geo_cache(
    entries: &mut Map<String, Value>,
    key: &str,
    ttl: u64,
    now: u64,
    fetch: impl FnOnce() -> Result<EgressGeo, ()>,
) -> Option<(EgressGeo, bool, bool, bool)> {
    let existing = cache_entry(entries, key, ttl, now);
    match existing {
        Some((geo, true)) => Some((geo, true, false, false)),
        existing => match fetch() {
            Ok(fresh) => {
                entries.insert(key.to_string(), json!({ "cached_at": now, "data": fresh }));
                entries.retain(|_, entry| {
                    let at = entry.get("cached_at").and_then(Value::as_u64).unwrap_or(0);
                    now.saturating_sub(at) < 7 * 86_400
                });
                Some((fresh, false, false, true))
            }
            Err(()) => existing.map(|(old, _)| (old, true, true, false)),
        },
    }
}

fn write_cache(path: &Path, entries: &Map<String, Value>) {
    let mut payload = json!({ "schema": 1, "entries": entries });
    mask_json_ips(&mut payload);
    let bytes = serde_json::to_vec_pretty(&payload).unwrap_or_default();
    let _ = weir_contract::write_bytes_atomic(path, &bytes);
}

fn check_ip(
    home: &Path,
    cfg: &AuditConfig,
    ctx: &RuntimeContext,
    _direct_egress: Option<&Result<(String, String), ProbeError>>,
    _proxy_egress: Option<&Result<(String, String), ProbeError>>,
    _progress: &mut Progress,
) -> (Value, Vec<String>) {
    let proxy = ctx.proxy_url.clone();
    let key = proxy.clone().unwrap_or_else(|| "direct".to_string());
    let path = cache_path(home);
    let now = probe::unix_now();
    let mut entries = read_cache(&path);
    let mut cached = false;
    let mut stale = false;
    let geo: Option<EgressGeo> = {
        let resolved = resolve_ip_geo_cache(&mut entries, &key, cfg.cache_ttl_secs, now, || {
            SystemAuditProbe
                .fetch_ip_geo(
                    &cfg.geo_urls,
                    proxy.as_deref(),
                    cfg.timeout_ms,
                    probe::ProbePolicy::for_audit_takeover(ctx.takeover),
                )
                .map_err(|_| ())
        });
        match resolved {
            Some((geo, hit, is_stale, refreshed)) => {
                cached = hit;
                stale = is_stale;
                if refreshed {
                    write_cache(&path, &entries);
                }
                Some(geo)
            }
            None => None,
        }
    };

    let mut items: Vec<Value> = Vec::new();
    let mut advice = Vec::new();
    let (status, summary, hints) = match &geo {
        None => {
            let detail = weir_text!(
                "所有出口信息提供方均不可达",
                "All egress info providers are unreachable"
            );
            items.push(item(
                "exit_geo",
                weir_text!("出口信息", "Egress info"),
                "WARN",
                detail,
            ));
            (
                "WARN",
                format!(
                    weir_text!(
                        "无法获取出口 IP 纯净度信息：{detail}",
                        "Cannot obtain exit IP cleanliness info: {detail}"
                    ),
                    detail = detail
                ),
                Vec::new(),
            )
        }
        Some(geo) => {
            let hints = risk_hints(geo);
            let country = if geo.country.is_empty() {
                geo.country_code.clone()
            } else {
                format!("{} ({})", geo.country, geo.country_code)
            };
            let place = [geo.city.as_str(), geo.region.as_str()]
                .into_iter()
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>()
                .join(", ");
            items.push(item(
                "exit_ip",
                weir_text!("出口 IP", "Exit IP"),
                "INFO",
                format!(
                    weir_text!("{}（{} · {}）", "{} ({} · {})"),
                    geo.ip,
                    country,
                    if place.is_empty() { "—" } else { &place }
                ),
            ));
            items.push(item(
                "asn_org",
                weir_text!("ASN / 组织", "ASN / Organization"),
                "INFO",
                format!(
                    "{} · {} · {}",
                    if geo.asn.is_empty() { "—" } else { &geo.asn },
                    if geo.org.is_empty() { "—" } else { &geo.org },
                    if geo.isp.is_empty() { "—" } else { &geo.isp }
                ),
            ));
            for (ix, hint) in hints.iter().enumerate() {
                items.push(item(
                    &format!("risk_hint_{}", ix + 1),
                    weir_text!("风控提示", "Risk hints"),
                    "INFO",
                    hint,
                ));
            }
            let cache_label = if stale {
                weir_text!("过期缓存回退", "Stale cache fallback")
            } else if cached {
                weir_text!("本地缓存命中", "Local cache hit")
            } else {
                weir_text!("实时获取", "Live fetch")
            };
            items.push(item(
                "cache",
                weir_text!("缓存 / 来源", "Cache / Source"),
                "INFO",
                format!(
                    weir_text!(
                        "{cache_label} · 提供方 {} · TTL {}s",
                        "{cache_label} · provider {} · TTL {}s"
                    ),
                    geo.source,
                    cfg.cache_ttl_secs,
                    cache_label = cache_label
                ),
            ));
            let cn = geo.country_code.eq_ignore_ascii_case("CN")
                || geo.country.to_ascii_lowercase().contains("china");
            let status = if cn { "WARN" } else { "PASS" };
            let network_parts = [geo.asn.as_str(), geo.org.as_str(), geo.isp.as_str()]
                .into_iter()
                .filter(|part| !part.is_empty())
                .collect::<Vec<_>>();
            let mut network_parts = network_parts;
            network_parts.dedup();
            let summary = format!(
                weir_text!(
                    "出口 IP {} · {} · {}；提示：{}",
                    "Exit IP {} · {} · {}; hint: {}"
                ),
                geo.ip,
                country,
                network_parts.join(" / "),
                hints.first().cloned().unwrap_or_default()
            );
            if cn {
                advice.push(
                    weir_text!(
                        "出口位于中国大陆：如需访问海外 AI 服务，请切换至海外节点",
                        "Egress is in mainland China: switch to an overseas node to access overseas AI services"
                    )
                    .to_string(),
                );
            }
            (status, summary, hints)
        }
    };
    let metrics = json!({
        "geo": geo.as_ref().map(EgressGeo::to_json),
        "cached": cached,
        "stale": stale,
        "heuristic": true,
        "risk_hints": hints,
    });
    (
        json!({
            "id": "ip",
            "title": check_title("ip"),
            "status": status,
            "summary": sanitize_external(&probe::mask_ips_in_text(&summary), 320),
            "items": items,
            "metrics": metrics,
        }),
        advice,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stale_cache_fallback_preserves_the_original_cached_at_timestamp() {
        let old = EgressGeo {
            ip: "203.0.113.10".into(),
            country: "Example".into(),
            ..Default::default()
        };
        let mut entries = Map::new();
        entries.insert(
            "proxy".to_string(),
            json!({ "cached_at": 1234_u64, "data": old }),
        );
        let (geo, cached, stale, refreshed) =
            resolve_ip_geo_cache(&mut entries, "proxy", 60, 9_999, || Err(()))
                .expect("stale cache entry must be used as a fallback");
        assert_eq!(geo.ip, "203.0.113.10");
        assert!(cached && stale && !refreshed);
        assert_eq!(
            entries["proxy"]["cached_at"],
            json!(1234_u64),
            "fallback must not refresh the original cached_at timestamp"
        );
    }

    #[test]
    fn parse_checks_defaults_and_canonicalizes() {
        assert_eq!(
            parse_checks(None).unwrap(),
            vec!["connectivity", "dns", "stun", "ip"]
        );
        assert_eq!(
            parse_checks(Some(&json!("ip, connectivity,ip"))).unwrap(),
            vec!["connectivity", "ip"]
        );
        assert!(parse_checks(Some(&json!("bogus"))).is_err());
        assert!(parse_checks(Some(&json!(" , "))).is_err());
        assert!(parse_checks(Some(&json!(123))).is_err());
    }

    #[test]
    fn parse_dns_echo_extracts_resolver_and_geo() {
        let body = r#"{"dns":{"geo":"United States - Example DNS","ip":"203.0.113.53"}}"#;
        assert_eq!(
            parse_dns_echo(body),
            Some((
                "203.0.113.53".to_string(),
                "United States - Example DNS".to_string()
            ))
        );
        assert_eq!(
            parse_dns_echo("dns: 203.0.113.54 (United States - Example DNS)"),
            Some((
                "203.0.113.54".to_string(),
                "United States - Example DNS".to_string()
            ))
        );
        assert!(parse_dns_echo("{}").is_none());
        assert!(parse_dns_echo("not json").is_none());
    }

    #[test]
    fn risk_hints_flag_hosting_and_china() {
        let geo = EgressGeo {
            ip: "203.0.113.10".into(),
            country: "United States".into(),
            country_code: "US".into(),
            org: "Example AWS Reseller".into(),
            asn: "AS64496".into(),
            ..Default::default()
        };
        let hints = risk_hints(&geo);
        assert!(
            hints[0].contains(weir_text!("数据中心", "data center")),
            "{hints:?}"
        );
        let cn = EgressGeo {
            country: "China".into(),
            country_code: "CN".into(),
            ..geo.clone()
        };
        assert!(
            risk_hints(&cn)
                .iter()
                .any(|h| h.contains(weir_text!("中国大陆", "mainland China")))
        );
        let clean = EgressGeo {
            country: "Japan".into(),
            country_code: "JP".into(),
            asn: "AS9009".into(),
            org: "Some Local Fiber".into(),
            isp: "Some Local Fiber".into(),
            ..Default::default()
        };
        assert!(risk_hints(&clean)[0].contains(weir_text!("未命中", "No common")));
    }

    #[test]
    fn audit_json_is_redacted_before_persisting() {
        let home = std::env::temp_dir().join(format!("weir-audit-leak-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(&home).unwrap();
        let secret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let uuid = "550e8400-e29b-41d4-a716-446655440000";
        let data = json!({
            "schema": 1,
            "kind": "audit",
            "summary": format!("token={secret} uuid={uuid} path=C:\\Users\\alice\\Desktop\\x https://sub.example.com/link?token=abc123"),
        });
        let saved = probe::write_redacted_report(&home, "audit", "weir-audit", &data).unwrap();
        assert!(saved.starts_with("runtime\\audit\\"));
        let file = home.join("audit").join(saved.rsplit('\\').next().unwrap());
        let text = std::fs::read_to_string(&file).unwrap();
        let parsed: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(parsed["schema"], 1);
        for needle in [secret, uuid, "alice", "sub.example.com", "abc123"] {
            assert!(!text.contains(needle), "leaked {needle}: {text}");
        }
        assert!(text.contains("[secret-redacted]"));
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn mask_json_ips_masks_nested_values_and_keeps_loopback() {
        let mut value = json!({
            "direct_ip": "203.0.113.10",
            "proxy": "http://127.0.0.1:54134",
            "nested": {"resolver": {"ip": "198.51.100.53"}, "list": ["198.18.0.2", 5, true]},
            "saved_report": "runtime\\audit\\weir-audit-1.json",
        });
        mask_json_ips(&mut value);
        assert_eq!(value["direct_ip"], "203.0.*.*");
        assert_eq!(value["proxy"], "http://127.0.0.1:54134");
        assert_eq!(value["nested"]["resolver"]["ip"], "198.51.*.*");
        assert_eq!(value["nested"]["list"][0], "198.18.*.*");
        assert_eq!(value["saved_report"], "runtime\\audit\\weir-audit-1.json");
        let once = value.clone();
        mask_json_ips(&mut value);
        assert_eq!(value, once);
    }

    #[test]
    fn mask_json_ips_redacts_ipv6_without_dots_and_keeps_loopback() {
        let mut value = json!({
            "v6": "2606:4700:4700::1111",
            "full": "2001:db8:1:2:3:4:5:6",
            "bracket": "http://[2001:db8::1]:8080/x",
            "mapped": "[::ffff:203.0.113.10]:443",
            "loopback": "http://[::1]:7890",
            "nested": {"list": ["2001:db8::53", 5, true]},
            "endpoint": "https://[2606:4700:4700::1111]/dns-query",
        });
        mask_json_ips(&mut value);
        assert_eq!(value["v6"], "2606:4700:*:*:*:*:*:*");
        assert_eq!(value["full"], "2001:db8:*:*:*:*:*:*");
        assert_eq!(value["bracket"], "http://[2001:db8:*:*:*:*:*:*]:8080/x");
        assert_eq!(value["mapped"], "[::ffff:203.0.*.*]:443");
        assert_eq!(value["loopback"], "http://[::1]:7890");
        assert_eq!(value["nested"]["list"][0], "2001:db8:*:*:*:*:*:*");
        assert_eq!(
            value["endpoint"],
            "https://[2606:4700:*:*:*:*:*:*]/dns-query"
        );
        let once = value.clone();
        mask_json_ips(&mut value);
        assert_eq!(value, once);
    }

    #[test]
    fn worst_status_priority_is_leak_fail_warn_pass() {
        assert_eq!(worst_status(["PASS", "WARN"]), "WARN");
        assert_eq!(worst_status(["WARN", "FAIL", "LEAK"]), "FAIL");
        assert_eq!(worst_status(["PASS", "LEAK"]), "LEAK");
        assert_eq!(worst_status(["PASS", "PASS"]), "PASS");
    }

    #[test]
    fn fake_ip_domestic_direct_is_warn_but_real_failures_stay_fail() {
        let fake = Err(ProbeError::new(
            ProbeErrorKind::FakeIp,
            "resolved address is in the fake-ip range",
            12,
        ));
        let outcome = classify_domestic_direct(&fake, "tun");
        assert_eq!(
            outcome.status, "WARN",
            "TUN Fake-IP interception must not raise a hard FAIL"
        );
        assert!(outcome.fake_ip_blocked);
        assert!(!outcome.reachable);
        assert!(outcome.detail.contains("Fake-IP"));
        assert!(
            outcome
                .detail
                .contains(weir_text!("虚拟网卡", "virtual adapter"))
        );

        let timeout = Err(ProbeError::new(ProbeErrorKind::Timeout, "timed out", 1500));
        let outcome = classify_domestic_direct(&timeout, "tun");
        assert_eq!(
            outcome.status, "FAIL",
            "a real timeout must still be reported as FAIL"
        );
        assert!(!outcome.fake_ip_blocked);

        let refused = Err(ProbeError::new(
            ProbeErrorKind::Connection,
            "connection refused",
            18,
        ));
        let outcome = classify_domestic_direct(&refused, "tun");
        assert_eq!(
            outcome.status, "FAIL",
            "a real connection failure must still be reported as FAIL"
        );

        let ok = Ok(probe::HttpResult {
            status: 200,
            ttfb_ms: 18,
            total_ms: 24,
            body: String::new(),
            truncated: false,
        });
        let outcome = classify_domestic_direct(&ok, "tun");
        assert_eq!(outcome.status, "PASS");
        assert!(outcome.reachable);
    }

    #[derive(Clone, Debug)]
    struct ProbeCall {
        url: String,
        proxy: Option<String>,
        allow_tun_fake_ip: bool,
        skip_local_dns_on_proxy: bool,
    }

    struct RecordingProbe {
        calls: std::sync::Mutex<Vec<ProbeCall>>,
        events: std::sync::Mutex<Vec<String>>,
        dns_results: Vec<probe::DnsUdpProbe>,
        dns_servers: Vec<String>,
        direct_echo: String,
        proxy_echo: String,
    }

    impl RecordingProbe {
        fn new(dns_results: Vec<probe::DnsUdpProbe>, dns_servers: Vec<String>) -> Self {
            Self {
                calls: std::sync::Mutex::new(Vec::new()),
                events: std::sync::Mutex::new(Vec::new()),
                dns_results,
                dns_servers,
                direct_echo: r#"{"dns":{"geo":"United States - Example DNS","ip":"203.0.113.53"}}"#
                    .to_string(),
                proxy_echo: r#"{"dns":{"geo":"United States - Example DNS","ip":"203.0.113.88"}}"#
                    .to_string(),
            }
        }

        fn record(&self, url: &str, proxy: Option<&str>, policy: probe::ProbePolicy) {
            self.calls.lock().unwrap().push(ProbeCall {
                url: url.to_string(),
                proxy: proxy.map(str::to_string),
                allow_tun_fake_ip: policy.allows_tun_fake_ip(),
                skip_local_dns_on_proxy: policy.skips_local_dns_on_proxy(),
            });
        }

        fn call_snapshot(&self) -> Vec<ProbeCall> {
            self.calls.lock().unwrap().clone()
        }

        fn event_snapshot(&self) -> Vec<String> {
            self.events.lock().unwrap().clone()
        }

        fn http_outcome(
            &self,
            url: &str,
            proxy: Option<&str>,
            policy: probe::ProbePolicy,
        ) -> Result<probe::HttpResult, ProbeError> {
            if proxy.is_none() && !policy.allows_tun_fake_ip() {
                return Err(ProbeError::new(
                    ProbeErrorKind::FakeIp,
                    "resolved address is in the fake-ip range",
                    5,
                ));
            }
            let body = if url.contains("edns.ip-api.com") {
                if proxy.is_some() {
                    self.proxy_echo.as_str()
                } else {
                    self.direct_echo.as_str()
                }
            } else if url.contains("ipify.org") || url.contains("cdn-cgi/trace") {
                r#"{"ip":"203.0.113.10"}"#
            } else {
                "ok"
            };
            let status = if url.contains("generate_204") {
                204
            } else {
                200
            };
            Ok(probe::HttpResult {
                status,
                ttfb_ms: 8,
                total_ms: 12,
                body: body.to_string(),
                truncated: false,
            })
        }
    }

    impl AuditProbe for RecordingProbe {
        fn http(
            &self,
            url: &str,
            proxy: Option<&str>,
            _timeout_ms: u64,
            _max_body: usize,
            policy: probe::ProbePolicy,
        ) -> Result<probe::HttpResult, ProbeError> {
            self.record(url, proxy, policy);
            if url.contains("edns.ip-api.com") {
                let role = if proxy.is_some() { "proxy" } else { "direct" };
                self.events.lock().unwrap().push(format!("start:{role}"));
                let result = self.http_outcome(url, proxy, policy);
                self.events.lock().unwrap().push(format!("end:{role}"));
                return result;
            }
            self.http_outcome(url, proxy, policy)
        }

        fn fetch_ip_echo(
            &self,
            urls: &[String],
            proxy: Option<&str>,
            _timeout_ms: u64,
            policy: probe::ProbePolicy,
        ) -> Result<(String, String), ProbeError> {
            let url = urls.first().map(String::as_str).unwrap_or_default();
            self.record(url, proxy, policy);
            if proxy.is_none() && !policy.allows_tun_fake_ip() {
                return Err(ProbeError::new(
                    ProbeErrorKind::FakeIp,
                    "resolved address is in the fake-ip range",
                    5,
                ));
            }
            Ok(("203.0.113.10".to_string(), "api.ipify.org".to_string()))
        }

        fn fetch_ip_geo(
            &self,
            urls: &[String],
            proxy: Option<&str>,
            _timeout_ms: u64,
            policy: probe::ProbePolicy,
        ) -> Result<EgressGeo, ProbeError> {
            let url = urls.first().map(String::as_str).unwrap_or_default();
            self.record(url, proxy, policy);
            Ok(EgressGeo {
                ip: "203.0.113.10".to_string(),
                country: "United States".to_string(),
                country_code: "US".to_string(),
                source: "mock".to_string(),
                ..Default::default()
            })
        }

        fn dns_udp(&self, server: &str, qname: &str, _timeout_ms: u64) -> probe::DnsUdpProbe {
            self.dns_results
                .iter()
                .find(|result| result.server == server)
                .cloned()
                .unwrap_or_else(|| probe::DnsUdpProbe {
                    server: server.to_string(),
                    qname: qname.to_string(),
                    responded: false,
                    from: None,
                    rcode: None,
                    rtt_ms: 0,
                    source_matches: false,
                    question_matches: false,
                    answer_count: 0,
                    answers: Vec::new(),
                })
        }

        fn system_dns_servers(&self) -> Vec<String> {
            self.dns_servers.clone()
        }
    }

    fn tun_context() -> RuntimeContext {
        RuntimeContext {
            supervisor_online: true,
            core_running: true,
            healthy: true,
            mode: "rule".to_string(),
            mixed_port: Some(7890),
            system_proxy_enabled: false,
            tun_enabled: true,
            takeover: "tun",
            proxy_url: Some("http://127.0.0.1:7890".to_string()),
        }
    }

    fn nxdomain_result(server: &str) -> probe::DnsUdpProbe {
        probe::DnsUdpProbe {
            server: server.to_string(),
            qname: String::new(),
            responded: true,
            from: Some(server.to_string()),
            rcode: Some(3),
            rtt_ms: 11,
            source_matches: true,
            question_matches: true,
            answer_count: 0,
            answers: Vec::new(),
        }
    }

    fn item_by_key<'a>(report: &'a Value, key: &str) -> &'a Value {
        report["items"]
            .as_array()
            .and_then(|items| items.iter().find(|entry| entry["key"] == key))
            .unwrap_or_else(|| panic!("missing item {key}: {report}"))
    }

    #[test]
    fn dns_echo_identity_url_uses_distinct_role_hosts_or_queries() {
        assert_eq!(
            dns_echo_identity_url("https://edns.ip-api.com/json", "direct", "abcd"),
            "https://edns.ip-api.com/json?weir_echo=direct-abcd"
        );
        assert_eq!(
            dns_echo_identity_url("https://edns.ip-api.com/json", "proxy", "abcd"),
            "https://edns.ip-api.com/json?weir_echo=proxy-abcd"
        );
        assert_eq!(
            dns_echo_identity_url("https://echo.example.test/json?x=1", "direct", "abcd"),
            "https://echo.example.test/json?x=1&weir_echo=direct-abcd"
        );
        assert_eq!(
            dns_echo_identity_url("https://echo.example.test/json", "proxy", "abcd"),
            "https://echo.example.test/json?weir_echo=proxy-abcd"
        );
    }

    #[test]
    fn tun_fake_ip_dns_synthetic_answer_is_not_reported_as_hijacking() {
        let cfg = AuditConfig::default();
        let ctx = tun_context();
        let mut fake = nxdomain_result("198.18.0.2");
        fake.rcode = Some(0);
        fake.answer_count = 1;
        fake.answers = vec!["198.18.0.7".to_string()];
        let mock = RecordingProbe::new(vec![fake.clone()], vec!["198.18.0.2".to_string()]);
        let mut progress = Progress::new(false, "audit.run");
        let (report, advice) = check_dns_with_probe(&cfg, &ctx, &mut progress, &mock);
        let udp = item_by_key(&report, "udp_dns_probe");
        assert_eq!(udp["status"], "PASS", "{report}");
        assert_eq!(report["status"], "PASS", "{report}");
        let detail = udp["detail"].as_str().unwrap();
        assert!(detail.contains("Fake-IP"), "{detail}");
        assert!(
            !detail.contains("劫持"),
            "fake-ip synthetic reply must not be called hijacking: {detail}"
        );
        assert!(
            advice.iter().all(|line| !line.contains("劫持")),
            "fake-ip synthetic reply must not emit hijack advice: {advice:?}"
        );

        let mut lan = fake;
        lan.server = "192.168.1.1".to_string();
        let mock = RecordingProbe::new(vec![lan], vec!["192.168.1.1".to_string()]);
        let (report, _) = check_dns_with_probe(&cfg, &ctx, &mut progress, &mock);
        assert_eq!(item_by_key(&report, "udp_dns_probe")["status"], "WARN");
        assert_eq!(report["status"], "WARN");
    }

    #[test]
    fn tun_fake_ip_audit_connectivity_and_dns_complete_end_to_end_verdicts() {
        let cfg = AuditConfig::default();
        let ctx = tun_context();
        let mock = RecordingProbe::new(
            vec![nxdomain_result("192.168.1.1")],
            vec!["192.168.1.1".to_string()],
        );
        let (direct_egress, proxy_egress) = fetch_egress_pair(&cfg, &ctx, &mock);
        assert_eq!(
            direct_egress.as_ref().expect("direct egress under TUN").0,
            "203.0.113.10"
        );
        assert_eq!(
            proxy_egress.as_ref().expect("proxy egress").0,
            "203.0.113.10"
        );
        let calls = mock.call_snapshot();
        assert!(calls.iter().any(|call| call.url.contains("ipify.org")
            && call.proxy.is_none()
            && call.allow_tun_fake_ip));
        assert!(calls.iter().any(|call| call.url.contains("ipify.org")
            && call.proxy.is_some()
            && call.allow_tun_fake_ip));
        assert!(
            calls.iter().all(|call| !call.skip_local_dns_on_proxy),
            "non-DNS-echo audit probes must keep default proxy DNS preflight"
        );

        let mut progress = Progress::new(false, "audit.run");
        let (conn_report, _) = check_connectivity_with_probe(
            &cfg,
            &ctx,
            Some(&direct_egress),
            Some(&proxy_egress),
            &mut progress,
            &mock,
        );
        assert_eq!(conn_report["status"], "PASS", "{conn_report}");
        assert_eq!(conn_report["metrics"]["tun_captures_all"], true);
        assert_eq!(conn_report["metrics"]["split_active"], true);
        assert_eq!(item_by_key(&conn_report, "direct_egress")["status"], "INFO");
        assert!(
            conn_report["items"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|entry| entry["key"].as_str().unwrap_or("").starts_with("domestic:"))
                .all(|entry| entry["status"] == "PASS")
        );
        assert!(mock.call_snapshot().iter().any(|call| {
            call.url.contains("baidu.com") && call.proxy.is_none() && call.allow_tun_fake_ip
        }));

        let before = mock.call_snapshot().len();
        let (dns_report, _) = check_dns_with_probe(&cfg, &ctx, &mut progress, &mock);
        assert_eq!(dns_report["status"], "PASS", "{dns_report}");
        assert_eq!(
            item_by_key(&dns_report, "direct_resolver")["status"],
            "INFO"
        );
        assert_eq!(item_by_key(&dns_report, "proxy_resolver")["status"], "INFO");
        assert_eq!(
            item_by_key(&dns_report, "active_resolver")["status"],
            "PASS"
        );
        assert_eq!(item_by_key(&dns_report, "udp_dns_probe")["status"], "PASS");
        let dns_calls: Vec<ProbeCall> = mock
            .call_snapshot()
            .into_iter()
            .skip(before)
            .filter(|call| call.url.contains("edns.ip-api.com"))
            .collect();
        assert_eq!(dns_calls.len(), 2);
        assert!(dns_calls[0].proxy.is_none());
        assert!(
            dns_calls[1]
                .proxy
                .as_deref()
                .is_some_and(|proxy| proxy.contains("127.0.0.1:7890"))
        );
        assert_ne!(dns_calls[0].url, dns_calls[1].url);
        assert!(
            dns_calls[0]
                .url
                .contains("edns.ip-api.com/json?weir_echo=direct-")
        );
        assert!(
            dns_calls[1]
                .url
                .contains("edns.ip-api.com/json?weir_echo=proxy-")
        );
        assert!(dns_calls.iter().all(|call| call.allow_tun_fake_ip));
        assert!(
            !dns_calls[0].skip_local_dns_on_proxy,
            "direct DNS echo call must keep normal policy"
        );
        assert!(
            dns_calls[1].skip_local_dns_on_proxy,
            "trusted DNS echo proxy call must skip local DNS preflight"
        );
        let events: Vec<String> = mock
            .event_snapshot()
            .into_iter()
            .filter(|event| event.ends_with(":direct") || event.ends_with(":proxy"))
            .collect();
        assert_eq!(
            events,
            vec!["start:direct", "end:direct", "start:proxy", "end:proxy"]
        );
    }

    #[test]
    fn udp_dns_probe_marks_noerror_hijack_and_bad_source_as_warn() {
        let cfg = AuditConfig::default();
        let ctx = RuntimeContext {
            supervisor_online: false,
            core_running: false,
            healthy: false,
            mode: String::new(),
            mixed_port: None,
            system_proxy_enabled: false,
            tun_enabled: false,
            takeover: "none",
            proxy_url: None,
        };
        let mut hijack = nxdomain_result("192.168.1.1");
        hijack.rcode = Some(0);
        hijack.answer_count = 1;
        hijack.answers = vec!["203.0.113.10".to_string()];
        let mut servfail = nxdomain_result("192.168.1.1");
        servfail.rcode = Some(2);
        let mut mismatch = nxdomain_result("192.168.1.1");
        mismatch.source_matches = false;
        let cases = [
            (
                hijack,
                "NOERROR",
                Some(weir_text!("DNS 劫持", "DNS hijacking")),
            ),
            (servfail, "RCODE 2", None),
            (mismatch, weir_text!("来源不匹配", "source mismatch"), None),
        ];
        for (result, needle, advice_needle) in cases {
            let mock = RecordingProbe::new(vec![result], vec!["192.168.1.1".to_string()]);
            let mut progress = Progress::new(false, "audit.run");
            let (report, advice) = check_dns_with_probe(&cfg, &ctx, &mut progress, &mock);
            let udp = item_by_key(&report, "udp_dns_probe");
            assert_eq!(udp["status"], "WARN", "{report}");
            assert_eq!(report["status"], "WARN", "{report}");
            let detail = udp["detail"].as_str().unwrap();
            assert!(detail.contains(needle), "{needle} missing in {detail}");
            if let Some(expected) = advice_needle {
                assert!(
                    advice.iter().any(|line| line.contains(expected)),
                    "expected advice containing {expected:?}: {advice:?}"
                );
            }
        }
    }

    #[test]
    fn non_tun_audit_does_not_enable_fake_ip_bypass() {
        let cfg = AuditConfig::default();
        let ctx = RuntimeContext {
            supervisor_online: true,
            core_running: true,
            healthy: true,
            mode: "rule".to_string(),
            mixed_port: Some(7890),
            system_proxy_enabled: true,
            tun_enabled: false,
            takeover: "system_proxy",
            proxy_url: Some("http://127.0.0.1:7890".to_string()),
        };
        let mock = RecordingProbe::new(Vec::new(), Vec::new());
        let (direct_egress, _) = fetch_egress_pair(&cfg, &ctx, &mock);
        let err = direct_egress.expect_err("non-TUN audit must keep fake-ip blocked");
        assert_eq!(err.kind, ProbeErrorKind::FakeIp);
        assert!(
            mock.call_snapshot()
                .iter()
                .all(|call| !call.allow_tun_fake_ip)
        );
    }
}
