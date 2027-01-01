use super::*;

/// Static node/group projection from the last preflighted effective config.
/// It is only used when no healthy live `/proxies` source is available, so a
/// cold start, paused core or crashed core still renders the imported nodes.
pub(super) fn static_data_plane_from_paths(paths: &RuntimePaths) -> Option<DataPlaneSnapshot> {
    let bytes = fs::read(&paths.effective_config).ok()?;
    let root: Value = serde_json::from_slice(&bytes).ok()?;
    let entries = root.get("proxies").and_then(Value::as_array);
    let mut kinds: BTreeMap<String, String> = BTreeMap::new();
    if let Some(entries) = entries {
        for entry in entries {
            let Some(name) = entry.get("name").and_then(Value::as_str) else {
                continue;
            };
            if name.trim().is_empty() {
                continue;
            }
            let kind = entry
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("Proxy")
                .to_string();
            kinds.insert(name.to_string(), kind);
        }
    }
    let mut raw_groups: Vec<(String, String, Vec<String>, String)> = Vec::new();
    if let Some(groups) = root.get("proxy-groups").and_then(Value::as_array) {
        for group in groups {
            let Some(name) = group.get("name").and_then(Value::as_str) else {
                continue;
            };
            let kind = group
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("Selector")
                .to_string();
            let members: Vec<String> = group
                .get("proxies")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .filter(|member| {
                    !member.eq_ignore_ascii_case("DIRECT") && !member.eq_ignore_ascii_case("REJECT")
                })
                .map(str::to_string)
                .collect();
            let now = group
                .get("now")
                .and_then(Value::as_str)
                .map(str::to_string)
                .unwrap_or_default();
            raw_groups.push((name.to_string(), kind, members, now));
        }
    }
    let mut groups: Vec<ProxyGroupSnapshot> = Vec::new();
    for (name, kind, members, now) in raw_groups {
        let mut nodes: Vec<ProxyNodeSnapshot> = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        for member in &members {
            if !seen.insert(member.clone()) {
                continue;
            }
            let Some(proxy_kind) = kinds.get(member) else {
                continue;
            };
            nodes.push(ProxyNodeSnapshot {
                name: member.clone(),
                group: name.clone(),
                kind: proxy_kind.clone(),
                region: weir_contract::infer_region(member).to_string(),
                active: false,
                alive: true,
                tested: false,
                latency_ms: None,
            });
        }
        if nodes.is_empty() {
            continue;
        }
        let selected = if !now.is_empty() && nodes.iter().any(|node| node.name == now) {
            now
        } else {
            nodes
                .iter()
                .find(|node| !weir_contract::is_informational_node(&node.name))
                .map(|node| node.name.clone())
                .unwrap_or_else(|| nodes[0].name.clone())
        };
        for node in &mut nodes {
            node.active = node.name == selected;
        }
        nodes.sort_by_key(|node| weir_contract::is_informational_node(&node.name));
        groups.push(ProxyGroupSnapshot {
            name,
            kind,
            now: selected,
            nodes,
        });
    }
    if groups.is_empty() && !kinds.is_empty() {
        let mut nodes: Vec<ProxyNodeSnapshot> = kinds
            .iter()
            .map(|(name, kind)| ProxyNodeSnapshot {
                name: name.clone(),
                group: "Proxy".to_string(),
                kind: kind.clone(),
                region: weir_contract::infer_region(name).to_string(),
                active: false,
                alive: true,
                tested: false,
                latency_ms: None,
            })
            .collect();
        nodes.sort_by_key(|node| weir_contract::is_informational_node(&node.name));
        if let Some(selected) = nodes
            .iter()
            .find(|node| !weir_contract::is_informational_node(&node.name))
            .or_else(|| nodes.first())
            .map(|node| node.name.clone())
        {
            for node in &mut nodes {
                node.active = node.name == selected;
            }
            groups.push(ProxyGroupSnapshot {
                name: "Proxy".to_string(),
                kind: "Selector".to_string(),
                now: selected,
                nodes,
            });
        }
    }
    if groups.is_empty() {
        return None;
    }
    groups.sort_by(|a, b| {
        let rank = |name: &str| {
            if crate::data_plane::is_primary_group_name(name) {
                0
            } else {
                1
            }
        };
        rank(&a.name)
            .cmp(&rank(&b.name))
            .then_with(|| a.name.cmp(&b.name))
    });
    let primary = groups
        .first()
        .map(|group| group.name.clone())
        .unwrap_or_default();
    let mut union: Vec<ProxyNodeSnapshot> = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for group in &groups {
        for node in &group.nodes {
            if seen.insert(node.name.clone()) {
                union.push(node.clone());
            }
        }
    }
    Some(DataPlaneSnapshot {
        proxies: union,
        groups,
        group: primary,
        profile_path: paths
            .active_profile()
            .map(|path| path.display().to_string())
            .unwrap_or_default(),
        nodes_revision: hash_bytes(&bytes).max(1),
        proxies_included: true,
        connections_included: false,
        ..DataPlaneSnapshot::default()
    })
}

pub(super) fn param_str(params: &Value, key: &str) -> Result<Option<String>, &'static str> {
    match params.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value.clone())),
        Some(_) => Err("parameter must be a string"),
    }
}

pub(super) fn param_u64(params: &Value, key: &str) -> Result<Option<u64>, &'static str> {
    match params.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_u64()
            .map(Some)
            .ok_or("parameter must be a non-negative integer"),
    }
}

pub(super) fn param_bool(params: &Value, key: &str) -> Result<Option<bool>, &'static str> {
    match params.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(value)) => Ok(Some(*value)),
        Some(_) => Err("parameter must be a boolean"),
    }
}

pub(super) fn issue_json(issue: &ConfigIssueSnapshot) -> Value {
    json!({
        "file": sanitize_external(&issue.file, 96),
        "line": issue.line,
        "column": issue.column,
        "summary": sanitize_text(&issue.summary),
        "detail": sanitize_rule(&issue.detail),
    })
}

pub(super) fn audit_subject(op: &str, params: &Value) -> String {
    match op {
        "set_mode" => params
            .get("mode")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        "set_system_proxy" => {
            if params
                .get("enabled")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                "on".to_string()
            } else {
                "off".to_string()
            }
        }
        "select_proxy" => params
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        "test_delays" => match params.get("names").and_then(Value::as_array) {
            Some(items) => items
                .iter()
                .filter_map(Value::as_str)
                .take(4)
                .collect::<Vec<_>>()
                .join(","),
            None => {
                if params.get("active").and_then(Value::as_bool) == Some(true) {
                    "active".to_string()
                } else {
                    "all".to_string()
                }
            }
        },
        "connection_close" => params
            .get("handle")
            .or_else(|| params.get("id"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        "config_patch" => match params.get("partial").and_then(Value::as_object) {
            Some(map) => format!(
                "override.json keys={}",
                map.keys().take(8).cloned().collect::<Vec<_>>().join(",")
            ),
            None => "override.json".to_string(),
        },
        "revalidate_config" => "override.json".to_string(),
        "set_preferred_mixed_port" => "settings.json".to_string(),
        "set_tun_enabled" => {
            if params
                .get("enabled")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                "on".to_string()
            } else {
                "off".to_string()
            }
        }
        "diagnostics_export" => "diagnostics".to_string(),
        "subscription_add" => "[redacted-url]".to_string(),
        "subscription_edit" => "[redacted-url]".to_string(),
        "subscription_set_auto" => "subscription-schedule".to_string(),
        "node_detail" => "node-detail".to_string(),
        "uwp_exempt" => params
            .get("target")
            .and_then(Value::as_str)
            .unwrap_or("uwp")
            .to_string(),
        "local_nodes_import" => "local-nodes".to_string(),
        "subscription_import_yaml" => params
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("local-profile")
            .to_string(),
        "app_whitelist_set" => "app-whitelist".to_string(),
        other => other.to_string(),
    }
}

pub(super) fn connection_handle(raw_id: &str) -> String {
    let digest = Sha256::digest(raw_id.as_bytes());
    let hex: String = digest[..8].iter().map(|b| format!("{b:02x}")).collect();
    format!("conn_{hex}")
}

pub(super) fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub(super) fn merge_patch(target: &mut Value, patch: &Value) {
    let Value::Object(patch_map) = patch else {
        *target = patch.clone();
        return;
    };
    if !target.is_object() {
        *target = Value::Object(Map::new());
    }
    if let Some(target_map) = target.as_object_mut() {
        for (key, value) in patch_map {
            if value.is_null() {
                target_map.remove(key);
            } else if let Some(existing) = target_map.get_mut(key) {
                merge_patch(existing, value);
            } else {
                target_map.insert(key.clone(), value.clone());
            }
        }
    }
}

pub(super) fn diff_keys(
    before: &Map<String, Value>,
    after: &Map<String, Value>,
) -> (Vec<String>, Vec<String>, Vec<String>) {
    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut changed = Vec::new();
    for (key, value) in after {
        match before.get(key) {
            None => added.push(key.clone()),
            Some(old) if old != value => changed.push(key.clone()),
            Some(_) => {}
        }
    }
    for key in before.keys() {
        if !after.contains_key(key) {
            removed.push(key.clone());
        }
    }
    added.sort();
    removed.sort();
    changed.sort();
    (added, removed, changed)
}

pub(super) fn read_control_line(stream: &mut TcpStream) -> Result<String, String> {
    let deadline = Instant::now() + CONTROL_READ_TIMEOUT;
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0_u8; 4096];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("control request read timeout".to_string());
        }
        stream
            .set_read_timeout(Some(remaining))
            .map_err(|err| err.to_string())?;
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let received = chunk.get(..n).unwrap_or(&[]);
                if let Some(pos) = received.iter().position(|byte| *byte == b'\n') {
                    if buf.len().saturating_add(pos + 1) > CONTROL_MAX_LINE {
                        return Err("control request line too large".to_string());
                    }
                    buf.extend_from_slice(received.get(..=pos).unwrap_or(&[]));
                    break;
                }
                buf.extend_from_slice(received);
                if buf.len() > CONTROL_MAX_LINE {
                    return Err("control request line too large".to_string());
                }
            }
            Err(err)
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) =>
            {
                // A non-blocking accept can surface WouldBlock before the request
                // arrives; retry until the shared deadline instead of rejecting.
                if Instant::now() >= deadline {
                    return Err("control request read timeout".to_string());
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(err) => return Err(err.to_string()),
        }
    }
    if buf.len() > CONTROL_MAX_LINE {
        return Err("control request line too large".to_string());
    }
    String::from_utf8(buf).map_err(|_| "control request is not valid UTF-8".to_string())
}

pub(super) fn write_line(mut stream: TcpStream, response: &RpcResponse) -> std::io::Result<()> {
    let mut line = serde_json::to_string(response).unwrap_or_else(|_| "{}".to_string());
    line.push('\n');
    stream.write_all(line.as_bytes())?;
    stream.flush()
}

impl Supervisor {
    pub(super) fn authorize(&self, req: &RpcRequest, access: OpAccess) -> Option<RpcResponse> {
        let id = req.id;
        match req.source.as_str() {
            "ui" => None,
            "internal" => {
                if maintenance_op(&req.op) {
                    None
                } else {
                    Some(RpcResponse::err(
                        id,
                        "UNAUTHORIZED",
                        "internal source only allows maintenance ops",
                    ))
                }
            }
            "cli" | "mcp" => {
                if req.op == "node_detail" {
                    return Some(RpcResponse::err(
                        id,
                        "UNAUTHORIZED",
                        "node_detail is UI-only and never exposed to CLI/MCP",
                    ));
                }
                if matches!(
                    req.op.as_str(),
                    "install_tun_service" | "uninstall_tun_service" | "update_tun_service"
                ) {
                    return Some(RpcResponse::err(
                        id,
                        "UNAUTHORIZED",
                        "TUN service installation is UI-only and never triggers UAC from CLI/MCP",
                    ));
                }
                let mode = self.agent_control();
                if !mode.allows_reads() {
                    return Some(RpcResponse::err(
                        id,
                        "AGENT_CONTROL_OFF",
                        "Agent control is Off; enable Read-only or Full in Weir Settings -> SYSTEM.",
                    ));
                }
                if access.requires_full() && !mode.allows_writes() {
                    return Some(RpcResponse::err(
                        id,
                        "AGENT_READ_ONLY",
                        "Agent control is Read-only; this operation requires Full.",
                    ));
                }
                if access.requires_full()
                    && let Some(value) = req.params.get("if_revision")
                {
                    match value.as_u64() {
                        Some(rev) if rev == self.revision => {}
                        Some(rev) => {
                            return Some(RpcResponse::err_data(
                                id,
                                "REVISION_CONFLICT",
                                format!(
                                    "revision conflict: expected {rev}, current {}",
                                    self.revision
                                ),
                                json!({ "revision": self.revision }),
                            ));
                        }
                        None => {
                            return Some(RpcResponse::err(
                                id,
                                "BAD_PARAM",
                                "if_revision must be a non-negative integer",
                            ));
                        }
                    }
                }
                None
            }
            _ => Some(RpcResponse::err(
                id,
                "UNAUTHORIZED",
                "unknown request source",
            )),
        }
    }

    pub(super) fn audit_agent(
        &self,
        source: &str,
        op: &str,
        subject: &str,
        result: &str,
        error_code: Option<&str>,
        if_revision: Option<u64>,
    ) {
        let entry = json!({
            "time": now(),
            "source": source,
            "op": sanitize_external(op, 48),
            "subject": sanitize_external(subject, 120),
            "result": result,
            "error_code": error_code,
            "revision": self.revision,
            "if_revision": if_revision,
        });
        let line = format!("{}\n", serde_json::to_string(&entry).unwrap_or_default());
        let clean = weir_diagnostics::redact_text(&line);
        let _ = weir_diagnostics::append_rotating(
            &self.paths.logs.join("agent-audit.log"),
            clean.as_bytes(),
            AUDIT_MAX_BYTES,
            AUDIT_KEEP_FILES,
        );
    }

    pub(super) fn apply_inflight(&self) -> bool {
        self.profile_apply_inflight || self.config_apply_inflight
    }

    /// Serializes background preflight workers against synchronous config
    /// applies so they cannot race on shared temp or effective config files
    /// or publish a stale result after a newer change.
    pub(super) fn reject_apply_busy(&self, id: u64) -> Option<RpcResponse> {
        self.apply_inflight().then(|| {
            RpcResponse::err(
                id,
                "SUBSCRIPTION_BUSY",
                "another profile or config apply is running",
            )
        })
    }

    pub(super) fn agent_status_value(&self) -> Value {
        let data = self
            .collector
            .as_ref()
            .map(|c| c.snapshot())
            .unwrap_or_default();
        let active = data.proxies.iter().find(|p| p.active);
        let sys = sysproxy_guard::snapshot_for_port(
            &self.paths.sysproxy_receipt,
            self.sysproxy_recovered,
            Some(self.effective_mixed_port()),
        );
        let external_tun = crate::net_conflict::scan_external_tun().unwrap_or_default();
        let config_error = self.config.error.as_ref().map(issue_json);
        json!({
            "version": weir_contract::build_info::DISPLAY_VERSION,
            "build": weir_contract::build_info::build_json(),
            "contract": CONTRACT_VERSION,
            "slot": sanitize_text(&self.slot),
            "last_known_good": sanitize_text(&self.last_known_good),
            "core": {
                "running": self.core_running,
                "healthy": self.healthy,
                "version": sanitize_text(&self.version),
                "meta": self.meta,
            },
            "mode": sanitize_text(&self.mode),
            "system_proxy": {
                "enabled": sys.enabled,
                "owned_by_weir": sys.owned_by_weir,
                "endpoint": sanitize_text(&sys.endpoint),
                "receipt_present": sys.receipt_present,
                "recovered_on_startup": sys.recovered_on_startup,
                "external_proxy_detected": sys.external_proxy_detected,
                "external_proxy_endpoint": sanitize_text(&sys.external_proxy_endpoint),
            },
            "active_node": active.map(|p| sanitize_name(&p.name)),
            "active_group": if data.group.is_empty() {
                Value::Null
            } else {
                Value::String(sanitize_name(&data.group))
            },
            "revision": self.revision,
            "agent_control": self.agent_control().as_str(),
            "config": {
                "verified": self.config.verified,
                "checked_at": sanitize_text(&self.config.checked_at),
                "duration_ms": self.config.duration_ms,
                "reload_count": self.config.reload_count,
                "last_good_at": sanitize_text(&self.config.last_good_at),
                "error": config_error,
            },
            "traffic": {
                "down_bps": (data.traffic_down.max(0.0) * 10.0).round() / 10.0,
                "up_bps": (data.traffic_up.max(0.0) * 10.0).round() / 10.0,
                "connections": data.connections.len(),
                "profile_present": self.paths.active_profile().is_some(),
                "ws_traffic": data.ws_traffic,
                "ws_connections": data.ws_connections,
            },
            "tun": {
                "installed": self.tun_installed,
                "service_running": self.tun_service_running,
                "enabled": self.tun_enabled,
                "wintun_ready": self.tun_wintun_ready,
                "core_pid": self.tun_core_pid,
                "last_error": sanitize_text(&self.tun_last_error),
                "external_tun_detected": !external_tun.is_empty(),
                "external_tun_detail": sanitize_text(
                    &crate::net_conflict::format_adapter_names(&external_tun)
                ),
            },
        })
    }

    pub(super) fn handle_node_detail(&self, id: u64, params: &Value) -> RpcResponse {
        let name = match param_str(params, "name") {
            Ok(Some(value)) if !value.trim().is_empty() && value.chars().count() <= 256 => value,
            Ok(_) => return RpcResponse::err(id, "BAD_PARAM", "name is required"),
            Err(err) => return RpcResponse::err(id, "BAD_PARAM", err),
        };
        let group = match param_str(params, "group") {
            Ok(value) => value.unwrap_or_default(),
            Err(err) => return RpcResponse::err(id, "BAD_PARAM", err),
        };
        let Some(profile) = self.paths.active_profile() else {
            return RpcResponse::err(id, "NOT_FOUND", "no active profile is available");
        };
        let Ok(raw) = fs::read_to_string(&profile) else {
            return RpcResponse::err(id, "NOT_FOUND", "active profile cannot be read");
        };
        let source_file = if self.subscriptions.active_id() == "local-nodes" {
            "local-nodes.json"
        } else {
            "profile.yaml"
        };
        match crate::node_detail::lookup_detail(&raw, name.trim(), group.trim(), source_file) {
            Ok(detail) => match serde_json::to_value(detail) {
                Ok(value) => RpcResponse::ok(id, value),
                Err(_) => RpcResponse::err(id, "INTERNAL", "cannot serialize node detail"),
            },
            Err(_) => RpcResponse::err(
                id,
                "NODE_NOT_FOUND",
                "node is not defined in the active profile",
            ),
        }
    }

    pub(super) fn handle_uwp_exempt(&self, id: u64, params: &Value) -> RpcResponse {
        let target = match param_str(params, "target") {
            Ok(value) => value.filter(|text| !text.trim().is_empty()),
            Err(err) => return RpcResponse::err(id, "BAD_PARAM", err),
        };
        let all = params.get("all").and_then(Value::as_bool).unwrap_or(false);
        let exempt = params
            .get("exempt")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let parsed = match target.as_deref() {
            Some(raw) => match crate::uwp::UwpTarget::parse(raw) {
                Ok(target) => Some(target),
                Err(failure) => return RpcResponse::err(id, failure.code, failure.message),
            },
            None => None,
        };
        if parsed.is_none() && !all {
            return RpcResponse::err(id, "BAD_PARAM", "provide target or all");
        }
        match crate::uwp::system_apply(parsed.as_ref(), all, exempt) {
            Ok(data) => RpcResponse::ok(id, data),
            Err(failure) => RpcResponse::err(id, failure.code, failure.message),
        }
    }

    pub(super) fn handle_node_list(&self, id: u64, params: &Value) -> RpcResponse {
        let region = match param_str(params, "region") {
            Ok(value) => value
                .map(|v| v.trim().to_ascii_uppercase())
                .filter(|v| !v.is_empty()),
            Err(err) => return RpcResponse::err(id, "BAD_PARAM", err),
        };
        let query = match param_str(params, "query") {
            Ok(value) => value
                .map(|v| v.trim().to_lowercase())
                .filter(|v| !v.is_empty()),
            Err(err) => return RpcResponse::err(id, "BAD_PARAM", err),
        };
        if query.as_ref().is_some_and(|q| q.chars().count() > 128) {
            return RpcResponse::err(id, "BAD_PARAM", "query must be at most 128 characters");
        }
        let limit = match param_u64(params, "limit") {
            Ok(Some(value)) if (1..=NODE_LIST_MAX).contains(&value) => value,
            Ok(Some(_)) => {
                return RpcResponse::err(id, "BAD_PARAM", "limit must be between 1 and 100");
            }
            Ok(None) => 20,
            Err(err) => return RpcResponse::err(id, "BAD_PARAM", err),
        };
        let offset = match param_u64(params, "offset") {
            Ok(Some(value)) if value <= 1_000_000 => value,
            Ok(Some(_)) => {
                return RpcResponse::err(id, "BAD_PARAM", "offset must be <= 1000000");
            }
            Ok(None) => 0,
            Err(err) => return RpcResponse::err(id, "BAD_PARAM", err),
        };
        let proxies = self
            .collector
            .as_ref()
            .map(|c| c.snapshot().proxies)
            .unwrap_or_default();
        let filtered: Vec<&ProxyNodeSnapshot> = proxies
            .iter()
            .filter(|proxy| {
                let region_ok = region.as_ref().is_none_or(|wanted| {
                    proxy.region.eq_ignore_ascii_case(wanted)
                        || weir_contract::normalize_region(&proxy.region) == wanted.as_str()
                });
                let query_ok = query.as_ref().is_none_or(|q| {
                    proxy.name.to_lowercase().contains(q)
                        || proxy.group.to_lowercase().contains(q)
                        || proxy.kind.to_lowercase().contains(q)
                });
                region_ok && query_ok
            })
            .collect();
        let total = filtered.len();
        let page: Vec<Value> = filtered
            .iter()
            .skip(offset as usize)
            .take(limit as usize)
            .map(|proxy| {
                json!({
                    "name": sanitize_name(&proxy.name),
                    "group": sanitize_name(&proxy.group),
                    "kind": sanitize_external(&proxy.kind, 32),
                    "region": sanitize_external(&proxy.region, 16),
                    "active": proxy.active,
                    "alive": proxy.alive,
                    "tested": proxy.tested,
                    "latency_ms": proxy.latency_ms,
                })
            })
            .collect();
        RpcResponse::ok(
            id,
            json!({
                "total": total,
                "offset": offset,
                "limit": limit,
                "returned": page.len(),
                "nodes": page,
                "revision": self.revision,
            }),
        )
    }

    pub(super) fn handle_connections_list(&self, id: u64, params: &Value) -> RpcResponse {
        let query = match param_str(params, "query") {
            Ok(value) => value
                .map(|v| v.trim().to_lowercase())
                .filter(|v| !v.is_empty()),
            Err(err) => return RpcResponse::err(id, "BAD_PARAM", err),
        };
        if query.as_ref().is_some_and(|q| q.chars().count() > 128) {
            return RpcResponse::err(id, "BAD_PARAM", "query must be at most 128 characters");
        }
        let limit = match param_u64(params, "limit") {
            Ok(Some(value)) if (1..=CONNECTIONS_MAX).contains(&value) => value,
            Ok(Some(_)) => {
                return RpcResponse::err(id, "BAD_PARAM", "limit must be between 1 and 100");
            }
            Ok(None) => 20,
            Err(err) => return RpcResponse::err(id, "BAD_PARAM", err),
        };
        let data = self
            .collector
            .as_ref()
            .map(|c| c.snapshot())
            .unwrap_or_default();
        let total = data.connections.len();
        let filtered: Vec<_> = data
            .connections
            .iter()
            .filter(|conn| {
                query.as_ref().is_none_or(|q| {
                    conn.host.to_lowercase().contains(q)
                        || conn.process.to_lowercase().contains(q)
                        || conn.rule.to_lowercase().contains(q)
                        || conn.network.to_lowercase().contains(q)
                })
            })
            .collect();
        let matched = filtered.len();
        let page: Vec<Value> = filtered
            .into_iter()
            .take(limit as usize)
            .map(|conn| {
                json!({
                    "id": connection_handle(&conn.id),
                    "host": sanitize_text(&conn.host),
                    "process": sanitize_external(&conn.process, 96),
                    "rule": sanitize_rule(&conn.rule),
                    "network": sanitize_external(&conn.network, 16),
                    "upload": conn.upload,
                    "download": conn.download,
                    "duration_secs": conn.duration_secs,
                })
            })
            .collect();
        RpcResponse::ok(
            id,
            json!({
                "total": total,
                "matched": matched,
                "limit": limit,
                "returned": page.len(),
                "connections": page,
                "revision": self.revision,
            }),
        )
    }

    pub(super) fn handle_config_inspect(&self, id: u64) -> RpcResponse {
        let override_path = self.paths.active_override();
        let file = if override_path == self.paths.override_yaml {
            "runtime\\override.yaml"
        } else {
            "runtime\\override.json"
        };
        let raw = fs::read_to_string(&override_path).unwrap_or_default();
        let parsed = serde_json::from_str::<Value>(&raw).ok();
        let valid_json = parsed.is_some();
        let keys: Vec<String> = parsed
            .as_ref()
            .and_then(Value::as_object)
            .map(|map| map.keys().cloned().collect())
            .unwrap_or_default();
        let digest = Sha256::digest(raw.as_bytes());
        let sha256: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        let redacted = weir_diagnostics::redact_text(&raw);
        let truncated = redacted.chars().count() > 12_000;
        let content = sanitize_external(&redacted, 12_000);
        RpcResponse::ok(
            id,
            json!({
                "file": file,
                "sha256": sha256,
                "valid_json": valid_json,
                "keys": keys,
                "content": content,
                "truncated": truncated,
                "revision": self.revision,
            }),
        )
    }

    pub(super) fn handle_config_validate(&self, id: u64) -> RpcResponse {
        let cfg = self.pipeline_config(self.core_running && self.healthy);
        let report = preflight_active(&self.paths, &self.slot_bin_path(), &cfg);
        RpcResponse::ok(
            id,
            json!({
                "valid": report.valid,
                "issue": report.issue.as_ref().map(issue_json),
                "duration_ms": report.duration_ms,
                "revision": self.revision,
            }),
        )
    }

    pub(super) fn handle_config_patch(&mut self, id: u64, params: &Value) -> RpcResponse {
        for key in ["path", "file", "target", "filename", "source"] {
            if params.get(key).is_some() {
                return RpcResponse::err(
                    id,
                    "FORBIDDEN_PATH",
                    "config patch only manages runtime/override.json; arbitrary paths are not accepted",
                );
            }
        }
        let dry_run = match param_bool(params, "dry_run") {
            Ok(value) => value.unwrap_or(false),
            Err(err) => return RpcResponse::err(id, "BAD_PARAM", err),
        };
        if !dry_run && let Some(busy) = self.reject_apply_busy(id) {
            return busy;
        }
        let Some(partial) = params.get("partial").and_then(Value::as_object) else {
            return RpcResponse::err(id, "BAD_PARAM", "partial must be a JSON object");
        };
        let encoded_len = serde_json::to_string(partial)
            .map(|text| text.len())
            .unwrap_or(usize::MAX);
        if encoded_len > 64 * 1024 {
            return RpcResponse::err(id, "BAD_PARAM", "partial is too large");
        }
        if self.paths.active_override() != self.paths.override_json {
            return RpcResponse::err(
                id,
                "CONFIG_FORMAT",
                "active override is not runtime/override.json; patch is read-only for YAML overrides",
            );
        }
        let current_raw = match fs::read_to_string(&self.paths.override_json) {
            Ok(raw) => raw,
            Err(err) => {
                return RpcResponse::err(
                    id,
                    "CONFIG_REJECTED",
                    format!("cannot read runtime/override.json: {err}"),
                );
            }
        };
        let mut candidate_value: Value = match serde_json::from_str(&current_raw) {
            Ok(value @ Value::Object(_)) => value,
            Ok(_) => {
                return RpcResponse::err(
                    id,
                    "CONFIG_REJECTED",
                    "runtime/override.json must be a JSON object",
                );
            }
            Err(err) => {
                return RpcResponse::err(
                    id,
                    "CONFIG_REJECTED",
                    format!(
                        "runtime/override.json is not valid JSON: {}",
                        sanitize_text(&err.to_string())
                    ),
                );
            }
        };
        let before_obj = candidate_value.as_object().cloned().unwrap_or_default();
        let before_sha = sha256_hex(current_raw.as_bytes());
        merge_patch(&mut candidate_value, &Value::Object(partial.clone()));
        // Structured schema gate before any preflight or write: protected
        // control-plane fields and invalid slots reject with structured errors.
        if let Err(err) = crate::override_doc::validate_document(&candidate_value) {
            let code = if err.code == "PROTECTED_FIELD" {
                "PROTECTED_FIELD"
            } else {
                "CONFIG_REJECTED"
            };
            let details = json!({
                "field": err.field,
                "path": err.path,
                "detail": err.detail,
                "schema_code": err.code,
                "protected_fields": if err.code == "PROTECTED_FIELD" {
                    json!(crate::override_doc::PROTECTED_CONTROL_FIELDS)
                } else {
                    Value::Null
                },
                "applied": false,
                "revision": self.revision,
            });
            return RpcResponse::err_data(id, code, sanitize_text(&err.summary), details);
        }
        let after_obj = candidate_value.as_object().cloned().unwrap_or_default();
        let (added_raw, removed_raw, changed_raw) = diff_keys(&before_obj, &after_obj);
        let changed_any =
            !(added_raw.is_empty() && removed_raw.is_empty() && changed_raw.is_empty());
        let clean_keys = |keys: Vec<String>| -> Vec<String> {
            keys.into_iter()
                .map(|key| sanitize_external(&key, 64))
                .collect()
        };
        let added = clean_keys(added_raw);
        let removed = clean_keys(removed_raw);
        let changed = clean_keys(changed_raw);
        let candidate_text = match serde_json::to_string_pretty(&candidate_value) {
            Ok(text) => format!("{text}\n"),
            Err(err) => {
                return RpcResponse::err(id, "INTERNAL", format!("serialize failed: {err}"));
            }
        };
        let after_sha = sha256_hex(candidate_text.as_bytes());
        let cfg = self.pipeline_config(self.core_running && self.healthy);
        let slot_bin = self.slot_bin_path();
        let report = preflight_override_text(
            &self.paths,
            &slot_bin,
            &candidate_text,
            "override.json",
            false,
            &cfg,
        );
        let diff = json!({
            "added": added,
            "removed": removed,
            "changed": changed,
            "before_sha256": before_sha,
            "after_sha256": after_sha,
        });
        let preflight = json!({
            "valid": report.valid,
            "duration_ms": report.duration_ms,
            "issue": report.issue.as_ref().map(issue_json),
        });
        if dry_run {
            return RpcResponse::ok(
                id,
                json!({
                    "dry_run": true,
                    "valid": report.valid,
                    "changed": changed_any,
                    "applied": false,
                    "diff": diff,
                    "preflight": preflight,
                    "issue": report.issue.as_ref().map(issue_json),
                    "revision": self.revision,
                }),
            );
        }
        if !report.valid {
            let message = report
                .issue
                .as_ref()
                .map(|issue| sanitize_text(&issue.summary))
                .unwrap_or_else(|| "configuration preflight rejected".to_string());
            return RpcResponse::err_data(
                id,
                "CONFIG_REJECTED",
                message,
                json!({
                    "dry_run": false,
                    "valid": false,
                    "changed": changed_any,
                    "applied": false,
                    "diff": diff,
                    "preflight": preflight,
                    "issue": report.issue.as_ref().map(issue_json),
                    "revision": self.revision,
                }),
            );
        }
        if !changed_any {
            return RpcResponse::ok(
                id,
                json!({
                    "dry_run": false,
                    "valid": true,
                    "changed": false,
                    "applied": false,
                    "diff": diff,
                    "preflight": preflight,
                    "issue": null,
                    "revision": self.revision,
                }),
            );
        }
        // Rotate override.json.bak before the atomic replace so every applied
        // patch can be rolled back with `weir override rollback`.
        let backup_path = crate::override_store::backup_path(&self.paths);
        if let Err(err) = write_override_backup_file(&backup_path, &current_raw) {
            return RpcResponse::err(
                id,
                "INTERNAL",
                format!("cannot back up override.json; patch aborted: {err}"),
            );
        }
        let previous_effective_bytes = fs::read(&self.paths.effective_config).ok();
        let previous_last_good_bytes = fs::read(&self.paths.last_good_config).ok();
        if let Err(err) =
            weir_contract::write_bytes_atomic(&self.paths.override_json, candidate_text.as_bytes())
        {
            return RpcResponse::err(id, "INTERNAL", format!("cannot replace override: {err}"));
        }
        let revalidate_result = self.revalidate_config_with_mode(true, true);
        if revalidate_result.is_err() || !self.config.verified {
            let failure = self
                .config
                .error
                .clone()
                .unwrap_or_else(|| ConfigIssueSnapshot {
                    file: "override.json".to_string(),
                    line: 1,
                    column: 1,
                    summary: format!(
                        "override patch rejected: {}",
                        revalidate_result
                            .as_ref()
                            .err()
                            .map(|err| sanitize_text(&err.message))
                            .unwrap_or_else(|| "hot reload rejected".to_string())
                    ),
                    detail:
                        "override patch did not verify; previous override and config were restored"
                            .to_string(),
                });
            if let Err(restore_err) =
                weir_contract::write_bytes_atomic(&self.paths.override_json, current_raw.as_bytes())
            {
                self.log(format!(
                    "override.json rollback failed: {}",
                    sanitize_text(&restore_err.to_string())
                ));
                return RpcResponse::err(
                    id,
                    "INTERNAL",
                    format!("cannot restore override.json after failed patch: {restore_err}"),
                );
            }
            let rollback_result = self.revalidate_config_with_mode(true, true);
            if let Err(err) = rollback_result {
                self.log(format!(
                    "rollback revalidation failed: {}",
                    sanitize_text(&err.message)
                ));
            }
            Self::restore_config_file(
                &self.paths.effective_config,
                previous_effective_bytes.as_deref(),
            );
            Self::restore_config_file(
                &self.paths.last_good_config,
                previous_last_good_bytes.as_deref(),
            );
            self.config.checked_at = now();
            self.config.seq = self.config.seq.saturating_add(1);
            self.config.verified = false;
            self.config.error = Some(failure.clone());
            self.bump_revision();
            let message = sanitize_text(&failure.summary);
            return RpcResponse::err_data(
                id,
                "CONFIG_REJECTED",
                message,
                json!({
                    "dry_run": false,
                    "valid": false,
                    "changed": changed_any,
                    "applied": false,
                    "diff": diff,
                    "preflight": preflight,
                    "issue": Some(issue_json(&failure)),
                    "revision": self.revision,
                }),
            );
        }
        RpcResponse::ok(
            id,
            json!({
                "dry_run": false,
                "valid": true,
                "changed": true,
                "applied": true,
                "diff": diff,
                "preflight": preflight,
                "issue": null,
                "revision": self.revision,
                "reload_count": self.config.reload_count,
            }),
        )
    }

    pub(super) fn handle_diagnostics_export(&self, id: u64, source: &str) -> RpcResponse {
        let out_dir = self.paths.home.join("diagnostics");
        let dpi = if source == "mcp" { "mcp" } else { "cli" };
        match weir_diagnostics::export_bundle(
            &self.paths.home,
            &out_dir,
            weir_contract::build_info::DISPLAY_VERSION,
            dpi,
        ) {
            Ok(path) => {
                let name = path
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| "weir-diagnostics.json".to_string());
                let bytes = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
                RpcResponse::ok(
                    id,
                    json!({
                        "exported": true,
                        "file": format!("runtime\\diagnostics\\{name}"),
                        "name": name,
                        "bytes": bytes,
                        "revision": self.revision,
                    }),
                )
            }
            Err(err) => RpcResponse::err(id, "DIAGNOSTICS", sanitize_text(&err)),
        }
    }

    pub(super) fn agent_control(&self) -> AgentControl {
        let path = self.paths.home.join("settings.json");
        fs::read(path)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
            .and_then(|value| {
                value
                    .get("agent_control")
                    .and_then(Value::as_str)
                    .map(AgentControl::parse)
            })
            .unwrap_or_default()
    }
}
