use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum OpAccess {
    Read,
    Preflight,
    Export,
    Write,
}

impl OpAccess {
    pub(super) fn requires_full(self) -> bool {
        self == Self::Write
    }

    pub(super) fn audits(self) -> bool {
        matches!(self, Self::Write | Self::Export)
    }
}

pub(super) fn classify_op(op: &str, params: &Value) -> OpAccess {
    match op {
        "ping" | "snapshot" | "status" | "agent_status" | "tun_status" | "node_list"
        | "connections_list" | "config_inspect" | "config_validate" | "test_delays_status"
        | "node_detail" | "uwp_list" | "resume_check" => OpAccess::Read,
        "config_patch" => {
            if params
                .get("dry_run")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                OpAccess::Preflight
            } else {
                OpAccess::Write
            }
        }
        "diagnostics_export" => OpAccess::Export,
        _ => OpAccess::Write,
    }
}

pub(super) fn maintenance_op(op: &str) -> bool {
    matches!(
        op,
        "ping" | "snapshot" | "status" | "shutdown" | "switch_slot"
    )
}

impl Supervisor {
    pub(super) fn handle_connection(&mut self, mut stream: TcpStream) {
        // Sockets accepted from a non-blocking listener inherit non-blocking mode
        // on Windows. Serve each connection in blocking mode with explicit timeouts.
        let _ = stream.set_nonblocking(false);
        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
        let line = match read_control_line(&mut stream) {
            Ok(line) => line,
            Err(err) => {
                let response = RpcResponse::err(0, "BAD_REQUEST", err);
                let _ = write_line(stream, &response);
                return;
            }
        };
        if line.trim().is_empty() {
            return;
        }
        let request: RpcRequest = match serde_json::from_str(&line) {
            Ok(req) => req,
            Err(err) => {
                let response = RpcResponse::err(0, "BAD_REQUEST", err.to_string());
                let _ = write_line(stream, &response);
                return;
            }
        };
        let response = self.dispatch(request);
        let _ = write_line(stream, &response);
    }

    pub(super) fn dispatch(&mut self, req: RpcRequest) -> RpcResponse {
        let id = req.id;
        if req.v != CONTRACT_VERSION {
            return RpcResponse::err(id, "CONTRACT_VERSION", "unsupported contract version");
        }
        let ui_credential = req.auth == self.ui_token;
        let cli_credential = req.auth == self.token;
        if !ui_credential && !cli_credential {
            return RpcResponse::err(id, "UNAUTHORIZED", "invalid control token");
        }
        if ui_credential && req.source != "ui" {
            return RpcResponse::err(id, "UNAUTHORIZED", "ui credential only allows ui source");
        }
        if cli_credential && req.source == "ui" {
            return RpcResponse::err(id, "UNAUTHORIZED", "ui credential required for ui source");
        }
        let source = req.source.clone();
        let is_agent = matches!(source.as_str(), "cli" | "mcp");
        let access = classify_op(&req.op, &req.params);
        let subject = audit_subject(&req.op, &req.params);
        let if_revision = req.params.get("if_revision").and_then(Value::as_u64);
        let op_name = req.op.clone();
        if let Some(denied) = self.authorize(&req, access) {
            if is_agent {
                let code = denied
                    .error
                    .as_ref()
                    .map(|e| e.code.clone())
                    .unwrap_or_default();
                let result = if matches!(code.as_str(), "AGENT_CONTROL_OFF" | "AGENT_READ_ONLY") {
                    "denied"
                } else if code == "REVISION_CONFLICT" {
                    "conflict"
                } else {
                    "error"
                };
                self.audit_agent(
                    &source,
                    &op_name,
                    &subject,
                    result,
                    Some(&code),
                    if_revision,
                );
            }
            return denied;
        }
        let response = self.execute_request(req);
        if is_agent && access.audits() {
            let (result, error_code) = if response.ok {
                let rejected = op_name == "revalidate_config"
                    && response
                        .data
                        .pointer("/config/verified")
                        .and_then(Value::as_bool)
                        == Some(false);
                if rejected {
                    ("rejected".to_string(), Some("CONFIG_REJECTED".to_string()))
                } else {
                    ("ok".to_string(), None)
                }
            } else {
                let code = response
                    .error
                    .as_ref()
                    .map(|e| e.code.clone())
                    .unwrap_or_else(|| "ERROR".to_string());
                let label = match code.as_str() {
                    "CONFIG_REJECTED" | "CONFIG_FORMAT" => "rejected",
                    _ => "error",
                };
                (label.to_string(), Some(code))
            };
            self.audit_agent(
                &source,
                &op_name,
                &subject,
                &result,
                error_code.as_deref(),
                if_revision,
            );
        }
        response
    }

    pub(super) fn execute_request(&mut self, req: RpcRequest) -> RpcResponse {
        self.harvest_delay_completions();
        let id = req.id;
        match req.op.as_str() {
            "ping" => RpcResponse::ok(
                id,
                json!({ "pong": true, "pid": std::process::id(), "revision": self.revision }),
            ),
            "snapshot" => RpcResponse::ok(id, self.snapshot_value_for_params(&req.params)),
            "status" => RpcResponse::ok(
                id,
                serde_json::to_value(self.tray_status()).unwrap_or(Value::Null),
            ),
            "resume_check" => RpcResponse::ok(id, self.reconcile_after_resume()),
            "agent_status" => RpcResponse::ok(id, self.agent_status_value()),
            "node_list" => self.handle_node_list(id, &req.params),
            "node_detail" => self.handle_node_detail(id, &req.params),
            "uwp_list" => match crate::uwp::system_list() {
                Ok(data) => RpcResponse::ok(id, data),
                Err(failure) => RpcResponse::err(id, failure.code, failure.message),
            },
            "uwp_exempt" => self.handle_uwp_exempt(id, &req.params),
            "uwp_clear" => match crate::uwp::system_clear() {
                Ok(data) => RpcResponse::ok(id, data),
                Err(failure) => RpcResponse::err(id, failure.code, failure.message),
            },
            "connections_list" => self.handle_connections_list(id, &req.params),
            "config_inspect" => self.handle_config_inspect(id),
            "config_validate" => self.handle_config_validate(id),
            "config_patch" => self.handle_config_patch(id, &req.params),
            "diagnostics_export" => self.handle_diagnostics_export(id, &req.source),
            "revalidate_config" => {
                if let Some(busy) = self.reject_apply_busy(id) {
                    return busy;
                }
                self.revalidate_config(true, true);
                RpcResponse::ok(id, self.snapshot_value())
            }
            "set_preferred_mixed_port" => {
                if let Some(busy) = self.reject_apply_busy(id) {
                    return busy;
                }
                let value = match req.params.get("port") {
                    None | Some(Value::Null) => Value::Null,
                    Some(raw) => {
                        let Some(port) = raw
                            .as_u64()
                            .and_then(|number| u16::try_from(number).ok())
                            .filter(|port| {
                                *port
                                    >= weir_contract::config_schema::PREFERRED_MIXED_PORT_MIN as u16
                            })
                        else {
                            return RpcResponse::err(
                                id,
                                "BAD_PARAM",
                                "preferred mixed port must be 1024..=65535 or null",
                            );
                        };
                        json!(port)
                    }
                };
                let previous_setting = crate::settings::read_map_or_empty(&self.paths.home)
                    .get("preferred_mixed_port")
                    .cloned();
                match crate::settings::set_value(&self.paths.home, "preferred_mixed_port", value) {
                    Ok(_) => match self.revalidate_config_with_mode(true, true) {
                        Ok(()) => RpcResponse::ok(id, self.snapshot_value()),
                        Err(err) => {
                            if let Err(restore_err) = crate::settings::set_value(
                                &self.paths.home,
                                "preferred_mixed_port",
                                previous_setting.unwrap_or(Value::Null),
                            ) {
                                self.log(format!(
                                    "preferred port settings rollback failed: {}",
                                    sanitize_text(&restore_err.message)
                                ));
                            }
                            RpcResponse::err(id, err.code, sanitize_text(&err.message))
                        }
                    },
                    Err(err) => RpcResponse::err(id, err.code, sanitize_text(&err.message)),
                }
            }
            "set_mode" => {
                let Some(mode) = req
                    .params
                    .get("mode")
                    .and_then(Value::as_str)
                    .and_then(normalize_mode)
                else {
                    return RpcResponse::err(
                        id,
                        "BAD_PARAM",
                        "mode must be rule, global, or direct",
                    );
                };
                if !(self.core_running && self.healthy) {
                    return RpcResponse::err(id, "CORE_OFFLINE", "core is not healthy");
                }
                let previous_mode = self.mode.clone();
                let previous_effective_bytes = fs::read(&self.paths.effective_config).ok();
                let previous_last_good_bytes = fs::read(&self.paths.last_good_config).ok();
                let mut global_target = None;
                if mode == "global" {
                    match self.bind_global_selector() {
                        Ok(target) => global_target = target,
                        Err(err) => return RpcResponse::err(id, "CORE_API", err),
                    }
                }
                match mihomo_api::patch_configs(
                    self.runtime.api_port,
                    &self.runtime.secret,
                    &json!({ "mode": mode }),
                ) {
                    Ok(()) => {
                        if let Err(err) = self.sync_persisted_mode_file(mode) {
                            let _ = mihomo_api::patch_configs(
                                self.runtime.api_port,
                                &self.runtime.secret,
                                &json!({ "mode": previous_mode }),
                            );
                            return RpcResponse::err(
                                id,
                                "INTERNAL",
                                format!("cannot persist mode to composed configs: {err}"),
                            );
                        }
                        if self.tun_enabled
                            && self.tun_active_owner
                            && let Err(err) = self.sync_tun_runtime_result()
                        {
                            let _ = mihomo_api::patch_configs(
                                self.runtime.api_port,
                                &self.runtime.secret,
                                &json!({ "mode": previous_mode }),
                            );
                            Self::restore_config_file(
                                &self.paths.effective_config,
                                previous_effective_bytes.as_deref(),
                            );
                            Self::restore_config_file(
                                &self.paths.last_good_config,
                                previous_last_good_bytes.as_deref(),
                            );
                            return RpcResponse::err(id, "CORE_API", sanitize_text(&err.message));
                        }
                        self.mode = mode.to_string();
                        self.persist_mode(mode);
                        self.bump_revision();
                        self.log(format!("mode changed to {mode}"));
                        if let Some(target) = global_target {
                            self.log(format!(
                                "GLOBAL selector bound to {}",
                                sanitize_name(&target)
                            ));
                        }
                        RpcResponse::ok(id, self.snapshot_value())
                    }
                    Err(err) => RpcResponse::err(id, "CORE_API", err),
                }
            }
            "set_system_proxy" => {
                let enabled = req
                    .params
                    .get("enabled")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                match self.set_system_proxy_request(enabled) {
                    Ok(()) => RpcResponse::ok(id, self.snapshot_value()),
                    Err((code, message)) => RpcResponse::err(id, code, sanitize_text(&message)),
                }
            }
            "set_core_enabled" => {
                if let Some(busy) = self.reject_apply_busy(id) {
                    return busy;
                }
                let enabled = req
                    .params
                    .get("enabled")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if enabled {
                    match self.resume_core_with_memory() {
                        Ok(warning) => {
                            let mut data = self.snapshot_value();
                            if let Some(warning) = warning
                                && let Some(map) = data.as_object_mut()
                            {
                                map.insert("resume_warning".into(), Value::String(warning));
                            }
                            RpcResponse::ok(id, data)
                        }
                        Err((code, message)) => RpcResponse::err(id, code, sanitize_text(&message)),
                    }
                } else {
                    match self.pause_core_with_memory() {
                        Ok(()) => RpcResponse::ok(id, self.snapshot_value()),
                        Err((code, message)) => RpcResponse::err(id, code, sanitize_text(&message)),
                    }
                }
            }
            "clear_paused_takeover" => {
                if let Some(cleared) = self.paused_takeover.clear() {
                    self.bump_revision();
                    self.log(format!(
                        "paused takeover memory cleared ({}); dual selection restored",
                        cleared.as_str()
                    ));
                }
                RpcResponse::ok(id, self.snapshot_value())
            }
            "switch_slot" => {
                if let Some(busy) = self.reject_apply_busy(id) {
                    return busy;
                }
                let Some(slot) = req
                    .params
                    .get("slot")
                    .and_then(Value::as_str)
                    .and_then(normalize_slot)
                else {
                    return RpcResponse::err(id, "BAD_PARAM", "slot must be slot-a or slot-b");
                };
                if self.tun_enabled {
                    match self.set_tun_enabled(false) {
                        Ok(()) => {}
                        Err(err) => {
                            return RpcResponse::err(id, err.code, sanitize_text(&err.message));
                        }
                    }
                }
                match self.switch_slot(&slot) {
                    Ok(()) => {
                        self.bump_revision();
                        RpcResponse::ok(id, self.snapshot_value())
                    }
                    Err(err) => RpcResponse::err(id, "SWITCH_SLOT", err),
                }
            }
            "select_proxy" => {
                let mut group = req
                    .params
                    .get("group")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let name = req
                    .params
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                if name.is_empty() {
                    return RpcResponse::err(id, "BAD_PARAM", "name is required");
                }
                if group.is_empty() {
                    let proxies = self
                        .collector
                        .as_ref()
                        .map(|c| c.snapshot().proxies)
                        .unwrap_or_default();
                    match proxies.into_iter().find(|p| p.name == name) {
                        Some(found) => group = found.group,
                        None => {
                            return RpcResponse::err(id, "NODE_NOT_FOUND", "no such node");
                        }
                    }
                }
                if group.is_empty() {
                    return RpcResponse::err(id, "BAD_PARAM", "group is required");
                }
                if !(self.core_running && self.healthy) {
                    return RpcResponse::err(id, "CORE_OFFLINE", "core is not healthy");
                }
                match mihomo_api::put_proxy(
                    self.runtime.api_port,
                    &self.runtime.secret,
                    &group,
                    &name,
                ) {
                    Ok(()) => {
                        self.bump_revision();
                        self.log(format!(
                            "proxy selected group={} name={}",
                            sanitize_name(&group),
                            sanitize_name(&name)
                        ));
                        RpcResponse::ok(id, self.snapshot_value())
                    }
                    Err(err) => RpcResponse::err(id, "CORE_API", err),
                }
            }
            "test_delays" => {
                if !(self.core_running && self.healthy) {
                    return RpcResponse::err(id, "CORE_OFFLINE", "core is not healthy");
                }
                let names: Vec<String> = req
                    .params
                    .get("names")
                    .and_then(Value::as_array)
                    .map(|items| {
                        items
                            .iter()
                            .filter_map(Value::as_str)
                            .map(str::to_string)
                            .collect()
                    })
                    .unwrap_or_default();
                let mut names = sanitize_delay_names(names);
                if names.is_empty() {
                    let proxies = self
                        .collector
                        .as_ref()
                        .map(|c| c.snapshot().proxies)
                        .unwrap_or_default();
                    if req.params.get("active").and_then(Value::as_bool) == Some(true) {
                        match proxies
                            .iter()
                            .find(|p| p.active && !weir_contract::is_informational_node(&p.name))
                        {
                            Some(active) => names.push(active.name.clone()),
                            None => {
                                return RpcResponse::err(
                                    id,
                                    "NO_PROXIES",
                                    "no active node is available",
                                );
                            }
                        }
                    } else {
                        names = sanitize_delay_names(proxies.into_iter().map(|p| p.name).collect());
                    }
                }
                if names.is_empty() {
                    return RpcResponse::err(id, "NO_PROXIES", "no proxy nodes are available");
                }
                let tuning = crate::settings::speed_test_settings(&self.paths.home);
                let test_url = req
                    .params
                    .get("url")
                    .and_then(Value::as_str)
                    .filter(|value| !value.trim().is_empty())
                    .map(str::to_string)
                    .or_else(|| tuning.url.clone())
                    .unwrap_or_else(|| self.delay_url.clone());
                let api_port = self.runtime.api_port;
                let secret = self.runtime.secret.clone();
                let timeout_ms = tuning.timeout_ms;
                let concurrency = tuning.concurrency;
                let probe: DelayProbe = std::sync::Arc::new(move |name: &str| {
                    mihomo_api::get_delay(api_port, &secret, name, &test_url, timeout_ms).ok()
                });
                let total = names.len();
                let generation =
                    self.delay_runner
                        .submit_with_concurrency(names, probe, concurrency);
                self.log(format!(
                    "delay test accepted generation={generation} total={total} concurrency={concurrency}"
                ));
                RpcResponse::ok(
                    id,
                    json!({
                        "accepted": true,
                        "running": true,
                        "generation": generation,
                        "total": total,
                        "done": 0,
                        "results": {},
                        "revision": self.revision,
                    }),
                )
            }
            "test_delays_status" => {
                let status = self.delay_runner.status();
                RpcResponse::ok(
                    id,
                    json!({
                        "running": status.running,
                        "cancelled": status.cancelled,
                        "generation": status.generation,
                        "total": status.total,
                        "done": status.done,
                        "batch_seq": status.batch_seq,
                        "results": status.results,
                        "revision": self.revision,
                    }),
                )
            }
            "subscription_add" => {
                let Some(url) = req.params.get("url").and_then(Value::as_str) else {
                    return RpcResponse::err(id, "BAD_PARAM", "url is required");
                };
                let name = req
                    .params
                    .get("name")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                let proxy = self.subscription_proxy();
                match self.subscriptions.start_add(url, name, proxy) {
                    Ok(()) => {
                        self.bump_revision();
                        self.log("subscription download started");
                        RpcResponse::ok(id, json!({ "accepted": true, "busy": true }))
                    }
                    Err(err) => RpcResponse::err(id, "BAD_PARAM", err),
                }
            }
            "subscription_refresh" => {
                let Some(entry_id) = req.params.get("id").and_then(Value::as_str) else {
                    return RpcResponse::err(id, "BAD_PARAM", "id is required");
                };
                let proxy = self.subscription_proxy();
                match self.subscriptions.start_refresh(entry_id, proxy) {
                    Ok(()) => {
                        self.bump_revision();
                        self.log(format!("subscription refresh started id={entry_id}"));
                        RpcResponse::ok(id, json!({ "accepted": true, "busy": true }))
                    }
                    Err(err) => RpcResponse::err(id, "BAD_PARAM", err),
                }
            }
            "local_nodes_import" => {
                let Some(text) = req.params.get("text").and_then(Value::as_str) else {
                    return RpcResponse::err(id, "BAD_PARAM", "text is required");
                };
                if self.apply_inflight() {
                    return RpcResponse::err(
                        id,
                        "SUBSCRIPTION_BUSY",
                        "another profile apply is running",
                    );
                }
                self.subscriptions.clear_notice();
                let prepared = match crate::local_nodes::prepare_import(&self.paths, text) {
                    Ok(prepared) => prepared,
                    Err(err) => {
                        self.subscriptions.note_error(err.clone());
                        return RpcResponse::err(id, "CONFIG_REJECTED", sanitize_text(&err));
                    }
                };
                let cleaned = match self.subscriptions.prepare_local_nodes(&prepared.yaml) {
                    Ok(cleaned) => cleaned,
                    Err(err) => {
                        self.subscriptions.note_error(err.clone());
                        return RpcResponse::err(id, "CONFIG_REJECTED", sanitize_text(&err));
                    }
                };
                let node_count = prepared.nodes.len();
                let worker_yaml = cleaned.yaml.clone();
                let name = weir_text!("我的自建", "Local Nodes").to_string();
                self.spawn_profile_worker(
                    ProfileJob::LocalNodes {
                        name,
                        cleaned,
                        nodes: prepared.nodes,
                    },
                    worker_yaml,
                );
                self.log(format!("local nodes preflight started nodes={node_count}"));
                RpcResponse::ok(
                    id,
                    json!({ "accepted": true, "pending": true, "revision": self.revision }),
                )
            }
            "subscription_import_yaml" => {
                let Some(yaml) = req.params.get("yaml").and_then(Value::as_str) else {
                    return RpcResponse::err(id, "BAD_PARAM", "yaml is required");
                };
                if yaml.len() > 8 * 1024 * 1024 {
                    return RpcResponse::err(id, "BAD_PARAM", "profile file is too large");
                }
                if self.apply_inflight() {
                    return RpcResponse::err(
                        id,
                        "SUBSCRIPTION_BUSY",
                        "another profile apply is running",
                    );
                }
                self.subscriptions.clear_notice();
                let raw_yaml = yaml.to_string();
                let name = req
                    .params
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let cleaned = match self.subscriptions.prepare_local(&name, yaml) {
                    Ok(cleaned) => cleaned,
                    Err(err) => {
                        self.subscriptions.note_error(err.clone());
                        return RpcResponse::err(id, "CONFIG_REJECTED", sanitize_text(&err));
                    }
                };
                let worker_yaml = cleaned.yaml.clone();
                self.spawn_profile_worker(
                    ProfileJob::LocalImport {
                        name,
                        raw_yaml,
                        cleaned,
                    },
                    worker_yaml,
                );
                self.log("local subscription preflight started in background");
                RpcResponse::ok(
                    id,
                    json!({ "accepted": true, "pending": true, "revision": self.revision }),
                )
            }
            "subscription_select" => {
                let Some(entry_id) = req.params.get("id").and_then(Value::as_str) else {
                    return RpcResponse::err(id, "BAD_PARAM", "id is required");
                };
                if self.apply_inflight() {
                    return RpcResponse::err(
                        id,
                        "SUBSCRIPTION_BUSY",
                        "another profile apply is running",
                    );
                }
                let yaml = match self.subscriptions.prepare_select(entry_id) {
                    Ok(yaml) => yaml,
                    Err(err) => return RpcResponse::err(id, "NOT_FOUND", sanitize_text(&err)),
                };
                self.spawn_profile_worker(
                    ProfileJob::Select {
                        id: entry_id.to_string(),
                        yaml: yaml.clone(),
                    },
                    yaml,
                );
                self.log(format!(
                    "subscription switch preflight started id={entry_id}"
                ));
                RpcResponse::ok(
                    id,
                    json!({ "accepted": true, "pending": true, "revision": self.revision }),
                )
            }
            "subscription_delete" => {
                let Some(entry_id) = req.params.get("id").and_then(Value::as_str) else {
                    return RpcResponse::err(id, "BAD_PARAM", "id is required");
                };
                if self.apply_inflight() {
                    return RpcResponse::err(
                        id,
                        "SUBSCRIPTION_BUSY",
                        "another profile apply is running",
                    );
                }
                self.subscriptions.cancel_pending_for(entry_id);
                let plan = match self.subscriptions.plan_delete(entry_id) {
                    Ok(plan) => plan,
                    Err(err) => return RpcResponse::err(id, "NOT_FOUND", sanitize_text(&err)),
                };
                if !plan.was_active() {
                    match self.subscriptions.commit_delete(plan) {
                        Ok(_) => {
                            self.bump_revision();
                            self.log(format!("subscription deleted id={entry_id}"));
                            return RpcResponse::ok(id, self.snapshot_value());
                        }
                        Err(err) => {
                            self.subscriptions.note_error(err.clone());
                            return RpcResponse::err(id, "INTERNAL", sanitize_text(&err));
                        }
                    }
                }
                let tun_was_enabled = self.tun_enabled;
                if tun_was_enabled {
                    match self.set_tun_enabled(false) {
                        Ok(()) => {
                            self.log(format!(
                                "subscription delete transaction disabled TUN id={entry_id}"
                            ));
                        }
                        Err(err) => {
                            self.tun_last_error = err.message.clone();
                            self.log(format!(
                                "TUN disable before subscription delete failed: {} ({})",
                                sanitize_text(&err.message),
                                err.code
                            ));
                            return RpcResponse::err(id, err.code, sanitize_text(&err.message));
                        }
                    }
                }
                if let Some(yaml) = plan.next_yaml().map(str::to_string) {
                    if yaml.trim().is_empty() {
                        self.subscriptions.note_error(
                            "fallback profile is empty; subscription was kept".to_string(),
                        );
                        return RpcResponse::err(
                            id,
                            "CONFIG_REJECTED",
                            "fallback profile is empty; subscription was kept",
                        );
                    }
                    self.spawn_profile_worker(
                        ProfileJob::DeleteCommit {
                            id: entry_id.to_string(),
                            yaml: yaml.clone(),
                            plan,
                            tun_was_enabled,
                        },
                        yaml,
                    );
                    self.log(format!(
                        "subscription delete prepared id={entry_id}; fallback preflight started"
                    ));
                    return RpcResponse::ok(
                        id,
                        json!({ "accepted": true, "pending": true, "revision": self.revision }),
                    );
                }
                match self.subscriptions.commit_delete(plan) {
                    Ok(_) => {
                        self.clear_tun_runtime_state();
                        if !tun_was_enabled {
                            self.config.verified = true;
                            self.config.error = None;
                        }
                        self.bump_revision();
                        self.spawn_active_config_worker(ConfigJobKind::AfterDelete);
                        self.log(format!(
                            "subscription deleted id={entry_id}; TUN stopped before commit; reconciling config"
                        ));
                        RpcResponse::ok(
                            id,
                            json!({ "accepted": true, "pending": true, "revision": self.revision }),
                        )
                    }
                    Err(err) => {
                        self.subscriptions.note_error(err.clone());
                        if tun_was_enabled {
                            let _ = self.set_tun_enabled(true);
                        }
                        RpcResponse::err(id, "INTERNAL", sanitize_text(&err))
                    }
                }
            }
            "subscription_set_auto" => {
                let Some(entry_id) = req.params.get("id").and_then(Value::as_str) else {
                    return RpcResponse::err(id, "BAD_PARAM", "id is required");
                };
                let result = match req
                    .params
                    .get("auto_interval_hours")
                    .and_then(Value::as_u64)
                {
                    Some(hours) => match u16::try_from(hours) {
                        Ok(hours) => self.subscriptions.set_auto_schedule(entry_id, hours),
                        Err(_) => Err(weir_text!(
                            "自动更新周期仅支持关闭、12、24 或 72 小时",
                            "Auto-update interval must be off, 12, 24 or 72 hours"
                        )
                        .to_string()),
                    },
                    None => {
                        let auto = req
                            .params
                            .get("auto_update")
                            .and_then(Value::as_bool)
                            .unwrap_or(true);
                        self.subscriptions.set_auto(entry_id, auto)
                    }
                };
                match result {
                    Ok(()) => {
                        self.bump_revision();
                        RpcResponse::ok(id, self.snapshot_value())
                    }
                    Err(err) => RpcResponse::err(id, "NOT_FOUND", sanitize_text(&err)),
                }
            }
            "subscription_edit" => {
                let Some(entry_id) = req.params.get("id").and_then(Value::as_str) else {
                    return RpcResponse::err(id, "BAD_PARAM", "id is required");
                };
                if self.subscriptions.is_busy() {
                    return RpcResponse::err(
                        id,
                        "SUBSCRIPTION_BUSY",
                        "another subscription task is running",
                    );
                }
                let remark = req.params.get("remark").and_then(Value::as_str);
                let url = req.params.get("url").and_then(Value::as_str);
                match self.subscriptions.update_entry(entry_id, remark, url) {
                    Ok(url_changed) => {
                        self.bump_revision();
                        self.log(format!(
                            "subscription edited id={entry_id} url_changed={url_changed}"
                        ));
                        RpcResponse::ok(id, self.snapshot_value())
                    }
                    Err(err) => RpcResponse::err(id, "BAD_PARAM", sanitize_text(&err)),
                }
            }
            "subscription_clear_notice" => {
                self.subscriptions.clear_notice();
                self.bump_revision();
                RpcResponse::ok(id, self.snapshot_value())
            }
            "app_whitelist_set" => {
                if let Some(busy) = self.reject_apply_busy(id) {
                    return busy;
                }
                let enabled = req
                    .params
                    .get("enabled")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let target_group = req
                    .params
                    .get("target_group")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_string();
                let mut apps: Vec<AppWhitelistEntry> = Vec::new();
                if let Some(items) = req.params.get("apps").and_then(Value::as_array) {
                    for item in items.iter().take(256) {
                        let kind = item.get("kind").and_then(Value::as_str).unwrap_or("name");
                        let value = item.get("value").and_then(Value::as_str).unwrap_or("");
                        match app_whitelist::normalize_entry(kind, value) {
                            Ok(entry) => {
                                if !apps.iter().any(|existing| existing == &entry) {
                                    apps.push(entry);
                                }
                            }
                            Err(err) => {
                                return RpcResponse::err(id, "BAD_PARAM", err);
                            }
                        }
                    }
                }
                let new_cfg = AppWhitelistConfig {
                    enabled,
                    target_group,
                    apps,
                };
                let previous = app_whitelist::load_for(&self.paths);
                if let Err(err) = app_whitelist::save(&self.paths.home, &new_cfg) {
                    return RpcResponse::err(id, "INTERNAL", sanitize_text(&err));
                }
                let _ = self.revalidate_config_with_mode(true, true);
                if let Some(issue) = self.config.error.clone() {
                    let _ = app_whitelist::save(&self.paths.home, &previous);
                    let _ = self.revalidate_config_with_mode(true, true);
                    return RpcResponse::err(id, "CONFIG_REJECTED", sanitize_text(&issue.summary));
                }
                self.bump_revision();
                self.log(format!(
                    "app whitelist updated enabled={} apps={}",
                    new_cfg.enabled,
                    new_cfg.apps.len()
                ));
                RpcResponse::ok(id, self.snapshot_value())
            }
            "connection_close" => {
                let handle = req
                    .params
                    .get("handle")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                let target = if let Some(handle) = handle.clone() {
                    let connections = self
                        .collector
                        .as_ref()
                        .map(|c| c.snapshot().connections)
                        .unwrap_or_default();
                    connections
                        .into_iter()
                        .find(|conn| connection_handle(&conn.id) == handle)
                        .map(|conn| conn.id)
                } else {
                    req.params
                        .get("id")
                        .and_then(Value::as_str)
                        .filter(|id| !id.is_empty())
                        .map(str::to_string)
                };
                let Some(close_id) = target else {
                    let code = if handle.is_some() {
                        "CONNECTION_NOT_FOUND"
                    } else {
                        "BAD_PARAM"
                    };
                    let message = if handle.is_some() {
                        "no active connection matches that handle"
                    } else {
                        "id or handle is required"
                    };
                    return RpcResponse::err(id, code, message);
                };
                if !(self.core_running && self.healthy) {
                    return RpcResponse::err(id, "CORE_OFFLINE", "core is not healthy");
                }
                match mihomo_api::delete_connection(
                    self.runtime.api_port,
                    &self.runtime.secret,
                    &close_id,
                ) {
                    Ok(()) => {
                        self.bump_revision();
                        let returned = handle.unwrap_or_else(|| connection_handle(&close_id));
                        RpcResponse::ok(
                            id,
                            json!({ "closed": returned, "revision": self.revision }),
                        )
                    }
                    Err(err) => RpcResponse::err(id, "CORE_API", err),
                }
            }
            "tun_status" => RpcResponse::ok(
                id,
                json!({ "tun": self.tun_snapshot(), "revision": self.revision }),
            ),
            "set_tun_enabled" => {
                if let Some(busy) = self.reject_apply_busy(id) {
                    return busy;
                }
                let enabled = match param_bool(&req.params, "enabled") {
                    Ok(Some(value)) => value,
                    Ok(None) => {
                        return RpcResponse::err(id, "BAD_PARAM", "enabled must be a boolean");
                    }
                    Err(err) => return RpcResponse::err(id, "BAD_PARAM", err),
                };
                match self.set_tun_enabled(enabled) {
                    Ok(()) => {
                        self.bump_revision();
                        RpcResponse::ok(id, self.snapshot_value())
                    }
                    Err(err) => RpcResponse::err(id, err.code, sanitize_text(&err.message)),
                }
            }
            "install_tun_service" | "update_tun_service" => {
                if self.tun_job_inflight {
                    return RpcResponse::err(
                        id,
                        "TUN_SERVICE_BUSY",
                        "another TUN service operation is running",
                    );
                }
                let kind = if req.op == "update_tun_service" {
                    TunJobKind::Update
                } else {
                    TunJobKind::Install
                };
                if kind == TunJobKind::Update
                    && let Err(err) = self.prepare_tun_service_update()
                {
                    return RpcResponse::err(id, err.code, sanitize_text(&err.message));
                }
                let paths = self.paths.clone();
                let slot_bin = self.slot_bin_path();
                let tx = self.worker_tx.clone();
                let spawned = std::thread::Builder::new()
                    .name("weir-tun-install".into())
                    .spawn(move || {
                        let result = match kind {
                            TunJobKind::Install => tun::install_service(&paths, &slot_bin),
                            TunJobKind::Update => tun::update_service(&paths, &slot_bin),
                            TunJobKind::Uninstall => tun::uninstall_service(&paths),
                        };
                        let _ = tx.send(WorkerEvent::TunFinished { kind, result });
                    });
                if let Err(err) = spawned {
                    return RpcResponse::err(
                        id,
                        "INTERNAL",
                        format!("cannot start TUN worker: {err}"),
                    );
                }
                self.tun_job_inflight = true;
                self.tun_last_error.clear();
                self.log(format!(
                    "tun service {} started in background",
                    if kind == TunJobKind::Update {
                        "update"
                    } else {
                        "install"
                    }
                ));
                RpcResponse::ok(
                    id,
                    json!({ "accepted": true, "pending": true, "revision": self.revision }),
                )
            }
            "uninstall_tun_service" => {
                if let Some(busy) = self.reject_apply_busy(id) {
                    return busy;
                }
                if self.tun_job_inflight {
                    return RpcResponse::err(
                        id,
                        "TUN_SERVICE_BUSY",
                        "another TUN service operation is running",
                    );
                }
                if self.tun_enabled {
                    match self.set_tun_enabled(false) {
                        Ok(()) => {}
                        Err(err) => {
                            return RpcResponse::err(id, err.code, sanitize_text(&err.message));
                        }
                    }
                }
                let paths = self.paths.clone();
                let tx = self.worker_tx.clone();
                let spawned = std::thread::Builder::new()
                    .name("weir-tun-uninstall".into())
                    .spawn(move || {
                        let result = tun::uninstall_service(&paths);
                        let _ = tx.send(WorkerEvent::TunFinished {
                            kind: TunJobKind::Uninstall,
                            result,
                        });
                    });
                if let Err(err) = spawned {
                    return RpcResponse::err(
                        id,
                        "INTERNAL",
                        format!("cannot start TUN worker: {err}"),
                    );
                }
                self.tun_job_inflight = true;
                self.tun_last_error.clear();
                self.log("tun service uninstall started in background");
                RpcResponse::ok(
                    id,
                    json!({ "accepted": true, "pending": true, "revision": self.revision }),
                )
            }
            "shutdown" => {
                self.delay_runner.cancel_active();
                if self.tun_enabled {
                    match tun::stop_clash(&self.paths) {
                        Ok(()) => {
                            self.tun_enabled = false;
                            self.tun_active_owner = false;
                            self.tun_core_pid = None;
                            self.log("TUN stopped for shutdown");
                        }
                        Err(err) => {
                            self.log(format!("TUN stop during shutdown failed: {}", err.message))
                        }
                    }
                }
                match sysproxy_guard::restore_from_receipt_for_port(
                    &self.paths.sysproxy_receipt,
                    Some(self.effective_mixed_port()),
                ) {
                    Ok(outcome) => {
                        self.log(format!(
                            "shutdown system proxy reconciliation: {}",
                            outcome.detail
                        ));
                    }
                    Err(err) => self.log(format!("shutdown system proxy restore failed: {err}")),
                }
                self.log(format!("shutdown dns flush ok={}", tun::flush_dns_cache()));
                self.shutdown_requested = true;
                self.log("shutdown requested over control contract");
                RpcResponse::ok(id, self.snapshot_value())
            }
            "session_end" => {
                self.cleanup_for_session_end();
                RpcResponse::ok(id, json!({ "cleaned": true }))
            }
            other => RpcResponse::err(id, "UNKNOWN_OP", format!("unknown op {other}")),
        }
    }

    pub(super) fn snapshot(&self) -> SupervisorSnapshot {
        self.snapshot_with_query(&DataPlaneQuery::full())
    }

    pub(super) fn snapshot_value_for_params(&self, params: &Value) -> Value {
        let Some(object) = params.as_object() else {
            return self.snapshot_value();
        };
        if !object.contains_key("include_proxies") && !object.contains_key("include_connections") {
            return self.snapshot_value();
        }
        let query = DataPlaneQuery {
            include_proxies: object
                .get("include_proxies")
                .and_then(Value::as_bool)
                .unwrap_or(true),
            include_connections: object
                .get("include_connections")
                .and_then(Value::as_bool)
                .unwrap_or(true),
            proxies_since: object.get("proxies_since").and_then(Value::as_u64),
            connections_since: object.get("connections_since").and_then(Value::as_u64),
        };
        serde_json::to_value(self.snapshot_with_query(&query)).unwrap_or(Value::Null)
    }

    pub(super) fn tray_status(&self) -> TrayStatus {
        TrayStatus {
            core_running: self.core_running,
            healthy: self.healthy,
            version: self.version.clone(),
            tun_enabled: self.tun_enabled,
            system_proxy_owned: sysproxy_guard::snapshot_for_port(
                &self.paths.sysproxy_receipt,
                self.sysproxy_recovered,
                Some(self.effective_mixed_port()),
            )
            .owned_by_weir,
            paused_takeover: self
                .paused_takeover
                .remembered()
                .map(|mode| mode.as_str().to_string()),
        }
    }

    pub(super) fn snapshot_with_query(&self, query: &DataPlaneQuery) -> SupervisorSnapshot {
        let snapshot_started = Instant::now();
        let override_path = self.paths.active_override();
        let snapshot = SupervisorSnapshot {
            contract: CONTRACT_VERSION,
            revision: self.revision,
            supervisor_pid: std::process::id(),
            supervisor_version: weir_contract::build_info::DISPLAY_VERSION.to_string(),
            tray_ready: crate::tray::is_ready(),
            core_running: self.core_running,
            healthy: self.healthy,
            meta: self.meta,
            version: self.version.clone(),
            slot: self.slot.clone(),
            last_known_good: self.last_known_good.clone(),
            mixed_port: self.effective_mixed_port(),
            mixed_port_fallback: self.mixed_port_fallback,
            preferred_mixed_port: self.preferred_mixed_port,
            mixed_port_conflict: self.mixed_port_conflict,
            security_degraded: tun::private_acl_degraded(),
            api_port: self.runtime.api_port,
            mode: self.mode.clone(),
            override_path: override_path.display().to_string(),
            effective_path: self.paths.effective_config.display().to_string(),
            config: self.config.clone(),
            system_proxy: sysproxy_guard::snapshot_for_port(
                &self.paths.sysproxy_receipt,
                self.sysproxy_recovered,
                Some(self.effective_mixed_port()),
            ),
            last_failover: self.last_failover.clone(),
            started_at: self.started_at.clone(),
            updated_at: now(),
            profile_path: self
                .paths
                .active_profile()
                .map(|p| p.display().to_string())
                .unwrap_or_default(),
            tun: self.tun_snapshot(),
            paused_takeover: self
                .paused_takeover
                .remembered()
                .map(|mode| mode.as_str().to_string()),
            data: {
                let mut data = match self.collector.as_ref() {
                    Some(collector) => collector.snapshot_for(query),
                    None => DataPlaneSnapshot {
                        proxies_included: query.include_proxies,
                        connections_included: query.include_connections,
                        ..DataPlaneSnapshot::default()
                    },
                };
                data.delay_test = self.delay_runner.snapshot();
                let live_empty = data.proxies.is_empty() && data.groups.is_empty();
                if query.include_proxies
                    && data.proxies_included
                    && (live_empty || !(self.core_running && self.healthy))
                    && let Some(static_data) = static_data_plane_from_paths(&self.paths)
                {
                    let mut static_data = static_data;
                    static_data.delay_test = data.delay_test;
                    static_data.traffic_down = data.traffic_down;
                    static_data.traffic_up = data.traffic_up;
                    static_data.ws_traffic = data.ws_traffic;
                    static_data.ws_connections = data.ws_connections;
                    static_data.connections = data.connections;
                    static_data.connections_rev = data.connections_rev;
                    static_data.connections_included = data.connections_included;
                    data = static_data;
                }
                data
            },
            subscriptions: self.subscriptions.snapshot(),
            app_whitelist: app_whitelist::load_for(&self.paths).snapshot(),
        };
        if !self
            .startup_logged
            .swap(true, std::sync::atomic::Ordering::AcqRel)
        {
            let timing = self.startup_timing.with_first_snapshot(
                duration_ms(snapshot_started.elapsed()),
                duration_ms(self.startup_started.elapsed()),
            );
            self.log(timing.summary());
        }
        snapshot
    }

    pub(super) fn snapshot_value(&self) -> Value {
        serde_json::to_value(self.snapshot()).unwrap_or(Value::Null)
    }

    pub(super) fn log(&self, message: impl AsRef<str>) {
        let clean = weir_diagnostics::redact_text(message.as_ref());
        let line = format!("[{}] {}\n", now(), clean);
        let _ = weir_diagnostics::append_rotating(
            &self.paths.supervisor_log,
            line.as_bytes(),
            SUPERVISOR_LOG_MAX_BYTES,
            LOG_KEEP_FILES,
        );
    }

    pub fn token(&self) -> &str {
        &self.token
    }

    pub fn ui_token(&self) -> &str {
        &self.ui_token
    }

    pub fn control_port(&self) -> u16 {
        self.control_port
    }
}
