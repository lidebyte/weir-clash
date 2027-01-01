use super::*;

/// Returns explicit host `GOGC`/`GOMEMLIMIT` values for the normal core.
/// Missing or blank variables are omitted so mihomo keeps native Go runtime
/// defaults unless the host environment explicitly overrides them.
pub(super) fn core_go_runtime_env(
    lookup: impl Fn(&str) -> Option<OsString>,
) -> Vec<(&'static str, OsString)> {
    let mut env = Vec::with_capacity(2);
    for key in ["GOGC", "GOMEMLIMIT"] {
        if let Some(value) = lookup(key)
            && !value.to_string_lossy().trim().is_empty()
        {
            env.push((key, value));
        }
    }
    env
}

pub(super) fn apply_core_go_runtime_env(cmd: &mut Command) -> Vec<(&'static str, OsString)> {
    let overrides = core_go_runtime_env(|key| std::env::var_os(key));
    let env = weir_contract::process_env::child_process_env_pairs(|key| std::env::var_os(key));
    cmd.env_clear().envs(env);
    for (key, value) in &overrides {
        cmd.env(key, value);
    }
    overrides
}

pub(super) fn hash_bytes(bytes: &[u8]) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    bytes.hash(&mut hasher);
    hasher.finish()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct FileStamp {
    pub(super) len: u64,
    pub(super) modified: Option<std::time::SystemTime>,
}

pub(super) fn file_stamp(path: &Path) -> Option<FileStamp> {
    fs::metadata(path).ok().map(|metadata| FileStamp {
        len: metadata.len(),
        modified: metadata.modified().ok(),
    })
}

pub(super) fn cached_file_hash(
    current: Option<FileStamp>,
    cached_stamp: Option<FileStamp>,
    cached_hash: Option<u64>,
    read_hash: impl FnOnce() -> Option<u64>,
) -> (Option<u64>, Option<FileStamp>) {
    if current.is_some() && current == cached_stamp && cached_hash.is_some() {
        return (cached_hash, current);
    }
    match current {
        None => (None, None),
        Some(stamp) => match read_hash() {
            Some(hash) => (Some(hash), Some(stamp)),
            None => (None, None),
        },
    }
}

pub(super) fn watched_file_hash(
    path: &Path,
    cached_stamp: Option<FileStamp>,
    cached_hash: Option<u64>,
) -> (Option<u64>, Option<FileStamp>) {
    let current = file_stamp(path);
    cached_file_hash(current, cached_stamp, cached_hash, || {
        fs::read(path).ok().map(|bytes| hash_bytes(&bytes))
    })
}

pub(super) fn bound_log_file(path: &Path, max_bytes: u64, keep: usize) {
    let over = fs::metadata(path)
        .map(|metadata| metadata.len() > max_bytes)
        .unwrap_or(false);
    if !over {
        return;
    }
    let _ = weir_diagnostics::append_rotating(path, &[], max_bytes, keep);
    if fs::metadata(path)
        .map(|metadata| metadata.len() > max_bytes)
        .unwrap_or(false)
    {
        if let Ok(bytes) = fs::read(path) {
            let start = bytes.len().saturating_sub(128 * 1024);
            let name = path
                .file_name()
                .map(|value| value.to_string_lossy().to_string())
                .unwrap_or_else(|| "mihomo.log".to_string());
            let backup = path.with_file_name(format!("{name}.1"));
            let _ = fs::write(backup, &bytes[start..]);
        }
        if let Ok(file) = OpenOptions::new().write(true).truncate(true).open(path) {
            drop(file);
        }
    }
}

pub(super) static MIHOMO_LOG_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub(super) fn spawn_mihomo_log_reader<R>(mut reader: R, path: std::path::PathBuf)
where
    R: Read + Send + 'static,
{
    let _ = std::thread::Builder::new()
        .name("weir-mihomo-log".into())
        .spawn(move || {
            let mut buf = [0u8; 8192];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        let clean =
                            weir_diagnostics::redact_text(&String::from_utf8_lossy(&buf[..n]));
                        let _guard = MIHOMO_LOG_LOCK
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        let _ = weir_diagnostics::append_rotating(
                            &path,
                            clean.as_bytes(),
                            MIHOMO_LOG_MAX_BYTES,
                            LOG_KEEP_FILES,
                        );
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        });
}

pub(super) fn profile_text_is_object(text: &str) -> bool {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    !text.trim().is_empty()
        && serde_yaml::from_str::<serde_yaml::Value>(text)
            .ok()
            .is_some_and(|value| value.is_mapping())
}

pub(super) fn recover_active_profile(
    paths: &RuntimePaths,
    subscriptions: &SubscriptionManager,
) -> Option<String> {
    let active_profile = paths
        .active_profile()
        .map(|path| (path.clone(), fs::read(&path).ok()));
    if let Some((_, Some(bytes))) = &active_profile
        && let Ok(text) = std::str::from_utf8(bytes)
        && profile_text_is_object(text)
    {
        return None;
    }
    let subscription_state_present =
        subscriptions.has_valid_entries() || !subscriptions.active_id().trim().is_empty();
    let source = subscriptions
        .last_good_for_active()
        .map(|(_, yaml)| yaml)
        .or_else(|| subscriptions.any_saved_yaml().map(|(_, yaml)| yaml))
        .or_else(|| fs::read_to_string(&paths.profile_json).ok())
        .or_else(|| {
            subscription_state_present
                .then(|| fs::read_to_string(paths.run.join("last-good-subscription.yaml")).ok())
                .flatten()
        });
    let source = source?;
    if !profile_text_is_object(&source) {
        return None;
    }
    if let Some((path, Some(bytes))) = active_profile {
        let _ = weir_contract::backup_corrupt_bytes(&path, &bytes);
    }
    match write_private_bytes_atomic(&paths.profile_yaml, source.as_bytes()) {
        Ok(()) => Some("recovered profile.yaml from persisted subscription data".to_string()),
        Err(err) => Some(format!("profile recovery failed: {err}")),
    }
}

pub(super) fn save_runtime_config(paths: &RuntimePaths, cfg: &RuntimeConfig) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(cfg).map_err(|e| e.to_string())?;
    write_private_bytes_atomic(&paths.runtime_file, &bytes).map_err(|e| e.to_string())
}

#[cfg(test)]
pub(super) fn runtime_ports_free(mixed_port: u16, api_port: u16) -> bool {
    if mixed_port == 0 || api_port == 0 || mixed_port == api_port {
        return false;
    }
    let Ok(mixed) = TcpListener::bind(("127.0.0.1", mixed_port)) else {
        return false;
    };
    let Ok(api) = TcpListener::bind(("127.0.0.1", api_port)) else {
        return false;
    };
    drop(api);
    drop(mixed);
    true
}

pub(super) fn existing_core_healthy(cfg: &RuntimeConfig) -> bool {
    let mixed_ok = TcpStream::connect_timeout(
        &std::net::SocketAddr::from(([127, 0, 0, 1], cfg.mixed_port)),
        Duration::from_millis(150),
    )
    .is_ok();
    if !mixed_ok {
        return false;
    }
    mihomo_api::get_version(cfg.api_port, &cfg.secret, Duration::from_millis(350))
        .ok()
        .and_then(|json| json.get("meta").and_then(Value::as_bool))
        .unwrap_or(false)
}

pub(super) fn load_or_create_runtime_with_selection(
    paths: &RuntimePaths,
) -> Result<(RuntimeConfig, MixedPortSelection), String> {
    let existing = fs::read(&paths.runtime_file)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<RuntimeConfig>(&bytes).ok())
        .filter(|cfg| {
            cfg.mixed_port > 0
                && cfg.api_port > 0
                && cfg.mixed_port != cfg.api_port
                && is_lower_hex_64(&cfg.secret)
        });
    let requested = requested_mixed_port(paths);
    if let Some(cfg) = existing.as_ref() {
        // A legacy random high port must migrate back to the stable default
        // range on startup even if an older core still answers on that port.
        let legacy_random_port = requested.is_none()
            && !(weir_contract::config_schema::MIXED_PORT_RANGE_START
                ..=weir_contract::config_schema::MIXED_PORT_RANGE_END)
                .contains(&cfg.mixed_port);
        // An active service-hosted core keeps its ports and runtime secret so
        // bootstrap can adopt it without restarting the tunnel.
        if existing_core_healthy(cfg) && !legacy_random_port {
            let conflict = requested.filter(|port| *port != cfg.mixed_port);
            return Ok((
                cfg.clone(),
                MixedPortSelection {
                    port: cfg.mixed_port,
                    preferred: requested,
                    fallback: conflict.is_some(),
                    conflict,
                    legacy_port: None,
                },
            ));
        }
    }
    let api_port = match existing.as_ref().map(|cfg| cfg.api_port) {
        Some(port)
            if port > 0
                && port != weir_contract::config_schema::DEFAULT_MIXED_PORT
                && requested != Some(port)
                && mixed_port_bindable(port, 0) =>
        {
            port
        }
        _ => pick_free_port()?,
    };
    let selection = select_mixed_port(requested, api_port)?;
    let legacy_mixed_port = existing
        .as_ref()
        .map(|cfg| cfg.mixed_port)
        .filter(|port| *port != selection.port);
    let secret = match existing.as_ref() {
        Some(cfg) => cfg.secret.clone(),
        None => random_secret_hex()?,
    };
    let cfg = RuntimeConfig {
        mixed_port: selection.port,
        api_port,
        secret,
    };
    save_runtime_config(paths, &cfg)?;
    Ok((
        cfg,
        MixedPortSelection {
            legacy_port: legacy_mixed_port,
            ..selection
        },
    ))
}

#[cfg(test)]
pub(super) fn load_or_create_runtime(paths: &RuntimePaths) -> Result<RuntimeConfig, String> {
    load_or_create_runtime_with_selection(paths).map(|(cfg, _)| cfg)
}

pub(super) fn load_or_bootstrap_manifest(paths: &RuntimePaths) -> Result<Manifest, String> {
    let existing_manifest = fs::read(&paths.manifest).ok();
    if let Some(bytes) = existing_manifest.as_deref()
        && let Ok(mut manifest) = serde_json::from_slice::<Manifest>(bytes)
        && manifest.contract == CONTRACT_VERSION
    {
        if manifest.slots.is_empty() {
            for slot in ["slot-a", "slot-b"] {
                if paths.slot_binary_resolved(slot).exists() {
                    manifest.slots.insert(
                        slot.to_string(),
                        SlotInfo {
                            installed_at: now(),
                            ..Default::default()
                        },
                    );
                }
            }
        }
        if !paths.slot_binary_resolved(&manifest.active_slot).exists() {
            if paths.slot_binary_resolved("slot-a").exists() {
                manifest.active_slot = "slot-a".to_string();
            } else if paths.slot_binary_resolved("slot-b").exists() {
                manifest.active_slot = "slot-b".to_string();
            }
        }
        if !paths
            .slot_binary_resolved(&manifest.last_known_good)
            .exists()
        {
            manifest.last_known_good = manifest.active_slot.clone();
        }
        return Ok(manifest);
    }
    if let Some(bytes) = existing_manifest.as_deref() {
        let valid_contract = serde_json::from_slice::<Manifest>(bytes)
            .map(|manifest| manifest.contract == CONTRACT_VERSION)
            .unwrap_or(false);
        if !valid_contract {
            let _ = weir_contract::backup_corrupt_bytes(&paths.manifest, bytes);
        }
    }
    let active = if paths.slot_binary_resolved("slot-a").exists() {
        "slot-a"
    } else if paths.slot_binary_resolved("slot-b").exists() {
        "slot-b"
    } else {
        "slot-a"
    };
    let mut slots = BTreeMap::new();
    for slot in ["slot-a", "slot-b"] {
        if paths.slot_binary_resolved(slot).exists() {
            slots.insert(
                slot.to_string(),
                SlotInfo {
                    version: String::new(),
                    meta: false,
                    installed_at: now(),
                    healthy: false,
                },
            );
        }
    }
    let manifest = Manifest {
        contract: CONTRACT_VERSION,
        active_slot: active.to_string(),
        last_known_good: active.to_string(),
        slots,
        updated_at: now(),
    };
    let bytes = serde_json::to_vec_pretty(&manifest).map_err(|e| e.to_string())?;
    weir_contract::write_bytes_atomic(&paths.manifest, &bytes).map_err(|e| e.to_string())?;
    Ok(manifest)
}

impl Supervisor {
    #[allow(unused_assignments)]
    pub(super) fn probe_existing_core(&self) -> Result<ProbeInfo, ProbeFailure> {
        let started = Instant::now();
        let mut attempts = 0u32;
        let mut last_error = String::new();
        loop {
            attempts += 1;
            let tcp_ok = TcpStream::connect_timeout(
                &std::net::SocketAddr::from(([127, 0, 0, 1], self.effective_mixed_port())),
                Duration::from_millis(150),
            )
            .is_ok();
            match mihomo_api::get_version(
                self.runtime.api_port,
                &self.runtime.secret,
                Duration::from_millis(350),
            ) {
                Ok(json) => {
                    let meta = json.get("meta").and_then(Value::as_bool).unwrap_or(false);
                    if tcp_ok && meta {
                        return Ok(ProbeInfo {
                            version: json
                                .get("version")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string(),
                            meta,
                            probe_ms: started.elapsed().as_millis() as u64,
                            attempts,
                        });
                    }
                    last_error = if tcp_ok {
                        "version endpoint did not report meta=true".to_string()
                    } else {
                        "api port reachable but mixed port not accepting".to_string()
                    };
                }
                Err(err) => {
                    last_error = if tcp_ok {
                        format!("mixed port ready; API not ready: {err}")
                    } else {
                        format!("ports not ready: {err}")
                    };
                }
            }
            let elapsed = started.elapsed();
            if elapsed >= HEALTH_PROBE_LIMIT {
                let reason = if last_error.is_empty() {
                    "health probe timed out".to_string()
                } else {
                    last_error.clone()
                };
                return Err(ProbeFailure {
                    reason: format!("{} after {} attempts", reason, attempts),
                    probe_ms: elapsed.as_millis() as u64,
                    attempts,
                });
            }
            let remaining = HEALTH_PROBE_LIMIT.saturating_sub(elapsed);
            std::thread::sleep(PROBE_INTERVAL.min(remaining));
        }
    }

    /// Binds the built-in GLOBAL selector to the primary proxy group so global
    /// mode actually follows the user's selected node (fresh cores default GLOBAL to DIRECT).
    pub(super) fn bind_global_selector(&self) -> Result<Option<String>, String> {
        let value = mihomo_api::get_proxies(self.runtime.api_port, &self.runtime.secret)?;
        let Some(target) = crate::data_plane::global_selector_target(&value) else {
            return Ok(None);
        };
        mihomo_api::put_proxy(
            self.runtime.api_port,
            &self.runtime.secret,
            "GLOBAL",
            &target,
        )?;
        Ok(Some(target))
    }

    pub(super) fn persist_mode(&self, mode: &str) {
        if let Err(err) = weir_contract::write_bytes_atomic(
            &self.paths.run.join(MODE_STATE_FILE),
            mode.as_bytes(),
        ) {
            self.log(format!("persist mode failed: {err}"));
        }
    }

    pub(super) fn sync_persisted_mode_file(&self, mode: &str) -> Result<(), String> {
        if !self.paths.effective_config.exists() {
            return Ok(());
        }
        let raw = fs::read_to_string(&self.paths.effective_config)
            .map_err(|err| format!("cannot read effective config: {err}"))?;
        let mut value: Value = serde_json::from_str(&raw)
            .map_err(|err| format!("effective config is not valid JSON: {err}"))?;
        let Some(object) = value.as_object_mut() else {
            return Err("effective config root is not an object".to_string());
        };
        object.insert("mode".to_string(), Value::String(mode.to_string()));
        let text = serde_json::to_string_pretty(&value)
            .map_err(|err| format!("cannot serialize effective config: {err}"))?;
        write_private_bytes_atomic(&self.paths.effective_config, text.as_bytes())
            .map_err(|err| format!("cannot write effective config: {err}"))?;
        write_private_bytes_atomic(&self.paths.last_good_config, text.as_bytes())
            .map_err(|err| format!("cannot write last-good config: {err}"))?;
        let _ = crate::tun::protect_private_file(&self.paths.effective_config);
        let _ = crate::tun::protect_private_file(&self.paths.last_good_config);
        Ok(())
    }

    pub(super) fn sync_global_selector_for_stage(&mut self, stage: &str) {
        if self.mode != "global" || !(self.core_running && self.healthy) {
            return;
        }
        match self.bind_global_selector() {
            Ok(Some(target)) => self.log(format!(
                "GLOBAL selector bound to {} after {stage}",
                sanitize_name(&target)
            )),
            Ok(None) => self.log(format!(
                "GLOBAL selector binding skipped after {stage}: no selector group"
            )),
            Err(err) => self.log(format!(
                "GLOBAL selector rebind failed after {stage}: {}",
                sanitize_text(&err)
            )),
        }
    }

    pub(super) fn restart_normal_core(&mut self) {
        let slot = if self.paths.slot_binary_resolved(&self.slot).exists() {
            self.slot.clone()
        } else {
            self.last_known_good.clone()
        };
        match self.spawn_and_probe(&slot) {
            Ok(info) => {
                self.mark_healthy(&slot, &info);
                self.slot = slot.clone();
                self.update_manifest_slot(&slot, true, &info);
                self.log(format!(
                    "normal core resumed slot={} probe_ms={}",
                    slot, info.probe_ms
                ));
            }
            Err(failure) => {
                self.log(format!(
                    "normal core resume failed slot={} reason={}",
                    slot, failure.reason
                ));
            }
        }
    }

    pub(super) fn resume_core_for_explicit_takeover(&mut self) -> Result<(), String> {
        let slot = self.manifest.last_known_good.clone();
        match self.spawn_and_probe(&slot) {
            Ok(info) => {
                self.mark_healthy(&slot, &info);
                self.slot = slot.clone();
                self.update_manifest_slot(&slot, true, &info);
                self.bump_revision();
                self.log(format!(
                    "core resumed before explicit takeover on {slot} in {} ms",
                    info.probe_ms
                ));
                Ok(())
            }
            Err(failure) => Err(failure.reason),
        }
    }

    pub(super) fn flush_dns_cache_best_effort(&self, stage: &str) {
        let ok = tun::flush_dns_cache();
        self.log(format!("{stage} dns flush ok={ok}"));
    }

    pub(super) fn pause_core_with_memory(&mut self) -> Result<(), (&'static str, String)> {
        self.core_paused = true;
        self.standby_core_pending_at = None;
        let system_proxy_enabled = sysproxy_guard::snapshot_for_port(
            &self.paths.sysproxy_receipt,
            self.sysproxy_recovered,
            Some(self.effective_mixed_port()),
        )
        .owned_by_weir;
        let active = TakeoverMode::from_flags(system_proxy_enabled, self.tun_enabled);
        if active == TakeoverMode::None && !(self.core_running && self.healthy) {
            self.log("core pause requested; already paused, takeover memory preserved");
            return Ok(());
        }
        match active {
            TakeoverMode::Tun => {
                if let Err(err) = self.set_tun_enabled(false) {
                    if self.tun_enabled {
                        return Err((err.code, sanitize_text(&err.message)));
                    }
                    // TUN itself is already reclaimed; finish pausing safely so
                    // the host stays direct and the remembered mode is kept.
                    self.log(format!(
                        "TUN reclaimed during pause, normal core restart reported: {}",
                        sanitize_text(&err.message)
                    ));
                }
                self.stop_core();
                self.paused_takeover.remember_on_pause(TakeoverMode::Tun);
                self.bump_revision();
                self.log(
                    "core paused by master switch; TUN reclaimed, paused_takeover=tun remembered",
                );
                Ok(())
            }
            TakeoverMode::SystemProxy => {
                match sysproxy_guard::restore_from_receipt_for_port(
                    &self.paths.sysproxy_receipt,
                    Some(self.effective_mixed_port()),
                ) {
                    Ok(outcome) => {
                        self.log(format!(
                            "system proxy restored for master pause: {}",
                            outcome.detail
                        ));
                    }
                    Err(err) => return Err(("SYSPROXY", sanitize_text(&err))),
                }
                self.stop_core();
                self.paused_takeover
                    .remember_on_pause(TakeoverMode::SystemProxy);
                self.bump_revision();
                self.log(
                    "core paused by master switch; system proxy restored, paused_takeover=system_proxy remembered",
                );
                Ok(())
            }
            TakeoverMode::None => {
                self.stop_core();
                self.paused_takeover.remember_on_pause(TakeoverMode::None);
                self.bump_revision();
                self.log("core paused by master switch; no takeover active (dual stays dual)");
                Ok(())
            }
        }
    }

    /// Master-switch resume: restore core health first, then re-apply the
    /// remembered takeover in one step. If re-enabling that takeover fails,
    /// stay in the healthy core-ready state and surface a warning string.
    pub(super) fn resume_core_with_memory(
        &mut self,
    ) -> Result<Option<String>, (&'static str, String)> {
        if !(self.core_running && self.healthy) {
            let slot = self.manifest.last_known_good.clone();
            match self.spawn_and_probe(&slot) {
                Ok(info) => {
                    self.mark_healthy(&slot, &info);
                    self.slot = slot.clone();
                    self.update_manifest_slot(&slot, true, &info);
                    self.core_paused = false;
                    self.bump_revision();
                    self.log(format!("core resumed on {slot} in {} ms", info.probe_ms));
                }
                Err(failure) => return Err(("PROBE_FAILED", failure.reason)),
            }
        }
        self.core_paused = false;
        let Some(remembered) = self.paused_takeover.take_for_resume() else {
            self.log("core resumed; no paused takeover memory");
            return Ok(None);
        };
        match remembered {
            TakeoverMode::SystemProxy => {
                let endpoint = format!("127.0.0.1:{}", self.effective_mixed_port());
                match sysproxy_guard::enable_system_proxy(
                    &self.paths.sysproxy_receipt,
                    &endpoint,
                    self.effective_mixed_port(),
                ) {
                    Ok(_) => {
                        self.bump_revision();
                        self.log(format!(
                            "core resumed; remembered system proxy restored -> {endpoint}"
                        ));
                        Ok(None)
                    }
                    Err(err) => {
                        let message = format!(
                            weir_text!(
                                "核心已恢复，但系统代理未能自动恢复：{}。已停留在核心就绪状态。",
                                "Core resumed, but the system proxy could not be restored automatically: {}. Staying in core-ready state."
                            ),
                            sanitize_text(&err)
                        );
                        self.log(format!(
                            "auto-resume system proxy failed: {}",
                            sanitize_text(&err)
                        ));
                        self.bump_revision();
                        Ok(Some(sanitize_text(&message)))
                    }
                }
            }
            TakeoverMode::Tun => match self.enable_tun() {
                Ok(()) => {
                    self.bump_revision();
                    self.log("core resumed; remembered TUN restored one-click");
                    Ok(None)
                }
                Err(err) => {
                    if !(self.core_running && self.healthy) {
                        self.restart_normal_core();
                    }
                    let core_ready = self.core_running && self.healthy;
                    let suffix = if core_ready {
                        weir_text!("已停留在核心就绪状态。", "Staying in core-ready state.")
                    } else {
                        weir_text!(
                            "核心正在恢复，请稍候重试。",
                            "Core is recovering; retry shortly."
                        )
                    };
                    let message = format!(
                        weir_text!(
                            "核心已恢复，但虚拟网卡未能自动恢复：{}。{suffix}",
                            "Core resumed, but the virtual adapter could not be restored automatically: {}. {suffix}"
                        ),
                        sanitize_text(&err.message),
                        suffix = suffix
                    );
                    self.log(format!(
                        "auto-resume TUN failed code={} message={} core_ready={core_ready}",
                        err.code,
                        sanitize_text(&err.message)
                    ));
                    self.bump_revision();
                    Ok(Some(sanitize_text(&message)))
                }
            },
            TakeoverMode::None => Ok(None),
        }
    }

    pub(super) fn slot_bin_path(&self) -> std::path::PathBuf {
        if self.paths.slot_binary_resolved(&self.slot).exists() {
            self.paths.slot_binary_resolved(&self.slot)
        } else {
            self.paths.slot_binary_resolved(&self.last_known_good)
        }
    }

    pub(super) fn bump_revision(&mut self) {
        self.revision = self.revision.saturating_add(1);
    }

    pub(super) fn repick_runtime_ports_if_occupied(&mut self) -> Result<(), ProbeFailure> {
        #[cfg(target_os = "windows")]
        let api_busy = matches!(
            mihomo_api::tcp_listener_owner(self.runtime.api_port),
            Ok(Some(_))
        );
        #[cfg(not(target_os = "windows"))]
        let api_busy = false;
        let mixed_busy = TcpStream::connect_timeout(
            &std::net::SocketAddr::from(([127, 0, 0, 1], self.effective_mixed_port)),
            Duration::from_millis(120),
        )
        .is_ok();
        let requested = requested_mixed_port(&self.paths);
        let requested_changed = requested != self.preferred_mixed_port;
        let has_conflict = self.mixed_port_conflict.is_some();
        if !api_busy && !mixed_busy && !requested_changed && !has_conflict {
            return Ok(());
        }
        let fail = |reason: String| ProbeFailure {
            reason,
            probe_ms: 0,
            attempts: 0,
        };
        let api_port = if api_busy || self.runtime.api_port == 0 {
            pick_free_port().map_err(fail)?
        } else {
            self.runtime.api_port
        };
        let selection = select_mixed_port(requested, api_port).map_err(fail)?;
        let old_port = self.effective_mixed_port;
        if old_port != selection.port {
            self.refresh_sysproxy_for_port_change(selection.port);
        }
        self.runtime.mixed_port = selection.port;
        self.runtime.api_port = api_port;
        self.effective_mixed_port = selection.port;
        self.mixed_port_fallback = selection.fallback;
        self.preferred_mixed_port = selection.preferred;
        self.mixed_port_conflict = selection.conflict;
        save_runtime_config(&self.paths, &self.runtime).map_err(fail)?;
        if let Some(conflict) = selection.conflict {
            self.log(format!(
                "requested mixed port {conflict} is occupied; using fallback {}",
                selection.port
            ));
        } else {
            self.log(format!(
                "runtime ports selected mixed={} api={} fallback={}",
                selection.port, api_port, selection.fallback
            ));
        }
        self.last_override_hash = None;
        self.last_profile_hash = None;
        self.last_override_stamp = None;
        self.last_profile_stamp = None;
        let _ = self.revalidate_config_with_mode(true, false);
        self.collector = None;
        let profile_path = self
            .paths
            .active_profile()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        self.collector = Some(DataPlaneCollector::start(
            self.runtime.api_port,
            self.runtime.secret.clone(),
            profile_path,
        ));
        Ok(())
    }

    pub(super) fn spawn_and_probe(&mut self, slot: &str) -> Result<ProbeInfo, ProbeFailure> {
        let bin = self.paths.slot_binary_resolved(slot);
        if !bin.exists() {
            return Err(ProbeFailure {
                reason: format!("core binary missing at {}", bin.display()),
                probe_ms: 0,
                attempts: 0,
            });
        }
        self.stop_core();
        self.repick_runtime_ports_if_occupied()?;
        bound_log_file(&self.paths.mihomo_log, MIHOMO_LOG_MAX_BYTES, LOG_KEEP_FILES);
        let mut cmd = Command::new(&bin);
        cmd.arg("-d")
            .arg(&self.paths.run)
            .arg("-f")
            .arg(&self.paths.effective_config)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let go_env = apply_core_go_runtime_env(&mut cmd);
        if !go_env.is_empty() {
            let summary = go_env
                .iter()
                .map(|(key, value)| format!("{key}={}", value.to_string_lossy()))
                .collect::<Vec<_>>()
                .join(" ");
            self.log(format!("core go runtime environment overrides: {summary}"));
        }
        #[cfg(target_os = "windows")]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000);
        }
        let mut child = match cmd.spawn() {
            Ok(child) => child,
            Err(err) => {
                return Err(ProbeFailure {
                    reason: format!("spawn failed: {err}"),
                    probe_ms: 0,
                    attempts: 0,
                });
            }
        };
        if let Some(stdout) = child.stdout.take() {
            spawn_mihomo_log_reader(stdout, self.paths.mihomo_log.clone());
        }
        if let Some(stderr) = child.stderr.take() {
            spawn_mihomo_log_reader(stderr, self.paths.mihomo_log.clone());
        }
        #[cfg(target_os = "windows")]
        {
            use std::os::windows::io::AsRawHandle as _;
            if self.child_job.is_none() {
                self.child_job = child_job::create_kill_on_close();
                if self.child_job.is_none() {
                    self.log(
                        "warning: could not create child job object; force-kill may orphan core",
                    );
                }
            }
            if let Some(job) = self.child_job
                && !child_job::assign(job, child.as_raw_handle().cast())
            {
                self.log("warning: could not assign core to kill-on-close job object");
            }
        }
        let probe = self.probe_child(&mut child);
        match probe {
            Ok(info) => {
                self.child = Some(child);
                Ok(info)
            }
            Err(failure) => {
                let _ = child.kill();
                let _ = child.wait();
                Err(failure)
            }
        }
    }

    #[allow(unused_assignments)]
    pub(super) fn probe_child(&self, child: &mut Child) -> Result<ProbeInfo, ProbeFailure> {
        let started = Instant::now();
        let mut attempts = 0u32;
        let mut last_error = String::new();
        loop {
            if let Ok(Some(status)) = child.try_wait() {
                return Err(ProbeFailure {
                    reason: format!("core exited before healthy: {status}"),
                    probe_ms: started.elapsed().as_millis() as u64,
                    attempts,
                });
            }
            attempts += 1;
            let tcp_ok = TcpStream::connect_timeout(
                &std::net::SocketAddr::from(([127, 0, 0, 1], self.effective_mixed_port())),
                Duration::from_millis(150),
            )
            .is_ok();
            let mut api_owned_by_child = true;
            #[cfg(target_os = "windows")]
            {
                match mihomo_api::tcp_listener_owner(self.runtime.api_port) {
                    Ok(Some(owner)) if owner == child.id() => {}
                    Ok(Some(owner)) => {
                        return Err(ProbeFailure {
                            reason: format!(
                                "API port {} is owned by unexpected process pid={owner}",
                                self.runtime.api_port
                            ),
                            probe_ms: started.elapsed().as_millis() as u64,
                            attempts,
                        });
                    }
                    Ok(None) => {
                        last_error = format!(
                            "API port {} is not yet owned by the spawned core",
                            self.runtime.api_port
                        );
                        api_owned_by_child = false;
                    }
                    Err(err) => {
                        last_error = format!("cannot verify API port ownership: {err}");
                        api_owned_by_child = false;
                    }
                }
            }
            if api_owned_by_child {
                let version = mihomo_api::get_version(
                    self.runtime.api_port,
                    &self.runtime.secret,
                    Duration::from_millis(350),
                );
                match version {
                    Ok(json) => {
                        let meta = json.get("meta").and_then(Value::as_bool).unwrap_or(false);
                        if tcp_ok && meta {
                            return Ok(ProbeInfo {
                                version: json
                                    .get("version")
                                    .and_then(Value::as_str)
                                    .unwrap_or("")
                                    .to_string(),
                                meta,
                                probe_ms: started.elapsed().as_millis() as u64,
                                attempts,
                            });
                        }
                        if tcp_ok && !meta {
                            last_error = "version endpoint did not report meta=true".to_string();
                        } else {
                            last_error =
                                "api port reachable but mixed port not accepting".to_string();
                        }
                    }
                    Err(err) => {
                        last_error = if tcp_ok {
                            format!("mixed port ready; API not ready: {err}")
                        } else {
                            format!("ports not ready: {err}")
                        };
                    }
                }
            }
            let elapsed = started.elapsed();
            if elapsed >= HEALTH_PROBE_LIMIT {
                let reason = if last_error.is_empty() {
                    "health probe timed out".to_string()
                } else {
                    last_error.clone()
                };
                return Err(ProbeFailure {
                    reason: format!("{} after {} attempts", reason, attempts),
                    probe_ms: elapsed.as_millis() as u64,
                    attempts,
                });
            }
            let remaining = HEALTH_PROBE_LIMIT.saturating_sub(elapsed);
            std::thread::sleep(PROBE_INTERVAL.min(remaining));
        }
    }

    pub(super) fn mark_healthy(&mut self, slot: &str, info: &ProbeInfo) {
        self.core_running = true;
        self.healthy = true;
        self.core_paused = false;
        self.standby_core_pending_at = None;
        self.meta = info.meta;
        self.version = info.version.clone();
        self.slot = slot.to_string();
        self.core_restart_attempts = 0;
        self.next_core_restart_at = None;
        self.core_watchdog_failed = false;
        self.sync_global_selector_for_stage("core healthy");
    }

    pub(super) fn update_manifest_slot(&mut self, slot: &str, healthy: bool, info: &ProbeInfo) {
        let entry = self
            .manifest
            .slots
            .entry(slot.to_string())
            .or_insert_with(|| SlotInfo {
                installed_at: now(),
                ..Default::default()
            });
        entry.version = info.version.clone();
        entry.meta = info.meta;
        entry.healthy = healthy;
    }

    pub(super) fn switch_slot(&mut self, candidate: &str) -> Result<(), String> {
        if !self.paths.slot_binary_resolved(candidate).exists() {
            return Err(format!("candidate binary missing: {}", candidate));
        }
        if self.paused_takeover.clear().is_some() {
            self.log("paused takeover memory cleared by explicit slot switch");
        }
        if self.sysproxy_receipt_owned() {
            let _ = sysproxy_guard::restore_from_receipt_for_port(
                &self.paths.sysproxy_receipt,
                Some(self.effective_mixed_port()),
            );
            self.log("system proxy restored before slot switch");
        }
        let previous_lkg = self.last_known_good.clone();
        self.log(format!(
            "slot upgrade probe started: active={} candidate={} limit={}s",
            self.slot,
            candidate,
            HEALTH_PROBE_LIMIT.as_secs()
        ));
        self.stop_core();
        match self.spawn_and_probe(candidate) {
            Ok(info) => {
                self.mark_healthy(candidate, &info);
                self.last_known_good = candidate.to_string();
                self.update_manifest_slot(candidate, true, &info);
                self.manifest.active_slot = candidate.to_string();
                self.manifest.last_known_good = candidate.to_string();
                let _ = self.manifest.save(&self.paths.manifest);
                self.last_failover = None;
                self.log(format!(
                    "slot {} healthy in {} ms; promoted to last-known-good",
                    candidate, info.probe_ms
                ));
                Ok(())
            }
            Err(failure) => {
                self.log(format!(
                    "slot {} failed 10s health probe after {} ms / {} attempts: {} — rolling back to {}",
                    candidate, failure.probe_ms, failure.attempts, failure.reason, previous_lkg
                ));
                self.manifest
                    .slots
                    .entry(candidate.to_string())
                    .or_insert_with(|| SlotInfo {
                        installed_at: now(),
                        ..Default::default()
                    })
                    .healthy = false;
                self.slot = previous_lkg.clone();
                let failover = FailoverSnapshot {
                    at: now(),
                    from_slot: candidate.to_string(),
                    to_slot: previous_lkg.clone(),
                    reason: failure.reason.clone(),
                    probe_ms: failure.probe_ms,
                    attempts: failure.attempts,
                };
                match self.spawn_and_probe(&previous_lkg) {
                    Ok(info) => {
                        self.mark_healthy(&previous_lkg, &info);
                        self.update_manifest_slot(&previous_lkg, true, &info);
                        self.manifest.active_slot = previous_lkg.clone();
                        self.manifest.last_known_good = previous_lkg.clone();
                        let _ = self.manifest.save(&self.paths.manifest);
                        self.log(format!(
                            "rollback complete: slot {} healthy in {} ms",
                            previous_lkg, info.probe_ms
                        ));
                    }
                    Err(second) => {
                        self.log(format!(
                            "rollback slot {} also failed: {}",
                            previous_lkg, second.reason
                        ));
                    }
                }
                self.last_failover = Some(failover);
                Ok(())
            }
        }
    }

    pub(super) fn stop_core(&mut self) {
        self.delay_runner.cancel_active();
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        self.core_running = false;
        self.healthy = false;
    }
}
