use super::*;

pub(super) fn tun_core_adoption_allowed(alignment: &tun::ServiceAlignment) -> bool {
    !alignment.upgrade_required
}

pub(super) fn tun_service_upgrade_error(alignment: &tun::ServiceAlignment) -> Option<TunError> {
    if !alignment.upgrade_required {
        return None;
    }
    Some(tun::service_upgrade_required_error())
}

impl Supervisor {
    pub(super) fn service_tun_active(&self) -> bool {
        self.tun_enabled && self.tun_active_owner
    }

    pub(super) fn tun_snapshot(&self) -> TunSnapshot {
        let external = crate::net_conflict::scan_external_tun().unwrap_or_default();
        TunSnapshot {
            installed: self.tun_installed,
            service_running: self.tun_service_running,
            enabled: self.tun_enabled,
            service_version: self.tun_service_version.clone(),
            service_upgrade_required: self.tun_service_upgrade_required,
            service_epoch: self.tun_service_epoch,
            bundled_service_version: if self.tun_installed {
                tun::BUNDLED_TUN_SERVICE_VERSION.to_string()
            } else {
                String::new()
            },
            service_alignment: self.tun_service_alignment.clone(),
            core_pid: self.tun_core_pid,
            active_owner: self.tun_active_owner,
            wintun_ready: self.tun_wintun_ready,
            wintun_detail: self.tun_wintun_detail.clone(),
            last_error: self.tun_last_error.clone(),
            external_tun_detected: !external.is_empty(),
            external_tun_detail: crate::net_conflict::format_adapter_names(&external),
        }
    }

    pub(super) fn warn_on_empty_rule_providers(&self, yaml: &str) {
        let Ok(providers) =
            mihomo_api::get_rule_providers(self.runtime.api_port, &self.runtime.secret)
        else {
            return;
        };
        if let Some(warning) = tun::rule_provider_warning(yaml, &providers) {
            self.log(format!("TUN rule provider warning: {warning}"));
        }
    }

    pub(super) fn mark_tun_sync_failure(&mut self, err: &TunError) {
        if tun::is_service_upgrade_required_error(err) {
            self.mark_tun_service_upgrade_required("service upgrade required");
        }
        self.tun_last_error = err.message.clone();
        self.config.checked_at = now();
        self.config.duration_ms = 1;
        self.config.seq = self.config.seq.saturating_add(1);
        self.config.verified = false;
        let detail = sanitize_text(&err.message);
        let summary = format!(
            weir_text!(
                "TUN 运行时配置同步失败：{}",
                "TUN runtime configuration sync failed: {}"
            ),
            detail
        );
        self.config.error = Some(ConfigIssueSnapshot {
            file: "effective_config".to_string(),
            line: 1,
            column: 1,
            summary,
            detail,
        });
        self.bump_revision();
    }

    /// Re-stages the effective config into weir_tun_service and loads the
    /// resulting generation into the live service-hosted core. Returns an
    /// error when staging or the core config reload fails.
    pub(super) fn sync_tun_runtime_result(&mut self) -> Result<(), TunError> {
        let result = self.sync_tun_runtime_inner();
        if let Err(err) = &result {
            self.mark_tun_sync_failure(err);
        }
        result
    }

    pub(super) fn sync_tun_runtime_inner(&mut self) -> Result<(), TunError> {
        let yaml = fs::read_to_string(&self.paths.effective_config).map_err(|err| {
            let message = format!("cannot read effective config for TUN staging: {err}");
            self.tun_last_error = message.clone();
            TunError::new("TUN_STAGE_FAILED", message)
        })?;
        #[cfg(test)]
        if let Some(hook) = self.tun_runtime_hook.as_mut() {
            let port = self.effective_mixed_port;
            if let Err(message) = hook(&self.paths.effective_config, &yaml, port) {
                self.tun_last_error = message.clone();
                return Err(TunError::new("TUN_STAGE_FAILED", message));
            }
            self.tun_core_pid = tun::query_service_status(&self.paths)
                .ok()
                .and_then(|status| status.core_pid);
            self.warn_on_empty_rule_providers(&yaml);
            self.tun_last_error.clear();
            self.log("TUN runtime restaged through test hook");
            return Ok(());
        }
        let core_path = tun::installed_core_path();
        match tun::stage_runtime(&self.paths, &yaml, &core_path.to_string_lossy()) {
            Ok(tun::RuntimeStagingOutcome::Staged { config_path }) => {
                mihomo_api::put_configs(self.runtime.api_port, &self.runtime.secret, &config_path)
                    .map_err(|err| {
                        let message = format!("TUN staged config reload failed: {err}");
                        self.tun_last_error = message.clone();
                        TunError::new("TUN_CONFIG_RELOAD_FAILED", message)
                    })?;
                self.tun_core_pid = tun::query_service_status(&self.paths)
                    .ok()
                    .and_then(|status| status.core_pid);
                self.warn_on_empty_rule_providers(&yaml);
                self.tun_last_error.clear();
                self.log("TUN runtime staged and reloaded into the live core");
                Ok(())
            }
            Ok(tun::RuntimeStagingOutcome::Restarted(_session)) => {
                self.tun_core_pid = tun::query_service_status(&self.paths)
                    .ok()
                    .and_then(|status| status.core_pid);
                self.warn_on_empty_rule_providers(&yaml);
                self.tun_last_error.clear();
                self.log("TUN runtime restaged with a service-side core restart");
                Ok(())
            }
            Err(err) => {
                self.tun_last_error = err.message.clone();
                self.log(format!("TUN runtime staging failed: {}", err.message));
                Err(err)
            }
        }
    }

    pub(super) fn restore_config_file(path: &Path, bytes: Option<&[u8]>) {
        match bytes {
            Some(bytes) => {
                let _ = weir_contract::write_bytes_atomic(path, bytes);
                let _ = crate::tun::protect_private_file(path);
            }
            None => {
                let _ = fs::remove_file(path);
            }
        }
    }

    pub(super) fn wait_for_effective_port_ready(&self, timeout: Duration) -> Result<(), TunError> {
        let deadline = Instant::now() + timeout;
        loop {
            let tcp_ok = TcpStream::connect_timeout(
                &std::net::SocketAddr::from(([127, 0, 0, 1], self.effective_mixed_port())),
                Duration::from_millis(150),
            )
            .is_ok();
            let meta_ok = mihomo_api::get_version(
                self.runtime.api_port,
                &self.runtime.secret,
                Duration::from_millis(350),
            )
            .ok()
            .and_then(|json| json.get("meta").and_then(Value::as_bool))
            .unwrap_or(false);
            if tcp_ok && meta_ok {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(TunError::new(
                    "TUN_PORT_APPLY_FAILED",
                    format!(
                        "TUN core did not listen on 127.0.0.1:{} within {} ms",
                        self.effective_mixed_port(),
                        timeout.as_millis()
                    ),
                ));
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    pub(super) fn apply_tun_runtime_after_port_change(&mut self) -> Result<(), TunError> {
        self.sync_tun_runtime_result()?;
        #[cfg(test)]
        if self.tun_runtime_hook.is_some() {
            return Ok(());
        }
        self.wait_for_effective_port_ready(Duration::from_secs(8))
    }

    /// Composes and writes the effective config for the requested TUN state
    /// without hot reloading the currently running core.
    pub(super) fn apply_composed_config(&mut self, tun_enabled: bool) -> Result<(), TunError> {
        let override_path = self.paths.active_override();
        let slot_bin = self.slot_bin_path();
        let mut cfg = self.pipeline_config(false);
        cfg.tun_enabled = tun_enabled;
        let result = run_pipeline(&self.paths, &slot_bin, &override_path, &cfg);
        self.config.checked_at = now();
        self.config.duration_ms = result.duration_ms.max(1);
        self.config.seq = self.config.seq.saturating_add(1);
        match result.issue {
            Some(issue) => {
                self.config.verified = false;
                let summary = sanitize_text(&issue.summary);
                self.log(format!(
                    "config rejected during TUN transition at {}:{}:{}: {}",
                    issue.file, issue.line, issue.column, summary
                ));
                self.config.error = Some(issue.clone());
                Err(TunError::new(
                    "CONFIG_REJECTED",
                    format!("{}:{}:{} {}", issue.file, issue.line, issue.column, summary),
                ))
            }
            None => {
                self.effective_mixed_port = result.mixed_port.unwrap_or(self.runtime.mixed_port);
                self.config.verified = true;
                self.config.error = None;
                self.config.last_good_at = now();
                Ok(())
            }
        }
    }

    pub(super) fn set_tun_enabled(&mut self, enabled: bool) -> Result<(), TunError> {
        self.delay_runner.cancel_active();
        record_trajectory_event(
            "tun_switch",
            if enabled {
                "tun enable requested"
            } else {
                "tun disable requested"
            },
        );
        if enabled == self.tun_enabled {
            if enabled {
                self.paused_takeover.clear();
            } else if self.paused_takeover.remembered() == Some(TakeoverMode::Tun) {
                self.paused_takeover.clear();
                self.log("paused TUN memory cleared by explicit disable");
            }
            return Ok(());
        }
        if enabled {
            let system_proxy_enabled = sysproxy_guard::snapshot_for_port(
                &self.paths.sysproxy_receipt,
                self.sysproxy_recovered,
                Some(self.effective_mixed_port()),
            )
            .owned_by_weir;
            if let Err(conflict) = crate::takeover::guard_enable_tun(system_proxy_enabled) {
                return Err(TunError::new(conflict.code(), conflict.message()));
            }
            let was_paused = self.paused_takeover.remembered().is_some();
            if !(self.core_running && self.healthy) {
                if was_paused {
                    self.resume_core_for_explicit_takeover().map_err(|reason| {
                        TunError::new(
                            "TUN_START_FAILED",
                            format!(
                                weir_text!("后台核心恢复失败：{}", "Core recovery failed: {}"),
                                sanitize_text(&reason)
                            ),
                        )
                    })?;
                    self.paused_takeover.clear();
                    self.bump_revision();
                } else {
                    return Err(TunError::new(
                        "TUN_START_FAILED",
                        weir_text!(
                            "后台核心尚未就绪，无法开启虚拟网卡",
                            "Core is not ready yet; cannot enable the virtual adapter"
                        ),
                    ));
                }
            }
            let result = self.enable_tun();
            crate::net_conflict::invalidate_external_tun_cache();
            record_trajectory_event(
                "tun_switch",
                if result.is_ok() {
                    "tun enabled"
                } else {
                    "tun enable failed"
                },
            );
            if result.is_ok() {
                self.paused_takeover.clear();
            }
            result
        } else {
            let result = self.disable_tun();
            crate::net_conflict::invalidate_external_tun_cache();
            record_trajectory_event(
                "tun_switch",
                if result.is_ok() {
                    "tun disabled"
                } else {
                    "tun disable failed"
                },
            );
            if result.is_ok() {
                self.paused_takeover.clear();
            }
            result
        }
    }

    pub(super) fn guard_tun_service_for_enable(
        &mut self,
        scm: tun::ScmState,
        alignment: &tun::ServiceAlignment,
    ) -> Result<(), TunError> {
        self.tun_installed = scm.installed;
        self.tun_service_running = scm.running;
        self.apply_tun_alignment(alignment);
        if !scm.installed {
            return Err(TunError::new(
                "TUN_SERVICE_NOT_INSTALLED",
                weir_text!(
                    "Weir TUN 服务尚未安装；请在“设置 → 虚拟网卡（TUN）服务”中安装（需要管理员授权）",
                    "Weir TUN service is not installed; install it in Settings → Virtual adapter (TUN) service (administrator authorization required)"
                ),
            ));
        }
        if !scm.running {
            return Err(TunError::new(
                "TUN_SERVICE_UNAVAILABLE",
                weir_text!(
                    "Weir TUN 服务未运行；请重新安装或启动服务",
                    "Weir TUN service is not running; reinstall or start the service"
                ),
            ));
        }
        if let Some(err) = tun_service_upgrade_error(alignment) {
            return Err(err);
        }
        Ok(())
    }

    pub(super) fn ignore_external_tun_conflict_setting(home: &std::path::Path) -> bool {
        crate::settings::read_map_or_empty(home)
            .get("ignore_external_tun_conflict")
            .and_then(Value::as_bool)
            .unwrap_or(false)
    }

    pub(super) fn external_tun_conflict_gate(
        adapters: &[String],
        ignore_external_tun_conflict: bool,
    ) -> Result<(), TunError> {
        if ignore_external_tun_conflict || adapters.is_empty() {
            return Ok(());
        }
        Err(TunError::new(
            "EXTERNAL_TUN_ACTIVE",
            crate::net_conflict::external_tun_conflict_message(adapters),
        ))
    }

    pub(super) fn enable_tun(&mut self) -> Result<(), TunError> {
        // Strict mutual exclusion: the system proxy must be turned off first.
        let system_proxy_enabled = sysproxy_guard::snapshot_for_port(
            &self.paths.sysproxy_receipt,
            self.sysproxy_recovered,
            Some(self.effective_mixed_port()),
        )
        .owned_by_weir;
        if let Err(conflict) = crate::takeover::guard_enable_tun(system_proxy_enabled) {
            return Err(TunError::new(conflict.code(), conflict.message()));
        }
        if let Ok(ownership) = sysproxy_guard::probe_ownership(self.effective_mixed_port())
            && ownership.external_active
        {
            return Err(TunError::new(
                "EXTERNAL_PROXY_ACTIVE",
                crate::sysproxy_owner::external_proxy_conflict_message(
                    &ownership.external_endpoints,
                ),
            ));
        }
        let ignore_external_tun_conflict =
            Self::ignore_external_tun_conflict_setting(&self.paths.home);
        if ignore_external_tun_conflict {
            self.log("external TUN conflict check bypassed by settings.json coexist preference");
        }
        match crate::net_conflict::scan_external_tun() {
            Ok(adapters) => {
                Self::external_tun_conflict_gate(&adapters, ignore_external_tun_conflict)?;
            }
            Err(err) => self.log(format!(
                "external TUN adapter scan unavailable: {}",
                sanitize_text(&err)
            )),
        }
        let scm = tun::scm_state();
        let alignment = tun::probe_alignment(scm.installed, scm.running);
        self.guard_tun_service_for_enable(scm, &alignment)?;
        tun::ensure_bundled_tun_components()?;
        let (ready, detail) = tun::wintun_self_check(&self.slot_bin_path());
        self.tun_wintun_ready = ready;
        self.tun_wintun_detail = detail.clone();
        if !ready {
            return Err(TunError::new("TUN_WINTUN_UNAVAILABLE", detail));
        }
        if !(self.core_running && self.healthy) {
            return Err(TunError::new(
                "TUN_START_FAILED",
                weir_text!(
                    "后台核心尚未就绪，无法开启虚拟网卡",
                    "Core is not ready yet; cannot enable the virtual adapter"
                ),
            ));
        }
        if let Err(err) = tun::service_protocol() {
            if tun::is_service_upgrade_required_error(&err) {
                self.mark_tun_service_upgrade_required("service upgrade required");
                return Err(err);
            }
            return Err(TunError::new("TUN_SERVICE_UNAVAILABLE", err.message));
        }
        tun::ensure_owner_token(&self.paths)?;
        // Preflight + write the TUN-enabled effective config before touching the live core.
        self.apply_composed_config(true)?;
        // The ProgramData cores directory is ACL-hardened for the service only;
        // a non-elevated client must not stat into it. The service validates
        // the approved core path itself and reports a clear error if missing.
        let core_path = tun::installed_core_path();
        let yaml = match fs::read_to_string(&self.paths.effective_config) {
            Ok(text) => text,
            Err(err) => {
                let _ = self.apply_composed_config(false);
                return Err(TunError::new(
                    "TUN_START_FAILED",
                    format!(
                        weir_text!(
                            "无法读取合成配置: {err}",
                            "Cannot read the composed config: {err}"
                        ),
                        err = err
                    ),
                ));
            }
        };
        let slot = self.slot.clone();
        self.stop_core();
        let core_path_text = core_path.to_string_lossy().to_string();
        if let Err(err) = tun::start_clash(&self.paths, &yaml, &core_path_text) {
            let upgrade_required = tun::is_service_upgrade_required_error(&err);
            self.log(format!(
                "tun start via service failed: {} ({})",
                err.message, err.code
            ));
            self.tun_last_error = err.message.clone();
            if upgrade_required {
                self.mark_tun_service_upgrade_required("service upgrade required");
            }
            let _ = self.apply_composed_config(false);
            self.restart_normal_core();
            self.flush_dns_cache_best_effort("TUN start failure");
            if upgrade_required {
                return Err(err);
            }
            return Err(TunError::new("TUN_START_FAILED", err.message));
        }
        match self.probe_existing_core() {
            Ok(info) => {
                self.tun_enabled = true;
                self.tun_active_owner = true;
                self.tun_core_pid = tun::query_service_status(&self.paths)
                    .ok()
                    .and_then(|status| status.core_pid);
                self.tun_last_error.clear();
                self.mark_healthy(&slot, &info);
                self.warn_on_empty_rule_providers(&yaml);
                self.log(format!(
                    "tun enabled via weir_tun_service version={} probe_ms={}",
                    info.version, info.probe_ms
                ));
                Ok(())
            }
            Err(failure) => {
                let _ = tun::stop_clash(&self.paths);
                std::thread::sleep(Duration::from_millis(500));
                self.flush_dns_cache_best_effort("TUN start failure cleanup");
                self.tun_last_error = failure.reason.clone();
                self.log(format!(
                    "tun core failed probe after {} ms: {}",
                    failure.probe_ms, failure.reason
                ));
                let _ = self.apply_composed_config(false);
                self.restart_normal_core();
                Err(TunError::new(
                    "TUN_START_FAILED",
                    format!(
                        weir_text!(
                            "TUN 内核健康探测失败：{}",
                            "TUN core health probe failed: {}"
                        ),
                        failure.reason
                    ),
                ))
            }
        }
    }

    pub(super) fn disable_tun(&mut self) -> Result<(), TunError> {
        #[cfg(test)]
        if let Some(hook) = self.tun_disable_hook.as_mut() {
            return hook();
        }
        let scm = tun::scm_state();
        self.tun_installed = scm.installed;
        self.tun_service_running = scm.running;
        if let Err(err) = tun::stop_clash(&self.paths) {
            self.tun_last_error = err.message.clone();
            self.log(format!("tun stop failed: {} ({})", err.message, err.code));
            return Err(TunError::new("TUN_STOP_FAILED", err.message));
        }
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            let status = tun::query_service_status(&self.paths).ok();
            let inactive = status
                .as_ref()
                .is_some_and(|status| !status.is_active && status.core_pid.is_none());
            let api_down = mihomo_api::get_version(
                self.runtime.api_port,
                &self.runtime.secret,
                Duration::from_millis(200),
            )
            .is_err();
            if inactive && api_down {
                break;
            }
            if Instant::now() >= deadline {
                self.tun_last_error = weir_text!(
                    "TUN 服务内核未在 8 秒内退出",
                    "TUN service core did not exit within 8 seconds"
                )
                .to_string();
                return Err(TunError::new(
                    "TUN_STOP_FAILED",
                    self.tun_last_error.clone(),
                ));
            }
            std::thread::sleep(Duration::from_millis(150));
        }
        self.tun_enabled = false;
        self.tun_active_owner = false;
        self.tun_core_pid = None;
        self.tun_last_error.clear();
        self.flush_dns_cache_best_effort("TUN disable");
        if let Err(err) = self.apply_composed_config(false) {
            self.log(format!(
                "tun disabled but config compose failed: {}",
                err.message
            ));
            return Err(err);
        }
        self.restart_normal_core();
        if self.core_running && self.healthy {
            self.log("tun disabled; L1 core resumed on normal privileges");
            Ok(())
        } else {
            Err(TunError::new(
                "TUN_STOP_FAILED",
                weir_text!(
                    "TUN 已关闭，但普通权限后台内核重启失败；请检查配置或重启 Weir",
                    "TUN is off, but the normal-privilege core failed to restart; check the config or restart Weir"
                ),
            ))
        }
    }

    pub(super) fn apply_tun_alignment(&mut self, alignment: &tun::ServiceAlignment) {
        let next_version = if self.tun_installed {
            if alignment.installed_version.is_empty() {
                format!("weir-tun-service-ipc v{}", tun::BUNDLED_TUN_SERVICE_VERSION)
            } else {
                alignment.installed_version.clone()
            }
        } else {
            String::new()
        };
        let changed = self.tun_service_version != next_version
            || self.tun_service_epoch != alignment.epoch
            || self.tun_service_upgrade_required != alignment.upgrade_required
            || self.tun_service_alignment != alignment.detail;
        self.tun_service_version = next_version;
        self.tun_service_epoch = alignment.epoch;
        self.tun_service_upgrade_required = alignment.upgrade_required;
        self.tun_service_alignment = alignment.detail.clone();
        if changed {
            self.bump_revision();
        }
        if alignment.upgrade_required {
            self.log(format!(
                "tun service upgrade required: {}",
                sanitize_text(&alignment.detail)
            ));
        }
    }

    pub(super) fn mark_tun_service_upgrade_required(&mut self, detail: &str) {
        let next_detail = if detail.trim().is_empty() {
            self.tun_service_alignment.clone()
        } else {
            detail.to_string()
        };
        if !self.tun_service_upgrade_required || self.tun_service_alignment != next_detail {
            self.tun_service_upgrade_required = true;
            self.tun_service_alignment = next_detail;
            self.bump_revision();
        }
    }

    pub(super) fn refresh_tun_alignment(&mut self) {
        let alignment = tun::probe_alignment(self.tun_installed, self.tun_service_running);
        self.apply_tun_alignment(&alignment);
    }

    pub(super) fn clear_tun_runtime_state(&mut self) {
        self.tun_enabled = false;
        self.tun_active_owner = false;
        self.tun_core_pid = None;
        tun::clear_session(&self.paths);
    }

    pub(super) fn prepare_tun_service_update(&mut self) -> Result<(), TunError> {
        if self.tun_enabled {
            self.set_tun_enabled(false)?;
            self.clear_tun_runtime_state();
            self.bump_revision();
            self.log("TUN disabled before service update");
        }
        Ok(())
    }

    pub(super) fn finish_tun_job(&mut self, kind: TunJobKind, result: Result<String, TunError>) {
        if kind == TunJobKind::Update {
            self.clear_tun_runtime_state();
        }
        match kind {
            TunJobKind::Install | TunJobKind::Update => match result {
                Ok(detail) => {
                    let scm = tun::scm_state();
                    self.tun_installed = scm.installed;
                    self.tun_service_running = scm.running;
                    let (ready, wd) = tun::wintun_self_check(&self.slot_bin_path());
                    self.tun_wintun_ready = ready;
                    self.tun_wintun_detail = wd;
                    self.tun_last_error.clear();
                    self.refresh_tun_alignment();
                    self.log(format!(
                        "tun service {}: {detail}",
                        if kind == TunJobKind::Update {
                            "updated"
                        } else {
                            "installed"
                        }
                    ));
                    self.bump_revision();
                }
                Err(err) => {
                    if kind == TunJobKind::Update {
                        let scm = tun::scm_state();
                        self.tun_installed = scm.installed;
                        self.tun_service_running = scm.running;
                        self.refresh_tun_alignment();
                    }
                    self.tun_last_error = err.message.clone();
                    self.log(format!(
                        "tun service {} failed: {} ({})",
                        if kind == TunJobKind::Update {
                            "update"
                        } else {
                            "install"
                        },
                        err.message,
                        err.code
                    ));
                    self.bump_revision();
                }
            },
            TunJobKind::Uninstall => match result {
                Ok(detail) => {
                    self.tun_installed = false;
                    self.tun_service_running = false;
                    self.tun_core_pid = None;
                    self.tun_active_owner = false;
                    self.tun_last_error.clear();
                    self.log(format!("tun service uninstalled: {detail}"));
                    self.bump_revision();
                }
                Err(err) => {
                    self.tun_last_error = err.message.clone();
                    self.log(format!(
                        "tun service uninstall failed: {} ({})",
                        err.message, err.code
                    ));
                    self.bump_revision();
                }
            },
        }
    }
}
