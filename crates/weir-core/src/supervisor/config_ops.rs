use super::*;

impl Supervisor {
    pub(super) fn pipeline_config(&self, core_running: bool) -> PipelineConfig {
        let core_running = core_running && !self.service_tun_active();
        PipelineConfig {
            mixed_port: self.effective_mixed_port,
            api_port: self.runtime.api_port,
            secret: self.runtime.secret.clone(),
            mode: self.mode.clone(),
            log_level: crate::settings::effective_log_level(&self.paths.home),
            core_running,
            tun_enabled: self.tun_enabled,
            lock_mixed_port: self.mixed_port_fallback
                || crate::settings::preferred_mixed_port(&self.paths.home).is_some(),
        }
    }

    /// Proxy listener port: a controlled `overrides.mixed-port` wins over the
    /// randomly selected runtime port so system proxy and probes stay aligned.
    pub(super) fn effective_mixed_port(&self) -> u16 {
        self.effective_mixed_port
    }

    pub(super) fn subscription_proxy(&self) -> Option<String> {
        if self.core_running && self.healthy {
            Some(format!("http://127.0.0.1:{}", self.effective_mixed_port()))
        } else {
            None
        }
    }

    pub(super) fn revalidate_config(&mut self, force: bool, _from_watcher: bool) {
        if let Err(err) = self.revalidate_config_with_mode(force, true) {
            self.log(format!("config revalidation failed: {}", err.message));
        }
    }

    pub(super) fn restore_port_state(
        &mut self,
        runtime_port: u16,
        effective: u16,
        fallback: bool,
        preferred: Option<u16>,
        conflict: Option<u16>,
    ) {
        self.runtime.mixed_port = runtime_port;
        self.effective_mixed_port = effective;
        self.mixed_port_fallback = fallback;
        self.preferred_mixed_port = preferred;
        self.mixed_port_conflict = conflict;
        if let Err(err) = save_runtime_config(&self.paths, &self.runtime) {
            self.log(format!("persist restored mixed port failed: {err}"));
        }
        self.refresh_sysproxy_for_port_change(effective);
    }

    pub(super) fn reconcile_requested_mixed_port(&mut self) -> bool {
        let requested = requested_mixed_port(&self.paths);
        if requested == self.preferred_mixed_port && self.mixed_port_conflict.is_none() {
            return false;
        }
        use weir_contract::config_schema::DEFAULT_MIXED_PORT;
        let old = self.effective_mixed_port;
        if requested == Some(old) {
            self.preferred_mixed_port = requested;
            self.mixed_port_fallback = false;
            self.mixed_port_conflict = None;
            return false;
        }
        if requested.is_none() && old == DEFAULT_MIXED_PORT && self.core_running && self.healthy {
            self.preferred_mixed_port = None;
            self.mixed_port_fallback = false;
            self.mixed_port_conflict = None;
            return false;
        }
        let selection = match select_mixed_port(requested, self.runtime.api_port) {
            Ok(selection) => selection,
            Err(err) => {
                self.log(format!("mixed port selection failed: {err}"));
                return false;
            }
        };
        let changed = selection.port != old;
        self.preferred_mixed_port = selection.preferred;
        self.mixed_port_fallback = selection.fallback;
        self.mixed_port_conflict = selection.conflict;
        if let Some(conflict) = selection.conflict {
            self.log(format!(
                "requested mixed port {conflict} is occupied; using fallback {}",
                selection.port
            ));
        }
        if !changed {
            return false;
        }
        self.refresh_sysproxy_for_port_change(selection.port);
        self.runtime.mixed_port = selection.port;
        self.effective_mixed_port = selection.port;
        if let Err(err) = save_runtime_config(&self.paths, &self.runtime) {
            self.log(format!("persist selected mixed port failed: {err}"));
        }
        true
    }

    pub(super) fn revalidate_config_with_mode(
        &mut self,
        force: bool,
        allow_hot_reload: bool,
    ) -> Result<(), TunError> {
        let override_path = self.paths.active_override();
        let override_stamp = file_stamp(&override_path);
        let override_read = fs::read(&override_path).ok();
        let override_text = override_read
            .as_deref()
            .and_then(|bytes| std::str::from_utf8(bytes).ok());
        let hash = hash_bytes(override_read.as_deref().unwrap_or(&[]));
        let profile_path = self.paths.active_profile();
        let profile_stamp = profile_path.as_deref().and_then(file_stamp);
        let profile_read = profile_path
            .as_deref()
            .and_then(|profile| fs::read(profile).ok());
        let profile_text = profile_read
            .as_deref()
            .and_then(|bytes| std::str::from_utf8(bytes).ok());
        let profile_hash = profile_read.as_deref().map(hash_bytes);
        if !force && self.last_override_hash == Some(hash) && self.last_profile_hash == profile_hash
        {
            return Ok(());
        }
        self.last_override_hash = Some(hash);
        self.last_profile_hash = profile_hash;
        self.last_override_stamp = override_stamp;
        self.last_profile_stamp = if profile_hash.is_some() {
            profile_stamp
        } else {
            None
        };

        let previous_runtime_port = self.runtime.mixed_port;
        let previous_effective = self.effective_mixed_port;
        let previous_fallback = self.mixed_port_fallback;
        let previous_preferred = self.preferred_mixed_port;
        let previous_conflict = self.mixed_port_conflict;
        let previous_effective_bytes = fs::read(&self.paths.effective_config).ok();
        let previous_last_good_bytes = fs::read(&self.paths.last_good_config).ok();
        let port_changed = self.reconcile_requested_mixed_port();
        let was_running = self.core_running && self.healthy && !self.tun_enabled;

        let slot_bin = self.slot_bin_path();
        let hot_reload_core =
            hot_reload_allowed(allow_hot_reload, self.core_running, self.healthy) && !port_changed;
        let cfg = self.pipeline_config(hot_reload_core);
        let result = run_pipeline_preloaded(
            &self.paths,
            &slot_bin,
            &override_path,
            override_text,
            profile_text,
            &cfg,
        );
        let hot_reloaded = result.hot_reloaded;
        self.config.checked_at = now();
        self.config.duration_ms = result.duration_ms.max(1);
        self.config.seq = self.config.seq.saturating_add(1);
        match result.issue {
            Some(issue) => {
                self.restore_port_state(
                    previous_runtime_port,
                    previous_effective,
                    previous_fallback,
                    previous_preferred,
                    previous_conflict,
                );
                self.config.verified = false;
                let summary = sanitize_text(&issue.summary);
                self.log(format!(
                    "config rejected at {}:{}:{}: {} ({} ms) — previous healthy config stays active",
                    issue.file, issue.line, issue.column, summary, self.config.duration_ms
                ));
                self.config.error = Some(issue);
                Err(TunError::new("CONFIG_REJECTED", summary))
            }
            None => {
                if result.hot_reloaded {
                    self.config.reload_count = self.config.reload_count.saturating_add(1);
                }
                self.effective_mixed_port = result.mixed_port.unwrap_or(self.runtime.mixed_port);
                self.config.verified = true;
                self.config.error = None;
                self.config.last_good_at = now();
                if port_changed && self.tun_enabled && self.tun_active_owner {
                    if let Err(err) = self.apply_tun_runtime_after_port_change() {
                        self.restore_port_state(
                            previous_runtime_port,
                            previous_effective,
                            previous_fallback,
                            previous_preferred,
                            previous_conflict,
                        );
                        if let Some(bytes) = previous_effective_bytes.as_deref() {
                            let _ = weir_contract::write_bytes_atomic(
                                &self.paths.effective_config,
                                bytes,
                            );
                            let _ = crate::tun::protect_private_file(&self.paths.effective_config);
                        }
                        if let Some(bytes) = previous_last_good_bytes.as_deref() {
                            let _ = weir_contract::write_bytes_atomic(
                                &self.paths.last_good_config,
                                bytes,
                            );
                            let _ = crate::tun::protect_private_file(&self.paths.last_good_config);
                        }
                        self.log(format!(
                            "TUN mixed port apply failed; restored {}: {}",
                            previous_effective,
                            sanitize_text(&err.message)
                        ));
                        if let Err(resync) = self.sync_tun_runtime_result() {
                            self.log(format!(
                                "TUN runtime resync after rollback failed: {}",
                                sanitize_text(&resync.message)
                            ));
                        }
                        return Err(err);
                    }
                } else if port_changed && was_running {
                    self.log(format!(
                        "mixed port changed to {}; restarting core",
                        self.effective_mixed_port
                    ));
                    self.restart_normal_core();
                }
                if self.tun_enabled
                    && self.tun_active_owner
                    && !port_changed
                    && let Err(err) = self.sync_tun_runtime_result()
                {
                    Self::restore_config_file(
                        &self.paths.effective_config,
                        previous_effective_bytes.as_deref(),
                    );
                    Self::restore_config_file(
                        &self.paths.last_good_config,
                        previous_last_good_bytes.as_deref(),
                    );
                    self.log(format!(
                        "TUN runtime sync failed after config reload; restored effective config: {}",
                        sanitize_text(&err.message)
                    ));
                    return Err(err);
                }
                self.bump_revision();
                if self.delay_runner.cancel_active() {
                    self.log("active delay test cancelled after config reload");
                }
                self.log(format!(
                    "config verified in {} ms (hot_reloaded={})",
                    self.config.duration_ms, hot_reloaded
                ));
                self.sync_global_selector_for_stage("config reload");
                Ok(())
            }
        }
    }
}
