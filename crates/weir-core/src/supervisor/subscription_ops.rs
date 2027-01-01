use super::*;

impl Supervisor {
    pub(super) fn maybe_auto_refresh_subscription(&mut self) {
        if self.subscriptions.is_busy() {
            return;
        }
        let proxy = self.subscription_proxy();
        match self.subscriptions.start_auto_refresh(proxy) {
            Ok(Some(entry_id)) => {
                self.log(format!("subscription auto refresh started id={entry_id}"));
            }
            Ok(None) => {}
            Err(error) => {
                self.log(format!(
                    "subscription auto refresh failed to start: {}",
                    sanitize_external(&error, 160)
                ));
            }
        }
    }

    pub(super) fn harvest_worker_events(&mut self) {
        loop {
            match self.worker_rx.try_recv() {
                Ok(WorkerEvent::ProfilePrepared { job, result }) => {
                    self.profile_apply_inflight = false;
                    self.finish_profile_job(*job, result);
                }
                Ok(WorkerEvent::ConfigPrepared { kind, result }) => {
                    self.config_apply_inflight = false;
                    self.finish_config_job(kind, result);
                }
                Ok(WorkerEvent::TunFinished { kind, result }) => {
                    self.tun_job_inflight = false;
                    self.finish_tun_job(kind, result);
                }
                Err(TryRecvError::Empty) | Err(TryRecvError::Disconnected) => break,
            }
        }
    }

    pub(super) fn spawn_profile_worker(&mut self, job: ProfileJob, yaml: String) {
        if self.apply_inflight() {
            self.fail_profile_job(
                job,
                "another profile or config apply is running".to_string(),
            );
            return;
        }
        let paths = self.paths.clone();
        let slot_bin = self.slot_bin_path();
        let cfg = self.pipeline_config(false);
        let tx = self.worker_tx.clone();
        let worker_job = job.clone();
        let spawned = std::thread::Builder::new()
            .name("weir-profile-preflight".into())
            .spawn(move || {
                let result = prepare_profile_text_result(&paths, &slot_bin, &yaml, &cfg);
                let _ = tx.send(WorkerEvent::ProfilePrepared {
                    job: Box::new(worker_job),
                    result,
                });
            });
        match spawned {
            Ok(_) => self.profile_apply_inflight = true,
            Err(err) => self.fail_profile_job(job, format!("cannot start profile worker: {err}")),
        }
    }

    pub(super) fn spawn_active_config_worker(&mut self, kind: ConfigJobKind) {
        if self.apply_inflight() {
            return;
        }
        let paths = self.paths.clone();
        let slot_bin = self.slot_bin_path();
        let cfg = self.pipeline_config(false);
        let tx = self.worker_tx.clone();
        let spawned = std::thread::Builder::new()
            .name("weir-config-preflight".into())
            .spawn(move || {
                let override_path = paths.active_override();
                let result = prepare_active_config(&paths, &slot_bin, &override_path, &cfg);
                let _ = tx.send(WorkerEvent::ConfigPrepared { kind, result });
            });
        match spawned {
            Ok(_) => self.config_apply_inflight = true,
            Err(err) => self.log(format!("cannot start config worker: {err}")),
        }
    }

    pub(super) fn preflight_rejected_message(issue: &ConfigIssueSnapshot) -> String {
        format!(
            weir_text!(
                "mihomo -t 预检未通过：{}；已保留上一份可用配置",
                "mihomo -t preflight failed: {}; the last-good profile was kept"
            ),
            sanitize_text(&issue.summary)
        )
    }

    pub(super) fn fail_profile_job(&mut self, job: ProfileJob, err: String) {
        match job {
            ProfileJob::Subscription {
                job: pending_job, ..
            } => {
                self.subscriptions
                    .record_failure(Some(&pending_job), err.clone());
                self.log(format!(
                    "subscription apply failed id={} reason={}",
                    pending_job.id,
                    sanitize_text(&err)
                ));
            }
            ProfileJob::LocalImport { .. } | ProfileJob::LocalNodes { .. } => {
                self.subscriptions.note_error(err.clone());
                self.log(format!(
                    "local subscription rejected: {}",
                    sanitize_text(&err)
                ));
            }
            ProfileJob::Select { id, .. } => {
                self.subscriptions.note_error(err.clone());
                self.log(format!(
                    "subscription switch failed id={id}: {}",
                    sanitize_text(&err)
                ));
            }
            ProfileJob::DeleteCommit {
                id,
                plan,
                tun_was_enabled,
                ..
            } => {
                self.subscriptions.note_error(err.clone());
                self.log(format!(
                    "subscription delete fallback failed id={id}: {}; store preserved",
                    sanitize_text(&err)
                ));
                if tun_was_enabled && let Err(restore) = self.set_tun_enabled(true) {
                    self.log(format!(
                        "TUN re-enable after failed subscription delete rollback failed: {}",
                        sanitize_text(&restore.message)
                    ));
                }
                let _ = plan;
            }
        }
    }

    pub(super) fn finish_profile_job(
        &mut self,
        job: ProfileJob,
        result: Result<PreparedConfig, ConfigIssueSnapshot>,
    ) {
        let empty_before =
            !(self.core_running && self.healthy) && self.paths.active_profile().is_none();
        if let ProfileJob::Subscription {
            job: pending_job,
            fetched,
            affects_active: false,
        } = &job
        {
            match result {
                Ok(_) => {
                    let skipped = fetched.cleaned.skipped_count();
                    let total = fetched.cleaned.total_proxies;
                    let id = pending_job.id.clone();
                    let name_hint = pending_job.name_hint.clone();
                    let fetched_owned = fetched.clone();
                    let pending_owned = pending_job.clone();
                    if let Err(err) = self
                        .subscriptions
                        .commit_success(&pending_owned, fetched_owned)
                    {
                        self.subscriptions
                            .note_error(format!("cannot persist subscription: {err}"));
                        self.log(format!(
                            "subscription persist failed id={} error={}",
                            id,
                            sanitize_text(&err)
                        ));
                        return;
                    }
                    self.bump_revision();
                    self.log(format!(
                        "subscription applied id={} name={} nodes={} skipped={} active=false",
                        id,
                        sanitize_name(&name_hint),
                        total,
                        skipped
                    ));
                }
                Err(issue) => {
                    let err = Self::preflight_rejected_message(&issue);
                    self.fail_profile_job(job, err);
                }
            }
            return;
        }
        let composed = match result {
            Ok(composed) => composed,
            Err(issue) => {
                let err = Self::preflight_rejected_message(&issue);
                self.fail_profile_job(job, err);
                return;
            }
        };
        let composed_text = composed.text;
        let composed_mixed_port = composed.mixed_port;
        let yaml = match &job {
            ProfileJob::Subscription { fetched, .. } => fetched.cleaned.yaml.clone(),
            ProfileJob::LocalImport { cleaned, .. } | ProfileJob::LocalNodes { cleaned, .. } => {
                cleaned.yaml.clone()
            }
            ProfileJob::Select { yaml, .. } | ProfileJob::DeleteCommit { yaml, .. } => yaml.clone(),
        };
        let profile_path = self.paths.profile_yaml.clone();
        let previous = fs::read(&profile_path).ok();
        let previous_effective_bytes = fs::read(&self.paths.effective_config).ok();
        let previous_last_good = fs::read(&self.paths.last_good_config).ok();
        let stage_profile = |bytes: &[u8], message: &str| -> Result<(), String> {
            if let Err(err) = write_private_bytes_atomic(&profile_path, bytes) {
                return Err(format!("{}{}", message, err));
            }
            Ok(())
        };
        let stage_error = weir_text!(
            "无法替换配置文件：{}",
            "Cannot replace the profile file: {}"
        );
        if let Err(message) = stage_profile(yaml.as_bytes(), stage_error) {
            self.fail_profile_job(job, message);
            return;
        }
        let active_override = self.paths.active_override();
        let override_stamp = file_stamp(&active_override);
        self.last_override_hash = fs::read(&active_override)
            .ok()
            .map(|bytes| hash_bytes(&bytes));
        self.last_override_stamp = if self.last_override_hash.is_some() {
            override_stamp
        } else {
            None
        };
        let profile_stamp = file_stamp(&profile_path);
        self.last_profile_hash = fs::read(&profile_path).ok().map(|bytes| hash_bytes(&bytes));
        self.last_profile_stamp = if self.last_profile_hash.is_some() {
            profile_stamp
        } else {
            None
        };
        let cfg = self.pipeline_config(self.core_running && self.healthy);
        let outcome = commit_composed_config(&self.paths, &composed_text, &cfg);
        match outcome.issue {
            Some(issue) => {
                let summary = sanitize_text(&issue.summary);
                match previous {
                    Some(bytes) => {
                        let _ = write_private_bytes_atomic(&profile_path, &bytes);
                    }
                    None => {
                        let _ = fs::remove_file(&profile_path);
                    }
                }
                if let Some(bytes) = previous_last_good {
                    let _ = write_private_bytes_atomic(&self.paths.last_good_config, &bytes);
                }
                let _ = crate::tun::protect_private_file(&profile_path);
                let _ = crate::tun::protect_private_file(&self.paths.last_good_config);
                let restored_profile_stamp = file_stamp(&profile_path);
                self.last_profile_hash =
                    fs::read(&profile_path).ok().map(|bytes| hash_bytes(&bytes));
                self.last_profile_stamp = if self.last_profile_hash.is_some() {
                    restored_profile_stamp
                } else {
                    None
                };
                self.config.checked_at = now();
                self.config.duration_ms = outcome.duration_ms.max(1);
                self.config.seq = self.config.seq.saturating_add(1);
                self.config.verified = false;
                self.config.error = Some(issue);
                let err = format!(
                    weir_text!(
                        "热载被内核拒绝：{}；已恢复上一份可用配置",
                        "Hot reload rejected: {}; the previous profile was restored"
                    ),
                    summary
                );
                self.fail_profile_job(job, err);
            }
            None => {
                self.effective_mixed_port = composed_mixed_port.unwrap_or(self.runtime.mixed_port);
                self.config.checked_at = now();
                self.config.duration_ms = outcome.duration_ms.max(1);
                self.config.seq = self.config.seq.saturating_add(1);
                if outcome.hot_reloaded {
                    self.config.reload_count = self.config.reload_count.saturating_add(1);
                }
                self.config.verified = true;
                self.config.error = None;
                self.config.last_good_at = now();
                if self.tun_enabled
                    && self.tun_active_owner
                    && let Err(err) = self.sync_tun_runtime_result()
                {
                    Self::restore_config_file(&profile_path, previous.as_deref());
                    let _ = crate::tun::protect_private_file(&profile_path);
                    Self::restore_config_file(
                        &self.paths.effective_config,
                        previous_effective_bytes.as_deref(),
                    );
                    Self::restore_config_file(
                        &self.paths.last_good_config,
                        previous_last_good.as_deref(),
                    );
                    let restored_profile_stamp = file_stamp(&profile_path);
                    self.last_profile_hash =
                        fs::read(&profile_path).ok().map(|bytes| hash_bytes(&bytes));
                    self.last_profile_stamp = if self.last_profile_hash.is_some() {
                        restored_profile_stamp
                    } else {
                        None
                    };
                    let message = format!(
                        weir_text!(
                            "TUN 运行时同步失败：{}；已恢复上一份可用配置",
                            "TUN runtime sync failed: {}; the previous profile was restored"
                        ),
                        sanitize_text(&err.message)
                    );
                    self.fail_profile_job(job, message);
                    return;
                }
                self.bump_revision();
                if self.delay_runner.cancel_active() {
                    self.log("active delay test cancelled after config reload");
                }
                self.log(format!(
                    "config verified in {} ms (hot_reloaded={})",
                    self.config.duration_ms, outcome.hot_reloaded
                ));
                self.sync_global_selector_for_stage("config reload");
                self.complete_profile_job(job);
                if empty_before && !self.core_paused && !self.tun_enabled && !self.core_running {
                    self.standby_core_pending_at =
                        Some(Instant::now() + Duration::from_millis(350));
                    self.log("first import accepted; standby core start scheduled");
                }
            }
        }
    }

    pub(super) fn maybe_start_pending_standby_core(&mut self) {
        let Some(due) = self.standby_core_pending_at else {
            return;
        };
        if Instant::now() < due {
            return;
        }
        self.standby_core_pending_at = None;
        if self.core_paused || self.tun_enabled || (self.core_running && self.healthy) {
            return;
        }
        let slot = if self.paths.slot_binary_resolved(&self.slot).exists() {
            self.slot.clone()
        } else {
            self.last_known_good.clone()
        };
        self.log(format!(
            "starting standby core after first import slot={slot}"
        ));
        match self.spawn_and_probe(&slot) {
            Ok(info) => {
                self.mark_healthy(&slot, &info);
                self.slot = slot.clone();
                self.update_manifest_slot(&slot, true, &info);
                self.bump_revision();
                self.log(format!(
                    "standby core ready slot={} probe_ms={}",
                    slot, info.probe_ms
                ));
            }
            Err(failure) => {
                self.log(format!(
                    "standby core start failed slot={} reason={}",
                    slot, failure.reason
                ));
            }
        }
    }

    pub(super) fn complete_profile_job(&mut self, job: ProfileJob) {
        match job {
            ProfileJob::Subscription { job, fetched, .. } => {
                let skipped = fetched.cleaned.skipped_count();
                let total = fetched.cleaned.total_proxies;
                let id = job.id.clone();
                let name = sanitize_name(&job.name_hint);
                if let Err(err) = self.subscriptions.commit_success(&job, fetched) {
                    self.subscriptions
                        .note_error(format!("cannot persist subscription: {err}"));
                    self.log(format!(
                        "subscription persist failed id={} error={}",
                        id,
                        sanitize_text(&err)
                    ));
                    return;
                }
                self.bump_revision();
                self.log(format!(
                    "subscription applied id={} name={} nodes={} skipped={} active=true",
                    id, name, total, skipped
                ));
            }
            ProfileJob::LocalImport {
                name,
                raw_yaml,
                cleaned,
            } => {
                if let Err(err) = self.subscriptions.commit_local(&name, &raw_yaml, &cleaned) {
                    self.subscriptions
                        .note_error(format!("cannot persist local profile: {err}"));
                    self.log(format!(
                        "local subscription persist failed: {}",
                        sanitize_text(&err)
                    ));
                } else {
                    self.bump_revision();
                    self.log(format!(
                        "local subscription applied nodes={} skipped={}",
                        cleaned.total_proxies,
                        cleaned.skipped_nodes.len()
                    ));
                }
            }
            ProfileJob::LocalNodes {
                name,
                cleaned,
                nodes,
            } => {
                if let Err(err) = self
                    .subscriptions
                    .commit_local_nodes(&name, &cleaned, &nodes)
                {
                    self.subscriptions
                        .note_error(format!("cannot persist local nodes profile: {err}"));
                    self.log(format!(
                        "local nodes persist failed: {}",
                        sanitize_text(&err)
                    ));
                } else {
                    self.bump_revision();
                    self.log(format!(
                        "local nodes applied nodes={} skipped={}",
                        cleaned.total_proxies,
                        cleaned.skipped_nodes.len()
                    ));
                }
            }
            ProfileJob::Select { id, .. } => {
                if let Err(err) = self.subscriptions.commit_select(&id) {
                    self.subscriptions
                        .note_error(format!("cannot persist subscription switch: {err}"));
                    self.log(format!(
                        "subscription switch persist failed id={} error={}",
                        id,
                        sanitize_text(&err)
                    ));
                    return;
                }
                self.bump_revision();
                self.log(format!("subscription switched id={id}"));
            }
            ProfileJob::DeleteCommit { id, plan, .. } => {
                if let Err(err) = self.subscriptions.commit_delete(plan) {
                    self.subscriptions
                        .note_error(format!("cannot persist subscription delete: {err}"));
                    self.log(format!(
                        "subscription delete commit failed id={id} error={}",
                        sanitize_text(&err)
                    ));
                    return;
                }
                self.bump_revision();
                self.log(format!(
                    "subscription deleted id={id} after fallback commit"
                ));
            }
        }
    }

    pub(super) fn finish_config_job(
        &mut self,
        kind: ConfigJobKind,
        result: Result<PreparedConfig, ConfigIssueSnapshot>,
    ) {
        if kind == ConfigJobKind::AfterDelete && self.tun_enabled {
            self.log("last profile removed while TUN is active; disabling TUN before onboarding");
            match self.set_tun_enabled(false) {
                Ok(()) => {
                    self.clear_tun_runtime_state();
                    self.config.checked_at = now();
                    self.config.verified = true;
                    self.config.error = None;
                    self.config.last_good_at = now();
                    self.bump_revision();
                    self.log("TUN disabled after last profile deletion; onboarding restored");
                }
                Err(err) => {
                    let summary = sanitize_text(&err.message);
                    self.config.checked_at = now();
                    self.config.verified = false;
                    self.config.error = Some(ConfigIssueSnapshot {
                        file: "config.json".to_string(),
                        line: 1,
                        column: 1,
                        summary: summary.clone(),
                        detail: summary.clone(),
                    });
                    self.bump_revision();
                    self.log(format!(
                        "TUN disable after last profile deletion failed: {summary}"
                    ));
                }
            }
            return;
        }
        match result {
            Err(issue) => {
                self.config.checked_at = now();
                self.config.duration_ms = 1;
                self.config.seq = self.config.seq.saturating_add(1);
                self.config.verified = false;
                self.log(format!(
                    "config rejected at {}:{}:{}: {} — previous healthy config stays active",
                    issue.file, issue.line, issue.column, issue.summary
                ));
                self.config.error = Some(issue);
            }
            Ok(prepared) => {
                let previous_effective_bytes = fs::read(&self.paths.effective_config).ok();
                let previous_last_good_bytes = fs::read(&self.paths.last_good_config).ok();
                let cfg = self.pipeline_config(self.core_running && self.healthy);
                let outcome = commit_composed_config(&self.paths, &prepared.text, &cfg);
                self.config.checked_at = now();
                self.config.duration_ms = outcome.duration_ms.max(1);
                self.config.seq = self.config.seq.saturating_add(1);
                match outcome.issue {
                    Some(issue) => {
                        self.config.verified = false;
                        self.log(format!(
                            "config rejected at {}:{}:{}: {} — previous healthy config stays active",
                            issue.file, issue.line, issue.column, issue.summary
                        ));
                        self.config.error = Some(issue);
                    }
                    None => {
                        if outcome.hot_reloaded {
                            self.config.reload_count = self.config.reload_count.saturating_add(1);
                        }
                        self.effective_mixed_port =
                            prepared.mixed_port.unwrap_or(self.runtime.mixed_port);
                        self.config.verified = true;
                        self.config.error = None;
                        self.config.last_good_at = now();
                        self.bump_revision();
                        if self.delay_runner.cancel_active() {
                            self.log("active delay test cancelled after background config reload");
                        }
                        let label = match kind {
                            ConfigJobKind::Watch => "config verified in background",
                            ConfigJobKind::AfterDelete => {
                                "config verified after subscription delete"
                            }
                        };
                        self.log(format!(
                            "{label}: {} ms (hot_reloaded={})",
                            self.config.duration_ms, outcome.hot_reloaded
                        ));
                        if self.tun_enabled
                            && self.tun_active_owner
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
                                "TUN runtime sync failed after background config reload; restored effective config: {}",
                                sanitize_text(&err.message)
                            ));
                            return;
                        }
                        self.sync_global_selector_for_stage("background config reload");
                    }
                }
            }
        }
    }

    pub(super) fn harvest_subscription(&mut self) {
        if self.apply_inflight() {
            return;
        }
        let Some(outcome) = self.subscriptions.poll() else {
            return;
        };
        match outcome.result {
            Ok(fetched) => {
                let affects_active = outcome.job.kind == crate::subscription::JobKind::Add
                    || self.subscriptions.active_id() == outcome.job.id
                    || self.subscriptions.active_id().is_empty();
                let worker_yaml = fetched.cleaned.yaml.clone();
                let job = ProfileJob::Subscription {
                    job: outcome.job,
                    fetched,
                    affects_active,
                };
                self.spawn_profile_worker(job, worker_yaml);
            }
            Err(err) => {
                self.subscriptions
                    .record_failure(Some(&outcome.job), err.clone());
                self.log(format!(
                    "subscription fetch failed id={} reason={}",
                    outcome.job.id,
                    sanitize_text(&err)
                ));
            }
        }
    }

    pub(super) fn harvest_delay_completions(&mut self) {
        while let Some(event) = self.delay_runner.take_completion() {
            self.bump_revision();
            self.log(format!(
                "delay test finished generation={} done={}/{} cancelled={}",
                event.generation, event.done, event.total, event.cancelled
            ));
        }
    }
}
