use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ResumeHealth {
    Healthy,
    CoreUnreachable,
    MixedPortUnreachable,
    TunRouteDown,
}

pub(super) fn classify_resume_health(
    core_version_ok: bool,
    mixed_port_ok: bool,
    tun_expected: bool,
    tun_healthy: bool,
) -> ResumeHealth {
    if !core_version_ok {
        return ResumeHealth::CoreUnreachable;
    }
    if !mixed_port_ok {
        return ResumeHealth::MixedPortUnreachable;
    }
    if tun_expected && !tun_healthy {
        return ResumeHealth::TunRouteDown;
    }
    ResumeHealth::Healthy
}

impl Supervisor {
    pub(super) fn check_core_watchdog(&mut self) {
        if self.shutdown_requested || self.tun_enabled {
            return;
        }
        if let Some(child) = self.child.as_mut() {
            let exited = child.try_wait().ok().flatten();
            if let Some(status) = exited {
                self.child = None;
                self.core_running = false;
                self.healthy = false;
                self.log(format!(
                    "watchdog: mihomo exited unexpectedly ({status}); healthy=false"
                ));
                self.core_restart_attempts = 0;
                self.next_core_restart_at = Some(Instant::now());
                self.core_watchdog_failed = false;
            }
        }
        if self.core_watchdog_failed {
            return;
        }
        if let Some(due) = self.next_core_restart_at
            && Instant::now() >= due
        {
            self.watchdog_restart_core();
        }
    }

    pub(super) fn probe_resume_health(&self) -> ResumeHealth {
        let core_version_ok = mihomo_api::get_version(
            self.runtime.api_port,
            &self.runtime.secret,
            Duration::from_millis(600),
        )
        .is_ok();
        let mixed_port_ok = TcpStream::connect_timeout(
            &std::net::SocketAddr::from(([127, 0, 0, 1], self.effective_mixed_port())),
            Duration::from_millis(200),
        )
        .is_ok();
        let tun_expected = self.tun_enabled;
        let tun_healthy = if tun_expected {
            let scm = tun::scm_state();
            let status = tun::query_service_status(&self.paths).ok();
            scm.installed
                && scm.running
                && status
                    .as_ref()
                    .is_some_and(|status| status.is_active || status.core_pid.is_some())
        } else {
            true
        };
        classify_resume_health(core_version_ok, mixed_port_ok, tun_expected, tun_healthy)
    }

    pub(super) fn reconcile_after_resume(&mut self) -> Value {
        crate::net_conflict::invalidate_external_tun_cache();
        if self.core_paused || self.paused_takeover.remembered().is_some() {
            record_trajectory_event("resume_check", "resume_check: paused");
            self.log("resume_check: paused");
            return json!({
                "status": "paused",
                "action": "none",
                "restarted": false,
            });
        }
        let health = self.probe_resume_health();
        self.apply_resume_health(health)
    }

    pub(super) fn apply_resume_health(&mut self, health: ResumeHealth) -> Value {
        match health {
            ResumeHealth::Healthy => {
                record_trajectory_event("resume_check", "resume_check: healthy");
                self.log("resume_check: healthy");
                json!({
                    "status": "healthy",
                    "action": "none",
                    "restarted": false,
                })
            }
            ResumeHealth::TunRouteDown => {
                record_trajectory_event("resume_check", "resume_check: tun_unhealthy");
                self.log("resume_check: tun unhealthy");
                if self.tun_enabled && self.tun_active_owner {
                    match self.sync_tun_runtime_result() {
                        Ok(()) => {
                            record_trajectory_event(
                                "tun_switch",
                                "tun restore after resume restaged once",
                            );
                            self.log("resume_check: tun runtime restaged once");
                            json!({
                                "status": "recovering",
                                "action": "tun_restage",
                                "restarted": true,
                            })
                        }
                        Err(err) => {
                            let message = sanitize_text(&err.message);
                            self.tun_last_error = err.message.clone();
                            self.log(format!("resume_check: tun restage failed: {message}"));
                            record_trajectory_event(
                                "resume_check",
                                &format!("resume_check: tun_restage_failed: {message}"),
                            );
                            json!({
                                "status": "unhealthy",
                                "action": "tun_restage_failed",
                                "restarted": false,
                                "detail": message,
                            })
                        }
                    }
                } else {
                    json!({
                        "status": "unhealthy",
                        "action": "none",
                        "restarted": false,
                    })
                }
            }
            ResumeHealth::CoreUnreachable | ResumeHealth::MixedPortUnreachable => {
                let reason = if matches!(health, ResumeHealth::CoreUnreachable) {
                    "core_unreachable"
                } else {
                    "mixed_port_unreachable"
                };
                record_trajectory_event("resume_check", &format!("resume_check: {reason}"));
                self.log(format!("resume_check: {reason}"));
                if self.shutdown_requested
                    || self.core_paused
                    || self.paused_takeover.remembered().is_some()
                {
                    self.log("resume_check: recovery skipped while paused");
                    return json!({
                        "status": "paused",
                        "action": "none",
                        "restarted": false,
                    });
                }
                if self.tun_enabled {
                    if !self.tun_active_owner {
                        return json!({
                            "status": "unhealthy",
                            "action": "tun_unavailable",
                            "restarted": false,
                        });
                    }
                    return match self.sync_tun_runtime_result() {
                        Ok(()) => {
                            record_trajectory_event(
                                "tun_switch",
                                "tun restore after resume core loss restaged once",
                            );
                            self.log("resume_check: tun runtime restaged once");
                            json!({
                                "status": "recovering",
                                "action": "tun_restage",
                                "restarted": true,
                            })
                        }
                        Err(err) => {
                            let message = sanitize_text(&err.message);
                            self.tun_last_error = err.message.clone();
                            self.log(format!("resume_check: tun recovery failed: {message}"));
                            record_trajectory_event(
                                "resume_check",
                                &format!("resume_check: tun_recovery_failed: {message}"),
                            );
                            json!({
                                "status": "unhealthy",
                                "action": "tun_restage_failed",
                                "restarted": false,
                                "detail": message,
                            })
                        }
                    };
                }
                if self.core_watchdog_failed
                    || self.core_restart_attempts >= CORE_RESTART_MAX_ATTEMPTS
                {
                    record_trajectory_event("resume_check", "resume_check: recovery_exhausted");
                    self.log("resume_check: bounded recovery already exhausted");
                    return json!({
                        "status": "unhealthy",
                        "action": "exhausted",
                        "restarted": false,
                    });
                }
                if self.next_core_restart_at.is_some() {
                    self.log("resume_check: bounded core recovery already scheduled");
                    return json!({
                        "status": "recovering",
                        "action": "already_scheduled",
                        "restarted": false,
                    });
                }
                self.stop_core();
                self.next_core_restart_at = Some(Instant::now());
                self.core_watchdog_failed = false;
                record_trajectory_event(
                    "watchdog_switch",
                    "resume recovery scheduled bounded core restart",
                );
                self.log("resume_check: scheduled one bounded core recovery");
                json!({
                    "status": "recovering",
                    "action": "core_restart_scheduled",
                    "restarted": false,
                })
            }
        }
    }

    pub(super) fn watchdog_restart_core(&mut self) {
        if self.core_restart_attempts >= CORE_RESTART_MAX_ATTEMPTS {
            self.handle_core_restart_exhausted();
            return;
        }
        self.next_core_restart_at = None;
        self.core_restart_attempts = self.core_restart_attempts.saturating_add(1);
        let slot = if self.paths.slot_binary_resolved(&self.slot).exists() {
            self.slot.clone()
        } else {
            self.last_known_good.clone()
        };
        self.log(format!(
            "watchdog: restarting core attempt {}/{} slot={slot}",
            self.core_restart_attempts, CORE_RESTART_MAX_ATTEMPTS
        ));
        record_trajectory_event(
            "watchdog_switch",
            &format!(
                "watchdog restart attempt {}/{} slot={slot}",
                self.core_restart_attempts, CORE_RESTART_MAX_ATTEMPTS
            ),
        );
        match self.spawn_and_probe(&slot) {
            Ok(info) => {
                self.mark_healthy(&slot, &info);
                self.update_manifest_slot(&slot, true, &info);
                self.bump_revision();
                record_trajectory_event(
                    "watchdog_switch",
                    &format!("watchdog restart succeeded slot={slot}"),
                );
                self.log(format!(
                    "watchdog: core restarted slot={slot} in {} ms",
                    info.probe_ms
                ));
            }
            Err(failure) => {
                self.log(format!(
                    "watchdog: core restart attempt {}/{} failed: {}",
                    self.core_restart_attempts, CORE_RESTART_MAX_ATTEMPTS, failure.reason
                ));
                record_trajectory_event(
                    "watchdog_switch",
                    &format!(
                        "watchdog restart attempt {}/{} failed slot={slot}",
                        self.core_restart_attempts, CORE_RESTART_MAX_ATTEMPTS
                    ),
                );
                if self.core_restart_attempts >= CORE_RESTART_MAX_ATTEMPTS {
                    self.handle_core_restart_exhausted();
                } else {
                    let delay = Duration::from_secs(1 << (self.core_restart_attempts - 1));
                    self.next_core_restart_at = Some(Instant::now() + delay);
                }
            }
        }
    }

    pub(super) fn handle_core_restart_exhausted(&mut self) {
        if self.core_watchdog_failed {
            return;
        }
        self.core_watchdog_failed = true;
        self.next_core_restart_at = None;
        self.healthy = false;
        self.core_running = false;
        record_trajectory_event(
            "watchdog_switch",
            "watchdog restart exhausted; core offline",
        );
        self.log(
            "watchdog: core is unavailable after bounded restarts; restoring system proxy and reporting offline",
        );
        match sysproxy_guard::restore_from_receipt_for_port(
            &self.paths.sysproxy_receipt,
            Some(self.effective_mixed_port()),
        ) {
            Ok(outcome) => self.log(format!(
                "watchdog: system proxy reconciliation: {}",
                outcome.detail
            )),
            Err(err) => self.log(format!("watchdog: system proxy restore failed: {err}")),
        }
        self.bump_revision();
    }
}
