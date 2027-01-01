use super::*;

impl Supervisor {
    pub(super) fn set_system_proxy_request(
        &mut self,
        enabled: bool,
    ) -> Result<(), (&'static str, String)> {
        if enabled {
            if let Err(conflict) = crate::takeover::guard_enable_system_proxy(self.tun_enabled) {
                return Err((conflict.code(), conflict.message().to_string()));
            }
            if let Ok(ownership) = sysproxy_guard::probe_ownership(self.effective_mixed_port())
                && ownership.external_active
            {
                return Err((
                    "EXTERNAL_PROXY_ACTIVE",
                    crate::sysproxy_owner::external_proxy_conflict_message(
                        &ownership.external_endpoints,
                    ),
                ));
            }
            let was_paused = self.paused_takeover.remembered().is_some();
            if !(self.core_running && self.healthy) {
                if was_paused {
                    self.resume_core_for_explicit_takeover().map_err(|reason| {
                        (
                            "CORE_UNHEALTHY",
                            format!(
                                weir_text!("后台核心恢复失败：{}", "Core recovery failed: {}"),
                                sanitize_text(&reason)
                            ),
                        )
                    })?;
                    self.paused_takeover.clear();
                } else {
                    return Err((
                        "CORE_UNHEALTHY",
                        "core health probe has not passed".to_string(),
                    ));
                }
            }
            let endpoint = format!("127.0.0.1:{}", self.effective_mixed_port());
            match sysproxy_guard::enable_system_proxy(
                &self.paths.sysproxy_receipt,
                &endpoint,
                self.effective_mixed_port(),
            ) {
                Ok(_) => {
                    self.paused_takeover.clear();
                    self.bump_revision();
                    self.log(format!("system proxy enabled -> {endpoint}"));
                    Ok(())
                }
                Err(err) => {
                    self.log(format!("system proxy enable failed: {err}"));
                    Err(("SYSPROXY", err))
                }
            }
        } else {
            let remembered = self.paused_takeover.remembered() == Some(TakeoverMode::SystemProxy);
            match sysproxy_guard::restore_from_receipt_for_port(
                &self.paths.sysproxy_receipt,
                Some(self.effective_mixed_port()),
            ) {
                Ok(outcome) => {
                    if remembered {
                        self.paused_takeover.clear();
                        self.log("paused system proxy memory cleared by explicit disable");
                    }
                    self.bump_revision();
                    self.log(format!("system proxy disable: {}", outcome.detail));
                    Ok(())
                }
                Err(err) => Err(("SYSPROXY", err)),
            }
        }
    }

    /// Master-switch pause: first safely remove any active takeover (TUN or
    /// system proxy) so the host immediately returns to direct connectivity,
    /// then stop the core and remember the removed mode for one-click resume.
    pub(super) fn cleanup_for_session_end(&mut self) {
        if self.session_end_cleaned {
            return;
        }
        self.session_end_cleaned = true;
        self.log("session end cleanup begin");
        match sysproxy_guard::restore_from_receipt_for_port(
            &self.paths.sysproxy_receipt,
            Some(self.effective_mixed_port()),
        ) {
            Ok(outcome) => self.log(format!("session end system proxy: {}", outcome.detail)),
            Err(err) => self.log(format!("session end system proxy restore failed: {err}")),
        }
        let service_active = tun::query_service_status(&self.paths)
            .is_ok_and(|status| status.is_active || status.core_pid.is_some());
        if self.tun_enabled || tun::read_session(&self.paths).is_some() || service_active {
            match tun::stop_clash_with_timeout(&self.paths, Duration::from_millis(850)) {
                Ok(()) => self.log("session end TUN stopped and desired state cleared"),
                Err(err) => self.log(format!(
                    "session end TUN stop failed: {} ({})",
                    err.message, err.code
                )),
            }
        }
        self.tun_enabled = false;
        self.tun_active_owner = false;
        self.tun_core_pid = None;
        self.log(format!(
            "session end dns flush ok={}",
            tun::flush_dns_cache()
        ));
        self.shutdown_requested = true;
        self.log("session end cleanup complete");
    }

    pub(super) fn refresh_sysproxy_for_port_change(&mut self, new_port: u16) {
        let endpoint = format!("127.0.0.1:{new_port}");
        match sysproxy_guard::refresh_owned_endpoint(
            &self.paths.sysproxy_receipt,
            &endpoint,
            new_port,
        ) {
            Ok(true) => self.log(format!("system proxy receipt refreshed -> {endpoint}")),
            Ok(false) => {}
            Err(err) => self.log(format!("system proxy receipt refresh failed: {err}")),
        }
    }

    pub(super) fn sysproxy_receipt_owned(&self) -> bool {
        sysproxy_guard::read_receipt(&self.paths.sysproxy_receipt)
            .map(|r| r.owned)
            .unwrap_or(false)
    }
}
