use super::parser::*;
use super::storage::*;
use super::*;

/// Fetches, parses and cleans a subscription. Returns a readable error with no
/// URL content so callers can store/display it without extra redaction. Direct
/// fetch runs first; a public hostname resolving into the Fake-IP range is
/// retried through `proxy` when supplied.
pub fn fetch_subscription(url: &str, proxy: Option<&str>) -> Result<FetchedSubscription, String> {
    fetch_subscription_policy(url, proxy, false)
}

#[cfg(test)]
pub(crate) fn fetch_subscription_for_test(
    url: &str,
    proxy: Option<&str>,
) -> Result<FetchedSubscription, String> {
    fetch_subscription_policy(url, proxy, true)
}

pub(super) fn subscription_http_get(
    url: &str,
    proxy: Option<&str>,
    allow_loopback_test: bool,
) -> Result<probe::FetchedHttp, probe::ProbeError> {
    #[cfg(test)]
    if allow_loopback_test {
        return probe::http_get_subscription_for_test(
            url,
            proxy,
            SUBSCRIPTION_FETCH_TIMEOUT_MS,
            SUBSCRIPTION_MAX_BYTES,
            SUBSCRIPTION_UA,
        );
    }
    #[cfg(not(test))]
    let _ = allow_loopback_test;
    probe::http_get_subscription(
        url,
        proxy,
        SUBSCRIPTION_FETCH_TIMEOUT_MS,
        SUBSCRIPTION_MAX_BYTES,
        SUBSCRIPTION_UA,
    )
}

pub(super) fn fetch_subscription_policy(
    url: &str,
    proxy: Option<&str>,
    allow_loopback_test: bool,
) -> Result<FetchedSubscription, String> {
    let target = if allow_loopback_test {
        url.to_string()
    } else {
        validate_subscription_url(url)?
    };
    let direct = subscription_http_get(&target, None, allow_loopback_test);
    let fetched = match direct {
        Ok(response) => Ok(response),
        Err(err) if err.kind == probe::ProbeErrorKind::FakeIp => match proxy {
            Some(proxy_url) => {
                match subscription_http_get(&target, Some(proxy_url), allow_loopback_test) {
                    Ok(response) => Ok(response),
                    Err(proxy_err)
                        if matches!(
                            proxy_err.kind,
                            probe::ProbeErrorKind::Proxy | probe::ProbeErrorKind::FakeIp
                        ) =>
                    {
                        Err(err)
                    }
                    Err(proxy_err) => Err(proxy_err),
                }
            }
            None => Err(err),
        },
        Err(err) => Err(err),
    };
    let response = fetched.map_err(|err| match err.kind {
        probe::ProbeErrorKind::Timeout => weir_text!(
            "订阅拉取超时，已保留上一份可用配置",
            "Subscription fetch timed out; the last-good profile was kept"
        )
        .to_string(),
        probe::ProbeErrorKind::FakeIp => weir_text!(
            "检测到系统 Fake-IP 虚拟网卡拦截了 DNS 解析，已拒绝直连；请暂停其他工具的 TUN 模式后重试，或启动 Weir 核心后刷新订阅；已保留上一份可用配置",
            "DNS resolution was intercepted by a system Fake-IP virtual adapter, so direct fetch was blocked; pause other tools' TUN mode and try again, or start the Weir core and refresh; the last-good profile was kept"
        )
        .to_string(),
        _ => format!(
            weir_text!(
                "订阅拉取失败：{}；已保留上一份可用配置",
                "Subscription fetch failed: {}; the last-good profile was kept"
            ),
            err.kind.label()
        ),
    })?;
    if response.status != 200 {
        return Err(format!(
            weir_text!(
                "订阅服务器返回 HTTP {}；已保留上一份可用配置",
                "Subscription server returned HTTP {}; the last-good profile was kept"
            ),
            response.status
        ));
    }
    if response.truncated || response.body.len() > SUBSCRIPTION_MAX_BYTES {
        return Err(weir_text!(
            "订阅内容超过 4 MiB 上限；已保留上一份可用配置",
            "Subscription response exceeded the 4 MiB limit; the last-good profile was kept"
        )
        .to_string());
    }
    if response.body.is_empty() {
        return Err(weir_text!(
            "订阅内容为空；已保留上一份可用配置",
            "Subscription response was empty; the last-good profile was kept"
        )
        .to_string());
    }
    let raw = decode_text_bytes(&response.body).map_err(subscription_decode_error)?;
    let cleaned = clean_remote_subscription(&raw)?;
    let usage = response
        .header("subscription-userinfo")
        .map(parse_userinfo)
        .unwrap_or_default();
    Ok(FetchedSubscription { cleaned, usage })
}

pub(super) fn subscription_decode_error(err: TextDecodeError) -> String {
    match err {
        TextDecodeError::InvalidUtf8 => weir_text!(
            "订阅内容不是有效的 UTF-8 文本；已保留上一份可用配置",
            "Subscription content is not valid UTF-8 text; the last-good profile was kept"
        )
        .to_string(),
        TextDecodeError::InvalidUtf16 => weir_text!(
            "订阅内容不是有效的 UTF-16 文本；已保留上一份可用配置",
            "Subscription content is not valid UTF-16 text; the last-good profile was kept"
        )
        .to_string(),
    }
}

pub(super) fn singbox_subscription_error() -> String {
    weir_text!(
        "订阅内容是 Sing-box JSON 配置，暂不支持；请转换为 Clash/mihomo YAML 后再导入；已保留上一份可用配置",
        "Subscription content is a Sing-box JSON profile, which is not supported; convert it to Clash/mihomo YAML before importing; the last-good profile was kept"
    )
    .to_string()
}

pub(super) fn decoded_base64_unsupported_error() -> String {
    weir_text!(
        "订阅 Base64 解码后的内容无法识别（仅支持节点 URI 列表或 Clash YAML）；已保留上一份可用配置",
        "Decoded subscription Base64 content is not recognized (only node URI lists or Clash YAML are supported); the last-good profile was kept"
    )
    .to_string()
}

impl SubscriptionManager {
    pub fn start_add(
        &mut self,
        url: &str,
        name: Option<String>,
        proxy: Option<String>,
    ) -> Result<(), String> {
        if self.is_busy() {
            return Err(weir_text!(
                "已有订阅任务在进行中，请稍候",
                "Another subscription task is already running"
            )
            .to_string());
        }
        let url = validate_subscription_url(url)?;
        register_redacted_url(&url);
        let id = subscription_id(&url);
        let existing = self.store.entries.iter().find(|entry| entry.id == id);
        let name_hint = name
            .map(|n| n.trim().to_string())
            .filter(|n| !n.is_empty())
            .or_else(|| existing.map(|e| e.name.clone()))
            .unwrap_or_else(|| default_name(&url));
        let job = PendingJob {
            id,
            url,
            name_hint,
            auto_update: existing.map(|e| e.auto_update).unwrap_or(true),
            kind: if existing.is_some() {
                JobKind::Refresh
            } else {
                JobKind::Add
            },
            token: 0,
        };
        self.spawn(job, proxy, "add")
    }

    pub fn start_refresh(&mut self, id: &str, proxy: Option<String>) -> Result<(), String> {
        if self.is_busy() {
            return Err(weir_text!(
                "已有订阅任务在进行中，请稍候",
                "Another subscription task is already running"
            )
            .to_string());
        }
        let Some(entry) = self.store.entries.iter().find(|entry| entry.id == id) else {
            return Err(weir_text!("订阅不存在", "Subscription not found").to_string());
        };
        register_redacted_url(&entry.url);
        let job = PendingJob {
            id: entry.id.clone(),
            url: entry.url.clone(),
            name_hint: entry.name.clone(),
            auto_update: entry.auto_update,
            kind: JobKind::Refresh,
            token: 0,
        };
        self.spawn(job, proxy, "refresh")
    }

    pub fn start_auto_refresh(&mut self, proxy: Option<String>) -> Result<Option<String>, String> {
        if self.is_busy()
            || self
                .last_auto_sweep
                .is_some_and(|last| last.elapsed() < Duration::from_secs(60))
        {
            return Ok(None);
        }
        self.last_auto_sweep = Some(Instant::now());
        let now = now_unix();
        let Some(due) = self
            .store
            .entries
            .iter()
            .find(|entry| auto_refresh_due(entry, now))
            .cloned()
        else {
            return Ok(None);
        };
        register_redacted_url(&due.url);
        let id = due.id.clone();
        if let Some(entry) = self.store.entries.iter_mut().find(|e| e.id == id) {
            entry.last_auto_attempt_unix = now;
        }
        let _ = save_store(&self.paths.home, &self.store);
        let job = PendingJob {
            id: due.id,
            url: due.url,
            name_hint: due.name,
            auto_update: true,
            kind: JobKind::AutoRefresh,
            token: 0,
        };
        if let Err(error) = self.spawn(job, proxy, "auto refresh") {
            self.last_auto_sweep = None;
            return Err(error);
        }
        Ok(Some(id))
    }

    pub(super) fn spawn(
        &mut self,
        mut job: PendingJob,
        proxy: Option<String>,
        action: &str,
    ) -> Result<(), String> {
        self.next_job_token = self.next_job_token.wrapping_add(1).max(1);
        job.token = self.next_job_token;
        #[cfg(test)]
        if self.fail_next_spawn {
            self.fail_next_spawn = false;
            let message = weir_text!(
                "无法启动订阅后台任务",
                "Failed to start subscription background task"
            )
            .to_string();
            self.publish_notice(message.clone(), true);
            return Err(message);
        }
        let worker_job = job.clone();
        let tx = self.tx.clone();
        let spawned = std::thread::Builder::new()
            .name("weir-subscription".into())
            .spawn(move || {
                #[cfg(test)]
                let result = fetch_subscription_for_test(&worker_job.url, proxy.as_deref());
                #[cfg(not(test))]
                let result = fetch_subscription(&worker_job.url, proxy.as_deref());
                let _ = tx.send(JobOutcome {
                    job: worker_job,
                    result,
                });
            });
        match spawned {
            Ok(_) => {
                self.pending = Some(job);
                self.busy_action = action.to_string();
                Ok(())
            }
            Err(err) => {
                let message = format!(
                    weir_text!(
                        "无法启动订阅后台任务：{err}",
                        "Failed to start subscription background task: {err}"
                    ),
                    err = err
                );
                self.publish_notice(message.clone(), true);
                Err(message)
            }
        }
    }

    pub fn poll(&mut self) -> Option<JobOutcome> {
        loop {
            match self.rx.try_recv() {
                Ok(outcome) => {
                    let Some(pending) = self.pending.as_ref() else {
                        continue;
                    };
                    if outcome.job.token != pending.token {
                        continue;
                    }
                    self.pending = None;
                    self.busy_action.clear();
                    return Some(outcome);
                }
                Err(TryRecvError::Empty) | Err(TryRecvError::Disconnected) => return None,
            }
        }
    }

    pub fn cancel_pending_for(&mut self, id: &str) -> bool {
        if self
            .pending
            .as_ref()
            .is_some_and(|pending| pending.id == id)
        {
            self.pending = None;
            self.busy_action.clear();
            true
        } else {
            false
        }
    }

    pub fn has_pending(&self) -> bool {
        self.pending.is_some()
    }

    #[cfg(test)]
    pub(crate) fn due_schedule_plan(&self, now: u64) -> Vec<(String, u16)> {
        self.store
            .entries
            .iter()
            .filter(|entry| auto_refresh_due(entry, now))
            .map(|entry| {
                (
                    entry.id.clone(),
                    effective_auto_interval_hours(entry) as u16,
                )
            })
            .collect()
    }

    pub fn pending_id(&self) -> Option<&str> {
        self.pending.as_ref().map(|job| job.id.as_str())
    }

    /// Called after `mihomo -t` and hot reload succeeded. Persists the cleaned
    /// YAML as this subscription's last-good snapshot and makes it active.
    pub fn commit_success(
        &mut self,
        job: &PendingJob,
        fetched: FetchedSubscription,
    ) -> Result<(), String> {
        let existing = self.store.entries.iter().any(|entry| entry.id == job.id);
        if !existing && job.kind != JobKind::Add {
            return Err(weir_text!(
                "订阅已删除，刷新结果已丢弃",
                "The subscription was deleted; the refresh result was discarded"
            )
            .to_string());
        }
        let saved = saved_path(&self.paths.home, &job.id);
        let previous_saved = fs::read(&saved).ok();
        write_saved(&self.paths.home, &job.id, &fetched.cleaned.yaml)
            .map_err(|err| err.to_string())?;
        let now = timestamp();
        let mut candidate = self.store.clone();
        let entry = if let Some(entry) = candidate
            .entries
            .iter_mut()
            .find(|entry| entry.id == job.id)
        {
            entry.url = job.url.clone();
            entry.name = job.name_hint.clone();
            entry.updated_at = now.clone();
            entry.last_attempt_at = now;
            entry.last_error.clear();
            entry.last_success_unix = now_unix();
            entry.auto_failures = 0;
            entry.last_auto_attempt_unix = 0;
            entry.skipped_nodes = fetched.cleaned.skipped_count();
            entry.total_nodes = fetched.cleaned.total_proxies as u32;
            entry.usage = fetched.usage.clone();
            entry.clone()
        } else {
            let entry = StoredSubscription {
                id: job.id.clone(),
                name: job.name_hint.clone(),
                remark: String::new(),
                url: job.url.clone(),
                auto_update: job.auto_update,
                auto_interval_hours: if job.auto_update { 24 } else { 0 },
                created_at: now.clone(),
                updated_at: now.clone(),
                last_attempt_at: now,
                last_error: String::new(),
                last_success_unix: now_unix(),
                last_auto_attempt_unix: 0,
                auto_failures: 0,
                skipped_nodes: fetched.cleaned.skipped_count(),
                total_nodes: fetched.cleaned.total_proxies as u32,
                usage: fetched.usage.clone(),
            };
            candidate.entries.push(entry.clone());
            entry
        };
        if job.kind == JobKind::Add
            || candidate.active_id == entry.id
            || candidate.active_id.is_empty()
        {
            candidate.active_id = entry.id.clone();
        }
        let notice = skipped_notice(entry.skipped_nodes, entry.total_nodes);
        if let Err(err) = save_store(&self.paths.home, &candidate) {
            match previous_saved {
                Some(bytes) => {
                    let _ =
                        write_saved(&self.paths.home, &job.id, &String::from_utf8_lossy(&bytes));
                }
                None => {
                    let _ = fs::remove_file(&saved);
                }
            }
            return Err(err);
        }
        self.store = candidate;
        self.publish_notice(notice, false);
        Ok(())
    }

    pub fn record_failure(&mut self, job: Option<&PendingJob>, error: String) {
        let now = timestamp();
        if let Some(job) = job {
            if let Some(entry) = self
                .store
                .entries
                .iter_mut()
                .find(|entry| entry.id == job.id)
            {
                entry.last_attempt_at = now;
                entry.last_error = error.clone();
                if job.kind == JobKind::AutoRefresh {
                    entry.auto_failures = entry.auto_failures.saturating_add(1);
                    entry.last_auto_attempt_unix = now_unix();
                }
            }
            let _ = save_store(&self.paths.home, &self.store);
        }
        self.publish_notice(error, true);
    }

    pub fn note_local_success(&mut self, skipped: u32, total: u32) {
        self.publish_notice(skipped_notice(skipped, total), false);
    }

    pub fn note_error(&mut self, error: String) {
        self.publish_notice(error, true);
    }
}
