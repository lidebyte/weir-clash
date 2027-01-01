use super::parser::*;
use super::*;

pub(super) fn subscription_dir(home: &Path) -> PathBuf {
    home.join(SUB_DIR)
}

pub(super) fn remove_if_exists(path: &Path) -> Result<(), String> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("cannot remove {}: {err}", path.display())),
    }
}

pub(super) fn store_path(home: &Path) -> PathBuf {
    home.join(STORE_FILE)
}

pub(super) fn valid_subscription_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

pub fn saved_path(home: &Path, id: &str) -> PathBuf {
    let safe_id = if valid_subscription_id(id) {
        id
    } else {
        "__invalid__"
    };
    subscription_dir(home).join(format!("{safe_id}.yaml"))
}

pub(super) fn write_saved(home: &Path, id: &str, yaml: &str) -> std::io::Result<()> {
    if !valid_subscription_id(id) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid subscription id",
        ));
    }
    let dir = subscription_dir(home);
    let path = dir.join(format!("{id}.yaml"));
    weir_contract::write_bytes_atomic_with(&path, yaml.as_bytes(), |staged| {
        let _ = crate::tun::protect_private_file(staged);
    })?;
    let _ = crate::tun::protect_private_file(&path);
    Ok(())
}

pub(super) fn active_profile_bytes(home: &Path) -> Option<Vec<u8>> {
    for name in ["profile.yaml", "profile.json"] {
        let path = home.join(name);
        if path.is_file()
            && let Ok(bytes) = fs::read(&path)
            && !bytes.is_empty()
        {
            return Some(bytes);
        }
    }
    None
}

pub(super) fn saved_profile_ids(home: &Path) -> BTreeSet<String> {
    let mut ids = BTreeSet::new();
    let Ok(entries) = fs::read_dir(subscription_dir(home)) else {
        return ids;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|value| value.to_str()) else {
            continue;
        };
        let Some(id) = name.strip_suffix(".yaml") else {
            continue;
        };
        if valid_subscription_id(id) {
            ids.insert(id.to_string());
        }
    }
    ids
}

fn proxy_count_from_yaml(raw: &str) -> u32 {
    let raw = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    serde_yaml::from_str::<YamlValue>(raw)
        .ok()
        .and_then(|doc| {
            doc.as_mapping()
                .and_then(|map| map.get(YamlValue::String("proxies".into())))
                .and_then(YamlValue::as_sequence)
                .map(|items| items.len() as u32)
        })
        .unwrap_or(0)
}

fn recovered_saved_entry_with_nodes(home: &Path, id: &str, total_nodes: u32) -> StoredSubscription {
    let saved = saved_path(home, id);
    let updated_unix = fs::metadata(&saved)
        .ok()
        .and_then(|meta| meta.modified().ok())
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    let updated_at = if updated_unix > 0 {
        chrono::DateTime::from_timestamp(updated_unix as i64, 0)
            .map(|time| {
                time.with_timezone(&Local)
                    .format("%Y-%m-%d %H:%M:%S")
                    .to_string()
            })
            .unwrap_or_default()
    } else {
        String::new()
    };
    StoredSubscription {
        id: id.to_string(),
        name: id.to_string(),
        remark: String::new(),
        url: String::new(),
        auto_update: false,
        auto_interval_hours: 0,
        created_at: updated_at.clone(),
        updated_at: updated_at.clone(),
        last_attempt_at: updated_at,
        last_error: String::new(),
        last_success_unix: updated_unix,
        last_auto_attempt_unix: 0,
        auto_failures: 0,
        skipped_nodes: 0,
        total_nodes,
        usage: SubscriptionUsage::default(),
    }
}

pub(super) fn recovered_saved_entry(home: &Path, id: &str) -> StoredSubscription {
    let saved = saved_path(home, id);
    let total_nodes = fs::read_to_string(&saved)
        .ok()
        .map(|raw| proxy_count_from_yaml(&raw))
        .unwrap_or(0);
    recovered_saved_entry_with_nodes(home, id, total_nodes)
}

pub(super) fn load_store(home: &Path) -> SubscriptionStore {
    let path = store_path(home);
    let mut repaired = false;
    let mut persist_recovery = true;
    let mut store = match fs::read(&path) {
        Ok(bytes) => match serde_json::from_slice::<SubscriptionStore>(&bytes) {
            Ok(store) => store,
            Err(_) => {
                let _ = weir_contract::backup_corrupt_bytes(&path, &bytes);
                repaired = true;
                SubscriptionStore::default()
            }
        },
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => SubscriptionStore::default(),
        Err(_) => {
            persist_recovery = false;
            SubscriptionStore::default()
        }
    };
    let original_len = store.entries.len();
    store
        .entries
        .retain(|entry| valid_subscription_id(&entry.id));
    if store.entries.len() != original_len {
        repaired = true;
    }
    let mut seen = BTreeSet::new();
    let before_dedupe = store.entries.len();
    store.entries.retain(|entry| seen.insert(entry.id.clone()));
    if store.entries.len() != before_dedupe {
        repaired = true;
    }
    for id in saved_profile_ids(home) {
        if !store.entries.iter().any(|entry| entry.id == id) {
            store.entries.push(recovered_saved_entry(home, &id));
            repaired = true;
        }
    }
    if store.entries.is_empty() {
        if let Some(bytes) = active_profile_bytes(home)
            && let Ok(text) = std::str::from_utf8(&bytes)
            && write_saved(home, RECOVERED_PROFILE_ID, text).is_ok()
        {
            let total_nodes = proxy_count_from_yaml(text);
            store.entries.push(recovered_saved_entry_with_nodes(
                home,
                RECOVERED_PROFILE_ID,
                total_nodes,
            ));
            store.active_id = RECOVERED_PROFILE_ID.to_string();
            repaired = true;
        } else if !store.active_id.is_empty() {
            store.active_id.clear();
            repaired = true;
        }
    } else {
        let active_valid = !store.active_id.is_empty()
            && store
                .entries
                .iter()
                .any(|entry| entry.id == store.active_id && saved_path(home, &entry.id).is_file());
        if !active_valid {
            let previous = std::mem::take(&mut store.active_id);
            let profile_bytes = active_profile_bytes(home);
            let profile_match = profile_bytes.and_then(|bytes| {
                store
                    .entries
                    .iter()
                    .find(|entry| {
                        let saved = saved_path(home, &entry.id);
                        saved.is_file()
                            && fs::read(&saved).ok().as_deref() == Some(bytes.as_slice())
                    })
                    .map(|entry| entry.id.clone())
            });
            let chosen = profile_match.or_else(|| {
                let with_saved: Vec<&StoredSubscription> = store
                    .entries
                    .iter()
                    .filter(|entry| saved_path(home, &entry.id).is_file())
                    .collect();
                if with_saved.len() == 1 {
                    Some(with_saved[0].id.clone())
                } else {
                    with_saved.first().map(|entry| entry.id.clone())
                }
            });
            let chosen = chosen.or_else(|| store.entries.first().map(|entry| entry.id.clone()));
            if let Some(id) = chosen {
                store.active_id = id;
            }
            if store.active_id != previous {
                repaired = true;
            }
        }
    }
    for entry in &store.entries {
        if !entry.url.is_empty() {
            register_redacted_url(&entry.url);
        }
    }
    if repaired && persist_recovery {
        let _ = save_store(home, &store);
    }
    store
}

pub(super) fn save_store(home: &Path, store: &SubscriptionStore) -> Result<(), String> {
    let path = store_path(home);
    let bytes = serde_json::to_vec_pretty(store).map_err(|e| e.to_string())?;
    weir_contract::write_bytes_atomic_with(&path, &bytes, |staged| {
        let _ = crate::tun::protect_private_file(staged);
    })
    .map_err(|e| e.to_string())?;
    let _ = crate::tun::protect_private_file(&path);
    Ok(())
}

pub(super) fn normalized_local_content(content: &str) -> String {
    let without_bom = content.strip_prefix('\u{feff}').unwrap_or(content);
    let normalized = without_bom.replace("\r\n", "\n").replace('\r', "\n");
    normalized
        .lines()
        .map(str::trim_end)
        .collect::<Vec<_>>()
        .join("\n")
        .trim()
        .to_string()
}

pub(super) fn local_id(content: &str) -> String {
    let normalized = normalized_local_content(content);
    let digest = Sha256::digest(normalized.as_bytes());
    format!(
        "local-{}",
        digest
            .iter()
            .take(5)
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    )
}

pub(super) fn legacy_local_id(name: &str, raw_yaml: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(name.as_bytes());
    hasher.update(b"\0");
    hasher.update(raw_yaml.as_bytes());
    let digest = hasher.finalize();
    format!(
        "local-{}",
        digest
            .iter()
            .take(5)
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    )
}

pub(super) fn is_local_subscription_entry(entry: &StoredSubscription) -> bool {
    entry.url.is_empty() && entry.id.starts_with("local-") && entry.id != "local-nodes"
}

pub(super) fn timestamp() -> String {
    Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

pub(super) fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl SubscriptionManager {
    /// Returns cleaned YAML for an existing saved subscription. The caller
    /// preflights and applies it before calling `commit_select`.
    pub fn prepare_select(&self, id: &str) -> Result<String, String> {
        if !self.store.entries.iter().any(|entry| entry.id == id) {
            return Err(weir_text!("订阅不存在", "Subscription not found").to_string());
        }
        let path = saved_path(&self.paths.home, id);
        fs::read_to_string(&path).map_err(|_| {
            weir_text!(
                "该订阅尚未保存有效配置，请先刷新",
                "This subscription has no valid saved profile; refresh it first"
            )
            .to_string()
        })
    }

    pub fn commit_select(&mut self, id: &str) -> Result<(), String> {
        let mut candidate = self.store.clone();
        candidate.active_id = id.to_string();
        let notice = candidate
            .entries
            .iter()
            .find(|entry| entry.id == id)
            .map(|entry| skipped_notice(entry.skipped_nodes, entry.total_nodes));
        save_store(&self.paths.home, &candidate)?;
        self.store = candidate;
        if let Some(notice) = notice {
            self.publish_notice(notice, false);
        }
        Ok(())
    }

    /// Computes a transactional delete without mutating the store or files.
    pub fn plan_delete(&self, id: &str) -> Result<DeletePlan, String> {
        let Some(pos) = self.store.entries.iter().position(|entry| entry.id == id) else {
            return Err(weir_text!("订阅不存在", "Subscription not found").to_string());
        };
        let mut candidate = self.store.clone();
        let was_active = candidate.active_id == id;
        candidate.entries.remove(pos);
        let next = if !was_active {
            None
        } else if let Some(next) = candidate.entries.iter().find_map(|entry| {
            fs::read_to_string(saved_path(&self.paths.home, &entry.id))
                .ok()
                .map(|yaml| (entry.id.clone(), yaml))
        }) {
            candidate.active_id = next.0.clone();
            Some(next)
        } else {
            candidate.active_id.clear();
            None
        };
        let last_active = was_active && next.is_none();
        let next_yaml = next.map(|(_, yaml)| yaml);
        let local_nodes_path = self
            .paths
            .home
            .join(weir_contract::local_nodes::LOCAL_NODES_STORE_FILE);
        Ok(DeletePlan {
            id: id.to_string(),
            was_active,
            next_yaml,
            last_active,
            candidate_store: candidate,
            store_before: self.store.clone(),
            saved_bytes: fs::read(saved_path(&self.paths.home, id)).ok(),
            profile_bytes: if last_active {
                fs::read(&self.paths.profile_yaml).ok()
            } else {
                None
            },
            profile_json_bytes: if last_active {
                fs::read(&self.paths.profile_json).ok()
            } else {
                None
            },
            last_good_bytes: if last_active {
                fs::read(self.paths.run.join("last-good-subscription.yaml")).ok()
            } else {
                None
            },
            local_nodes_bytes: if id == "local-nodes" {
                fs::read(&local_nodes_path).ok()
            } else {
                None
            },
        })
    }

    pub(super) fn restore_delete_file(path: &Path, bytes: Option<&[u8]>) {
        match bytes {
            Some(bytes) => {
                let _ = weir_contract::write_bytes_atomic_with(path, bytes, |staged| {
                    let _ = crate::tun::protect_private_file(staged);
                });
                let _ = crate::tun::protect_private_file(path);
            }
            None => {
                let _ = fs::remove_file(path);
            }
        }
    }

    /// Commits a prepared delete after fallback preflight and TUN safety checks.
    /// A store write or file cleanup failure restores the previous store/files.
    pub fn commit_delete(&mut self, plan: DeletePlan) -> Result<Option<String>, String> {
        if plan.candidate_store.active_id.is_empty()
            && plan
                .candidate_store
                .entries
                .iter()
                .any(|entry| entry.id == plan.id)
        {
            return Err(
                weir_text!("删除事务状态无效", "Delete transaction state is invalid").to_string(),
            );
        }
        save_store(&self.paths.home, &plan.candidate_store)?;
        let saved = saved_path(&self.paths.home, &plan.id);
        let local_nodes_path = self
            .paths
            .home
            .join(weir_contract::local_nodes::LOCAL_NODES_STORE_FILE);
        let last_good = self.paths.run.join("last-good-subscription.yaml");
        let cleanup_result = (|| -> Result<(), String> {
            remove_if_exists(&saved)?;
            if plan.id == "local-nodes" {
                remove_if_exists(&local_nodes_path)?;
            }
            if plan.last_active {
                remove_if_exists(&self.paths.profile_yaml)?;
                remove_if_exists(&last_good)?;
                remove_if_exists(&self.paths.profile_json)?;
            }
            Ok(())
        })();
        if let Err(err) = cleanup_result {
            let _ = save_store(&self.paths.home, &plan.store_before);
            Self::restore_delete_file(&saved, plan.saved_bytes.as_deref());
            if plan.id == "local-nodes" {
                Self::restore_delete_file(&local_nodes_path, plan.local_nodes_bytes.as_deref());
            }
            if plan.last_active {
                Self::restore_delete_file(&self.paths.profile_yaml, plan.profile_bytes.as_deref());
                Self::restore_delete_file(&last_good, plan.last_good_bytes.as_deref());
                Self::restore_delete_file(
                    &self.paths.profile_json,
                    plan.profile_json_bytes.as_deref(),
                );
            }
            return Err(err);
        }
        self.store = plan.candidate_store;
        if !plan.was_active {
            return Ok(None);
        }
        if let Some(yaml) = plan.next_yaml {
            return Ok(Some(yaml));
        }
        Ok(Some(String::new()))
    }

    /// Removes a subscription and its saved YAML. Returns the next active
    /// cleaned YAML when another subscription should be applied, or an empty
    /// string when no subscription remains and the active profile was removed.
    pub fn delete(&mut self, id: &str) -> Result<Option<String>, String> {
        let plan = self.plan_delete(id)?;
        self.commit_delete(plan)
    }

    pub fn set_auto(&mut self, id: &str, auto_update: bool) -> Result<(), String> {
        let Some(entry) = self.store.entries.iter_mut().find(|entry| entry.id == id) else {
            return Err(weir_text!("订阅不存在", "Subscription not found").to_string());
        };
        entry.auto_update = auto_update;
        if auto_update && !matches!(entry.auto_interval_hours, 12 | 24 | 72) {
            entry.auto_interval_hours = 24;
        }
        if !auto_update {
            entry.auto_interval_hours = 0;
        }
        save_store(&self.paths.home, &self.store)
    }

    pub fn set_auto_schedule(&mut self, id: &str, hours: u16) -> Result<(), String> {
        if !matches!(hours, 0 | 12 | 24 | 72) {
            return Err(weir_text!(
                "自动更新周期仅支持关闭、12、24 或 72 小时",
                "Auto-update interval must be off, 12, 24 or 72 hours"
            )
            .to_string());
        }
        let Some(entry) = self.store.entries.iter_mut().find(|entry| entry.id == id) else {
            return Err(weir_text!("订阅不存在", "Subscription not found").to_string());
        };
        entry.auto_update = hours > 0;
        entry.auto_interval_hours = hours;
        save_store(&self.paths.home, &self.store)
    }

    pub fn update_entry(
        &mut self,
        id: &str,
        remark: Option<&str>,
        url: Option<&str>,
    ) -> Result<bool, String> {
        let cleaned_remark = match remark {
            Some(raw) => {
                let trimmed = raw.trim();
                if trimmed.chars().count() > 80 {
                    return Err(weir_text!(
                        "备注名称不能超过 80 个字符",
                        "Remark name cannot exceed 80 characters"
                    )
                    .to_string());
                }
                if trimmed.chars().any(char::is_control) {
                    return Err(weir_text!(
                        "备注名称包含控制字符",
                        "Remark name contains control characters"
                    )
                    .to_string());
                }
                Some(trimmed.to_string())
            }
            None => None,
        };
        let new_url = match url {
            Some(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    return Err(
                        weir_text!("订阅链接不能为空", "Subscription URL cannot be empty")
                            .to_string(),
                    );
                }
                Some(validate_subscription_url(trimmed)?)
            }
            None => None,
        };
        let Some(current_url) = self
            .store
            .entries
            .iter()
            .find(|entry| entry.id == id)
            .map(|entry| entry.url.clone())
        else {
            return Err(weir_text!("订阅不存在", "Subscription not found").to_string());
        };
        let url_changed = new_url
            .as_ref()
            .is_some_and(|candidate| candidate != &current_url);
        if let Some(candidate) = new_url.as_ref()
            && url_changed
        {
            register_redacted_url(candidate);
        }
        let mut candidate_store = self.store.clone();
        let Some(entry) = candidate_store
            .entries
            .iter_mut()
            .find(|entry| entry.id == id)
        else {
            return Err(weir_text!("订阅不存在", "Subscription not found").to_string());
        };
        if let Some(cleaned_remark) = cleaned_remark {
            entry.remark = cleaned_remark;
        }
        if url_changed && let Some(new_url) = new_url {
            entry.url = new_url;
        }
        save_store(&self.paths.home, &candidate_store)?;
        self.store = candidate_store;
        Ok(url_changed)
    }

    /// Applies a locally selected YAML file immediately. The caller preflights
    /// and applies the returned YAML first, then calls `commit_local`.
    pub fn prepare_local(&mut self, name: &str, raw_yaml: &str) -> Result<CleanOutcome, String> {
        let _ = name;
        let cleaned = clean_local_import(raw_yaml)?;
        self.pending = None;
        self.busy_action.clear();
        Ok(cleaned)
    }

    pub fn commit_local(
        &mut self,
        name: &str,
        raw_yaml: &str,
        cleaned: &CleanOutcome,
    ) -> Result<(), String> {
        let now = timestamp();
        let id = local_id(&cleaned.yaml);
        let legacy_id = legacy_local_id(name, raw_yaml);
        let entry_name = if name.trim().is_empty() {
            weir_text!("本地订阅", "Local profile").to_string()
        } else {
            name.trim().to_string()
        };
        let saved = saved_path(&self.paths.home, &id);
        let previous_saved = fs::read(&saved).ok();
        write_saved(&self.paths.home, &id, &cleaned.yaml).map_err(|err| err.to_string())?;
        let mut candidate = self.store.clone();
        let mut matched_indices: Vec<usize> = Vec::new();
        for (index, entry) in candidate.entries.iter().enumerate() {
            if !is_local_subscription_entry(entry) {
                continue;
            }
            let exact = entry.id == id;
            let legacy_match = entry.id == legacy_id;
            let content_match = exact
                || legacy_match
                || fs::read_to_string(saved_path(&self.paths.home, &entry.id))
                    .ok()
                    .is_some_and(|saved_text| local_id(&saved_text) == id);
            if content_match {
                matched_indices.push(index);
            }
        }
        if matched_indices.is_empty() {
            let same_name: Vec<usize> = candidate
                .entries
                .iter()
                .enumerate()
                .filter(|(_, entry)| is_local_subscription_entry(entry) && entry.name == entry_name)
                .map(|(index, _)| index)
                .collect();
            if same_name.len() == 1 {
                matched_indices.push(same_name[0]);
            }
        }
        let primary_index = matched_indices
            .iter()
            .copied()
            .find(|&index| candidate.entries[index].id == id)
            .or_else(|| matched_indices.first().copied());
        let mut old_ids_to_remove: Vec<String> = Vec::new();
        if let Some(primary) = primary_index {
            let entry = &mut candidate.entries[primary];
            let previous_id = entry.id.clone();
            entry.id = id.clone();
            entry.name = entry_name;
            entry.updated_at = now.clone();
            entry.last_attempt_at = now;
            entry.last_error.clear();
            entry.last_success_unix = now_unix();
            entry.skipped_nodes = cleaned.skipped_count();
            entry.total_nodes = cleaned.total_proxies as u32;
            entry.url.clear();
            if previous_id != id {
                old_ids_to_remove.push(previous_id);
            }
        } else {
            candidate.entries.push(StoredSubscription {
                id: id.clone(),
                name: entry_name,
                remark: String::new(),
                url: String::new(),
                auto_update: false,
                auto_interval_hours: 0,
                created_at: now.clone(),
                updated_at: now.clone(),
                last_attempt_at: now,
                last_error: String::new(),
                last_success_unix: now_unix(),
                last_auto_attempt_unix: 0,
                auto_failures: 0,
                skipped_nodes: cleaned.skipped_count(),
                total_nodes: cleaned.total_proxies as u32,
                usage: SubscriptionUsage::default(),
            });
        }
        let mut duplicate_indices: Vec<usize> = matched_indices
            .into_iter()
            .filter(|index| Some(*index) != primary_index)
            .collect();
        duplicate_indices.sort_unstable_by(|left, right| right.cmp(left));
        for index in duplicate_indices {
            let removed = candidate.entries.remove(index);
            if removed.id != id {
                old_ids_to_remove.push(removed.id);
            }
        }
        candidate.active_id = id.clone();
        let notice = skipped_notice(cleaned.skipped_count(), cleaned.total_proxies as u32);
        if let Err(err) = save_store(&self.paths.home, &candidate) {
            match previous_saved {
                Some(bytes) => {
                    let _ = write_saved(&self.paths.home, &id, &String::from_utf8_lossy(&bytes));
                }
                None => {
                    let _ = fs::remove_file(&saved);
                }
            }
            return Err(err);
        }
        let unique_old_ids: BTreeSet<String> = old_ids_to_remove
            .into_iter()
            .filter(|old_id| old_id != &id)
            .collect();
        for old_id in unique_old_ids {
            let _ = fs::remove_file(saved_path(&self.paths.home, &old_id));
        }
        self.store = candidate;
        self.publish_notice(notice, false);
        Ok(())
    }

    /// Cleans and validates a locally generated self-built node profile. DNS
    /// stays because the document is generated in-process, never downloaded.
    pub fn prepare_local_nodes(&self, raw_yaml: &str) -> Result<CleanOutcome, String> {
        clean_local_nodes_profile(raw_yaml)
    }

    /// Persists the unified Local Nodes entry under a stable id so every
    /// subsequent paste updates the same saved profile and entry.
    pub fn commit_local_nodes(
        &mut self,
        name: &str,
        cleaned: &CleanOutcome,
        nodes: &[serde_json::Value],
    ) -> Result<(), String> {
        let now = timestamp();
        let id = "local-nodes".to_string();
        let entry_name = if name.trim().is_empty() {
            weir_text!("我的自建", "Local Nodes").to_string()
        } else {
            name.trim().to_string()
        };
        write_saved(&self.paths.home, &id, &cleaned.yaml).map_err(|err| err.to_string())?;
        crate::local_nodes::save_nodes(&self.paths.home, nodes)?;
        if let Some(entry) = self.store.entries.iter_mut().find(|e| e.id == id) {
            entry.name = entry_name;
            entry.updated_at = now.clone();
            entry.last_attempt_at = now;
            entry.last_error.clear();
            entry.last_success_unix = now_unix();
            entry.skipped_nodes = cleaned.skipped_count();
            entry.total_nodes = cleaned.total_proxies as u32;
            entry.url.clear();
        } else {
            self.store.entries.push(StoredSubscription {
                id: id.clone(),
                name: entry_name,
                remark: String::new(),
                url: String::new(),
                auto_update: false,
                auto_interval_hours: 0,
                created_at: now.clone(),
                updated_at: now.clone(),
                last_attempt_at: now,
                last_error: String::new(),
                last_success_unix: now_unix(),
                last_auto_attempt_unix: 0,
                auto_failures: 0,
                skipped_nodes: cleaned.skipped_count(),
                total_nodes: cleaned.total_proxies as u32,
                usage: SubscriptionUsage::default(),
            });
        }
        self.store.active_id = id;
        let notice = skipped_notice(cleaned.skipped_count(), cleaned.total_proxies as u32);
        save_store(&self.paths.home, &self.store)?;
        self.publish_notice(notice, false);
        Ok(())
    }

    /// Ensures the active subscription is still backed by its last-good saved
    /// copy. Used when the live profile is missing or failed preflight.
    pub fn last_good_for_active(&self) -> Option<(String, String)> {
        let entry = self
            .store
            .entries
            .iter()
            .find(|entry| entry.id == self.store.active_id)?;
        let yaml = fs::read_to_string(saved_path(&self.paths.home, &entry.id)).ok()?;
        Some((entry.id.clone(), yaml))
    }

    pub fn any_saved_yaml(&self) -> Option<(String, String)> {
        self.store.entries.iter().find_map(|entry| {
            fs::read_to_string(saved_path(&self.paths.home, &entry.id))
                .ok()
                .map(|yaml| (entry.id.clone(), yaml))
        })
    }

    pub fn has_valid_entries(&self) -> bool {
        self.store
            .entries
            .iter()
            .any(|entry| saved_path(&self.paths.home, &entry.id).is_file())
    }
}
