//! Consumer subscription lifecycle: download with a Clash-compatible UA,
//! `Subscription-Userinfo` parsing, tolerant cleaning before `mihomo -t`,
//! multi-subscription storage and last-good retention.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, Sender, TryRecvError, channel};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use chrono::Local;
use serde::Deserializer as SerdeDeserializer;
use serde::de::{
    DeserializeSeed, EnumAccess, Error as DeError, MapAccess, SeqAccess, VariantAccess, Visitor,
};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use serde_yaml::Value as YamlValue;
use serde_yaml::value::{Tag, TaggedValue};
use sha2::{Digest, Sha256};
use weir_contract::local_nodes::{
    ImportError as LocalImportError, TextDecodeError, decode_base64_strict, decode_text_bytes,
    looks_like_clash_yaml, looks_like_singbox_json, parse_node_list, render_clash_profile,
};
use weir_contract::{
    RuntimePaths, SubscriptionEntry, SubscriptionSnapshot, SubscriptionUsage,
    is_informational_node, register_redacted_url, weir_text,
};

use crate::probe;

use self::storage::load_store;

mod parser;
mod storage;
mod worker;
mod yaml;

pub use self::parser::{
    clean_local_import, clean_local_nodes_profile, clean_subscription, parse_userinfo, url_host,
    usage_json, validate_subscription_url,
};
pub use self::storage::saved_path;
pub use self::worker::fetch_subscription;
#[cfg(test)]
pub(crate) use self::worker::fetch_subscription_for_test;
pub(crate) use self::yaml::{
    normalize_provider_relative_path, sanitize_composed_provider_paths,
    validate_provider_section_json, validate_provider_sections_json,
};

pub const SUBSCRIPTION_UA: &str = "clash.meta mihomo/1.19.35 (Weir)";
pub const SUBSCRIPTION_FETCH_TIMEOUT_MS: u64 = 15_000;
pub const SUBSCRIPTION_MAX_BYTES: usize = weir_contract::local_nodes::LOCAL_DOCUMENT_MAX_BYTES;
const AUTO_REFRESH_BACKOFF_SECS: [u64; 4] = [300, 900, 3600, 21_600];
const STORE_FILE: &str = "subscriptions.json";
const SUB_DIR: &str = "subscriptions";
const RECOVERED_PROFILE_ID: &str = "recovered-profile";

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
struct StoredSubscription {
    id: String,
    name: String,
    #[serde(default)]
    remark: String,
    url: String,
    #[serde(default)]
    auto_update: bool,
    #[serde(default)]
    auto_interval_hours: u16,
    #[serde(default)]
    created_at: String,
    #[serde(default)]
    updated_at: String,
    #[serde(default)]
    last_attempt_at: String,
    #[serde(default)]
    last_error: String,
    #[serde(default)]
    last_success_unix: u64,
    #[serde(default)]
    last_auto_attempt_unix: u64,
    #[serde(default)]
    auto_failures: u32,
    #[serde(default)]
    skipped_nodes: u32,
    #[serde(default)]
    total_nodes: u32,
    #[serde(default)]
    usage: SubscriptionUsage,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct SubscriptionStore {
    #[serde(default = "store_version")]
    version: u32,
    #[serde(default)]
    active_id: String,
    #[serde(default)]
    entries: Vec<StoredSubscription>,
}

fn store_version() -> u32 {
    1
}

fn auto_refresh_backoff_secs(failures: u32) -> u64 {
    let index = match failures {
        0 | 1 => 0,
        2 => 1,
        3 => 2,
        _ => 3,
    };
    AUTO_REFRESH_BACKOFF_SECS[index]
}

fn effective_auto_interval_hours(entry: &StoredSubscription) -> u64 {
    if !entry.auto_update {
        return 0;
    }
    match entry.auto_interval_hours {
        12 | 24 | 72 => u64::from(entry.auto_interval_hours),
        _ => 24,
    }
}

fn auto_refresh_due(entry: &StoredSubscription, now: u64) -> bool {
    let interval_hours = effective_auto_interval_hours(entry);
    if interval_hours == 0 {
        return false;
    }
    let interval_secs = interval_hours.saturating_mul(60 * 60);
    let stale = entry.last_success_unix == 0
        || now.saturating_sub(entry.last_success_unix) >= interval_secs;
    if !stale {
        return false;
    }
    if entry.last_auto_attempt_unix == 0 {
        return true;
    }
    now.saturating_sub(entry.last_auto_attempt_unix)
        >= auto_refresh_backoff_secs(entry.auto_failures)
}

impl Default for SubscriptionStore {
    fn default() -> Self {
        Self {
            version: 1,
            active_id: String::new(),
            entries: Vec::new(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct CleanOutcome {
    pub yaml: String,
    pub total_proxies: usize,
    pub skipped_nodes: Vec<String>,
    pub warnings: Vec<String>,
}

impl CleanOutcome {
    pub fn skipped_count(&self) -> u32 {
        self.skipped_nodes.len() as u32
    }
}

#[derive(Clone, Debug)]
pub struct FetchedSubscription {
    pub cleaned: CleanOutcome,
    pub usage: SubscriptionUsage,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JobKind {
    Add,
    Refresh,
    AutoRefresh,
}

#[derive(Clone, Debug)]
pub struct PendingJob {
    pub id: String,
    pub url: String,
    pub name_hint: String,
    pub auto_update: bool,
    pub kind: JobKind,
    pub token: u64,
}

#[derive(Clone, Debug)]
pub struct JobOutcome {
    pub job: PendingJob,
    pub result: Result<FetchedSubscription, String>,
}

#[derive(Clone, Debug)]
pub struct DeletePlan {
    id: String,
    was_active: bool,
    next_yaml: Option<String>,
    last_active: bool,
    candidate_store: SubscriptionStore,
    store_before: SubscriptionStore,
    saved_bytes: Option<Vec<u8>>,
    profile_bytes: Option<Vec<u8>>,
    profile_json_bytes: Option<Vec<u8>>,
    last_good_bytes: Option<Vec<u8>>,
    local_nodes_bytes: Option<Vec<u8>>,
}

impl DeletePlan {
    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn was_active(&self) -> bool {
        self.was_active
    }

    pub fn next_yaml(&self) -> Option<&str> {
        self.next_yaml.as_deref()
    }

    pub fn is_last_active(&self) -> bool {
        self.last_active
    }
}

pub struct SubscriptionManager {
    paths: RuntimePaths,
    store: SubscriptionStore,
    pending: Option<PendingJob>,
    next_job_token: u64,
    tx: Sender<JobOutcome>,
    rx: Receiver<JobOutcome>,
    busy_action: String,
    last_notice: String,
    last_notice_error: bool,
    notice_seq: u64,
    last_auto_sweep: Option<Instant>,
    #[cfg(test)]
    fail_next_spawn: bool,
}

pub fn skipped_notice(skipped: u32, total: u32) -> String {
    if skipped == 0 {
        format!(
            weir_text!(
                "订阅已更新 · {total} 个节点",
                "Subscription updated · {total} nodes"
            ),
            total = total
        )
    } else {
        format!(
            weir_text!(
                "已跳过 {skipped} 个无效节点 · 保留 {kept} 个可用节点",
                "Skipped {skipped} invalid nodes · kept {kept} usable nodes"
            ),
            skipped = skipped,
            kept = total
        )
    }
}

impl SubscriptionManager {
    pub fn new(paths: &RuntimePaths) -> Self {
        let store = load_store(&paths.home);
        let (tx, rx) = channel();
        Self {
            paths: paths.clone(),
            store,
            pending: None,
            next_job_token: 0,
            tx,
            rx,
            busy_action: String::new(),
            last_notice: String::new(),
            last_notice_error: false,
            notice_seq: 0,
            last_auto_sweep: None,
            #[cfg(test)]
            fail_next_spawn: false,
        }
    }

    pub(super) fn publish_notice(&mut self, notice: String, error: bool) {
        self.last_notice = notice;
        self.last_notice_error = error;
        self.notice_seq = self.notice_seq.wrapping_add(1);
    }

    pub fn snapshot(&self) -> SubscriptionSnapshot {
        let busy = self.pending.is_some();
        let entries = self
            .store
            .entries
            .iter()
            .map(|entry| SubscriptionEntry {
                id: entry.id.clone(),
                name: entry.name.clone(),
                remark: entry.remark.clone(),
                host: url_host(&entry.url),
                active: entry.id == self.store.active_id,
                auto_update: entry.auto_update,
                auto_interval_hours: if effective_auto_interval_hours(entry) == 0 {
                    0
                } else {
                    effective_auto_interval_hours(entry) as u16
                },
                updated_at: entry.updated_at.clone(),
                last_error: entry.last_error.clone(),
                skipped_nodes: entry.skipped_nodes,
                total_nodes: entry.total_nodes,
                usage: entry.usage.clone(),
                has_saved: saved_path(&self.paths.home, &entry.id).is_file(),
            })
            .collect();
        SubscriptionSnapshot {
            entries,
            active_id: self.store.active_id.clone(),
            has_profile: self.paths.active_profile().is_some(),
            busy,
            busy_action: if busy {
                self.busy_action.clone()
            } else {
                String::new()
            },
            last_notice: self.last_notice.clone(),
            last_notice_error: self.last_notice_error,
            notice_seq: self.notice_seq,
        }
    }

    pub fn is_busy(&self) -> bool {
        self.pending.is_some()
    }

    pub fn clear_notice(&mut self) {
        self.last_notice.clear();
        self.last_notice_error = false;
    }

    pub fn active_id(&self) -> &str {
        &self.store.active_id
    }

    pub fn active_usage(&self) -> Option<SubscriptionUsage> {
        self.store
            .entries
            .iter()
            .find(|entry| entry.id == self.store.active_id)
            .map(|entry| entry.usage.clone())
    }
}

#[cfg(test)]
mod tests;
