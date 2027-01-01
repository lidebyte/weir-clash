use super::worker::{decoded_base64_unsupported_error, singbox_subscription_error};
use super::yaml::*;
use super::*;

pub fn validate_subscription_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(weir_text!("请输入订阅链接", "Enter a subscription URL").to_string());
    }
    let lower = trimmed.to_ascii_lowercase();
    if !(lower.starts_with("https://") || lower.starts_with("http://")) {
        return Err(weir_text!(
            "订阅链接需以 http:// 或 https:// 开头",
            "Subscription URL must start with http:// or https://"
        )
        .to_string());
    }
    if trimmed
        .chars()
        .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err(weir_text!(
            "订阅链接包含空白或控制字符",
            "Subscription URL contains whitespace or control characters"
        )
        .to_string());
    }
    if trimmed.contains('\\') {
        return Err(weir_text!(
            "订阅链接包含不支持的反斜杠字符",
            "Subscription URL contains unsupported backslash characters"
        )
        .to_string());
    }
    let host = url_host(trimmed);
    if host.is_empty() {
        return Err(weir_text!("订阅链接缺少主机名", "Subscription URL has no host").to_string());
    }
    if probe::static_host_forbidden(&host) {
        return Err(weir_text!(
            "订阅链接必须指向公网地址，不能使用本机、内网或保留地址",
            "Subscription URL must point to a public address, not a local, private or reserved host"
        )
        .to_string());
    }
    Ok(trimmed.to_string())
}

/// Host-only display form; never includes path, query, fragment or userinfo.
/// The host is normalized (lowercase ASCII, trailing dots stripped) so policy
/// checks and display always agree.
pub fn url_host(url: &str) -> String {
    let Some((_, rest)) = url.split_once("://") else {
        return String::new();
    };
    let authority = rest
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .rsplit('@')
        .next()
        .unwrap_or("");
    if authority.is_empty() {
        return String::new();
    }
    let host = if let Some(rest) = authority.strip_prefix('[') {
        let Some((inside, after)) = rest.split_once(']') else {
            return String::new();
        };
        let port_ok = after.is_empty()
            || after
                .strip_prefix(':')
                .is_some_and(|port| !port.is_empty() && port.chars().all(|ch| ch.is_ascii_digit()));
        if !port_ok {
            return String::new();
        }
        format!("[{inside}]")
    } else {
        let host = authority
            .rsplit_once(':')
            .filter(|(_, port)| !port.is_empty() && port.chars().all(|ch| ch.is_ascii_digit()))
            .map(|(host, _)| host.to_string())
            .unwrap_or_else(|| authority.to_string());
        if host.contains(':') {
            return String::new();
        }
        host
    };
    let Some(normalized) = probe::normalize_host(&host) else {
        return String::new();
    };
    if normalized.contains(':') {
        format!("[{normalized}]")
    } else {
        normalized
    }
}

pub(super) fn default_name(url: &str) -> String {
    let host = url_host(url);
    if host.is_empty() {
        weir_text!("远程订阅", "Remote subscription").to_string()
    } else {
        host
    }
}

pub(super) fn subscription_id(url: &str) -> String {
    let digest = Sha256::digest(url.as_bytes());
    digest.iter().take(6).map(|b| format!("{b:02x}")).collect()
}

/// Parses `upload=...; download=...; total=...; expire=...` into byte counts
/// and a unix expiry timestamp. Unknown or malformed fields are ignored.
pub fn parse_userinfo(header: &str) -> SubscriptionUsage {
    let mut usage = SubscriptionUsage::default();
    for part in header.split([';', ',']) {
        let Some((key, value)) = part.split_once('=') else {
            continue;
        };
        let Ok(number) = value.trim().parse::<u64>() else {
            continue;
        };
        match key.trim().to_ascii_lowercase().as_str() {
            "upload" => usage.upload = number,
            "download" => usage.download = number,
            "total" => usage.total = number,
            "expire" => usage.expire = number,
            _ => {}
        }
    }
    usage
}

/// Cleans a remote subscription payload: valid Clash YAML mappings go straight
/// to the security cleaner; otherwise a bounded Base64 payload is decoded and
/// converted from supported URI lists through the shared local parser.
pub(super) fn clean_remote_subscription(raw: &str) -> Result<CleanOutcome, String> {
    let stripped = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    if stripped.trim().is_empty() {
        return Err(weir_text!(
            "订阅内容为空；已保留上一份可用配置",
            "Subscription response was empty; the last-good profile was kept"
        )
        .to_string());
    }
    if looks_like_singbox_json(stripped) {
        return Err(singbox_subscription_error());
    }
    if looks_like_clash_yaml(stripped) {
        return clean_subscription(stripped);
    }
    // Only probe generic YAML mappings after the bounded structure precheck
    // and with the bounded anchor-aware parser, so malformed or explosive
    // input cannot trigger an unchecked YAML parser pass.
    if yaml_precheck(stripped).is_ok() {
        match parse_bounded_yaml_value(stripped, YAML_BUDGET_LIMITS) {
            Ok(YamlValue::Mapping(_)) => return clean_subscription(stripped),
            Ok(_) => {}
            Err(err @ (BoundedYamlError::Limit | BoundedYamlError::Depth)) => {
                return Err(bounded_yaml_error_message(err));
            }
            Err(BoundedYamlError::Invalid | BoundedYamlError::Merge) => {}
        }
    }
    let Some(decoded_bytes) = decode_base64_strict(stripped, SUBSCRIPTION_MAX_BYTES) else {
        return Err(weir_text!(
            "订阅内容既不是有效的 Clash YAML，也不是受支持的 Base64 节点列表；已保留上一份可用配置",
            "Subscription content is neither valid Clash YAML nor a supported Base64 node list; the last-good profile was kept"
        )
        .to_string());
    };
    if decoded_bytes.len() > SUBSCRIPTION_MAX_BYTES {
        return Err(weir_text!(
            "订阅内容超过 4 MiB 上限；已保留上一份可用配置",
            "Subscription response exceeded the 4 MiB limit; the last-good profile was kept"
        )
        .to_string());
    }
    let decoded = match String::from_utf8(decoded_bytes) {
        Ok(text) => text,
        Err(_) => {
            return Err(weir_text!(
                "订阅 Base64 解码后的内容不是有效文本；已保留上一份可用配置",
                "Decoded subscription Base64 content is not valid text; the last-good profile was kept"
            )
            .to_string());
        }
    };
    let decoded = decoded.strip_prefix('\u{feff}').unwrap_or(&decoded);
    let decoded_trimmed = decoded.trim();
    if decoded_trimmed.is_empty() {
        return Err(decoded_base64_unsupported_error());
    }
    if looks_like_singbox_json(decoded_trimmed) {
        return Err(singbox_subscription_error());
    }
    match parse_node_list(decoded_trimmed) {
        Ok(nodes) if !nodes.is_empty() => {
            let yaml = render_clash_profile(&nodes);
            return clean_subscription(&yaml);
        }
        Ok(_) => {}
        Err(LocalImportError::Unsupported) => {}
        Err(err) => {
            return Err(format!(
                weir_text!(
                    "订阅 Base64 解码后的节点列表无法解析：{}；已保留上一份可用配置",
                    "Decoded subscription Base64 node list could not be parsed: {}; the last-good profile was kept"
                ),
                err.message()
            ));
        }
    }
    if looks_like_clash_yaml(decoded_trimmed) {
        return clean_subscription(decoded_trimmed);
    }
    Err(decoded_base64_unsupported_error())
}

pub(super) const SUPPORTED_TYPES: &[&str] = weir_contract::local_nodes::SUPPORTED_PROXY_TYPES;

pub(super) fn yaml_key(key: &str) -> YamlValue {
    YamlValue::String(key.to_string())
}

pub(super) fn map_str<'a>(map: &'a serde_yaml::Mapping, key: &str) -> Option<&'a str> {
    map.get(yaml_key(key)).and_then(YamlValue::as_str)
}

pub(super) fn proxy_port(map: &serde_yaml::Mapping) -> Option<u16> {
    match map.get(yaml_key("port"))? {
        YamlValue::Number(number) => number
            .as_u64()
            .and_then(|port| u16::try_from(port).ok())
            .filter(|port| *port > 0),
        YamlValue::String(text) => text.trim().parse::<u16>().ok().filter(|port| *port > 0),
        _ => None,
    }
}

pub(super) fn non_empty(map: &serde_yaml::Mapping, key: &str) -> bool {
    map_str(map, key)
        .map(str::trim)
        .is_some_and(|value| !value.is_empty())
}

/// Validates one `proxies` entry and returns its name when usable.
pub(super) fn inspect_proxy(value: &YamlValue, index: usize) -> Result<String, String> {
    let Some(map) = value.as_mapping() else {
        return Err(format!("node#{index}"));
    };
    let name = map_str(map, "name")
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(str::to_string)
        .ok_or_else(|| format!("node#{}", index + 1))?;
    let kind = map_str(map, "type")
        .map(str::trim)
        .unwrap_or("")
        .to_ascii_lowercase();
    if kind.is_empty() || !SUPPORTED_TYPES.contains(&kind.as_str()) {
        return Err(name);
    }
    if !non_empty(map, "server") || proxy_port(map).is_none() {
        return Err(name);
    }
    let required: &[&str] = match kind.as_str() {
        "ss" => &["cipher", "password"],
        "ssr" => &["cipher", "password", "protocol"],
        "vmess" | "vless" => &["uuid"],
        "trojan" => &["password"],
        "snell" => &["psk"],
        _ => &[],
    };
    if required.iter().any(|field| !non_empty(map, field)) {
        return Err(name);
    }
    if kind == "vless" {
        // VLESS without a peer encryption method is still accepted by modern
        // mihomo, so only an invalid explicit port/name/uuid rejects here.
    }
    Ok(name)
}

#[derive(Clone, Copy)]
pub(super) enum CleanMode {
    Remote,
    LocalNodes,
    LocalImport,
}

impl CleanMode {
    fn allow_dns(self) -> bool {
        matches!(self, Self::LocalNodes | Self::LocalImport)
    }

    fn allow_sniffer(self) -> bool {
        matches!(self, Self::LocalImport)
    }
}

pub(super) fn strip_remote_top_level(
    root: &mut serde_yaml::Mapping,
    warnings: &mut Vec<String>,
    mode: CleanMode,
) {
    let keys: Vec<YamlValue> = root.keys().cloned().collect();
    for key in keys {
        let name = key.as_str().map(str::to_string).unwrap_or_default();
        let allowed = REMOTE_TOP_LEVEL_KEYS.contains(&name.as_str())
            || (mode.allow_dns() && name == "dns")
            || (mode.allow_sniffer() && name == "sniffer");
        if !allowed {
            root.remove(&key);
            if !name.is_empty() {
                warnings.push(format!("stripped remote top-level key `{name}`"));
            }
            continue;
        }
        if matches!(name.as_str(), "rule-providers" | "proxy-providers") {
            sanitize_provider_section(root, &name, warnings);
        } else if name == "dns" {
            sanitize_dns_yaml_section(root, warnings);
        }
    }
}

/// Tolerant cleaning before `mihomo -t`: strips unsafe remote top-level keys,
/// sanitizes providers and removes dangling proxy-group references.
pub fn clean_subscription(raw: &str) -> Result<CleanOutcome, String> {
    clean_subscription_with(raw, CleanMode::Remote)
}

/// Cleaning for the in-process generated self-built node profile: identical
/// proxy/group sanitizing, but the clean DNS template is retained.
pub fn clean_local_nodes_profile(raw: &str) -> Result<CleanOutcome, String> {
    clean_subscription_with(raw, CleanMode::LocalNodes)
}

/// Cleaning for user-imported local YAML profiles: keeps sanitized top-level
/// `dns` (without `dns.listen`) and `sniffer` alongside proxies, groups,
/// rules and providers while dropping conflicting listener/control fields.
pub fn clean_local_import(raw: &str) -> Result<CleanOutcome, String> {
    clean_subscription_with(raw, CleanMode::LocalImport)
}

/// Cleans each policy group's `use` list against the validated
/// `proxy-providers` map so dangling or unsafe provider references are
/// removed while valid provider-backed groups keep working.
pub(super) fn sanitize_group_provider_uses(
    root: &mut serde_yaml::Mapping,
    proxy_providers: &BTreeSet<String>,
    warnings: &mut Vec<String>,
) {
    let Some(groups) = root
        .get_mut(yaml_key("proxy-groups"))
        .and_then(YamlValue::as_sequence_mut)
    else {
        return;
    };
    for group in groups.iter_mut() {
        let Some(map) = group.as_mapping_mut() else {
            continue;
        };
        let Some(raw_use) = map.get(yaml_key("use")).cloned() else {
            continue;
        };
        match raw_use {
            YamlValue::Sequence(items) => {
                let before = items.len();
                let mut seen: BTreeSet<String> = BTreeSet::new();
                let mut kept: Vec<YamlValue> = Vec::with_capacity(items.len());
                for item in items {
                    let Some(name) = item.as_str().map(str::trim) else {
                        continue;
                    };
                    if proxy_providers.contains(name) && seen.insert(name.to_string()) {
                        kept.push(YamlValue::String(name.to_string()));
                    }
                }
                if kept.len() != before {
                    warnings.push(
                        "removed dangling proxy-provider references from proxy-group `use`"
                            .to_string(),
                    );
                }
                if kept.is_empty() {
                    map.remove(yaml_key("use"));
                } else {
                    map.insert(yaml_key("use"), YamlValue::Sequence(kept));
                }
            }
            _ => {
                map.remove(yaml_key("use"));
                warnings.push("removed non-list proxy-group `use` references".to_string());
            }
        }
    }
}

pub(super) fn group_has_provider_use(
    map: &serde_yaml::Mapping,
    proxy_providers: &BTreeSet<String>,
) -> bool {
    map.get(yaml_key("use"))
        .and_then(YamlValue::as_sequence)
        .is_some_and(|items| {
            items
                .iter()
                .filter_map(YamlValue::as_str)
                .any(|name| proxy_providers.contains(name.trim()))
        })
}

pub(super) fn clean_subscription_with(raw: &str, mode: CleanMode) -> Result<CleanOutcome, String> {
    let raw = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    yaml_precheck(raw)?;
    let mut doc =
        parse_bounded_yaml_document(raw, YAML_BUDGET_LIMITS).map_err(bounded_yaml_error_message)?;
    let mut node_count = 0usize;
    if !yaml_node_count(&doc, 0, &mut node_count) {
        return Err(weir_text!(
            "订阅 YAML 节点数量或嵌套深度超过上限",
            "Subscription YAML exceeded node count or nesting limits"
        )
        .to_string());
    }
    let mut warnings: Vec<String> = Vec::new();
    let Some(root) = doc.as_mapping_mut() else {
        return Err(weir_text!(
            "订阅顶层必须是 YAML 对象；已保留上一份可用配置",
            "Subscription root must be a YAML mapping; the last-good profile was kept"
        )
        .to_string());
    };
    strip_remote_top_level(root, &mut warnings, mode);
    let proxy_providers: BTreeSet<String> = root
        .get(yaml_key("proxy-providers"))
        .and_then(YamlValue::as_mapping)
        .map(|providers| {
            providers
                .keys()
                .filter_map(YamlValue::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    sanitize_group_provider_uses(root, &proxy_providers, &mut warnings);
    let mut kept: Vec<YamlValue> = Vec::new();
    let mut valid_names: BTreeSet<String> = BTreeSet::new();
    let mut skipped: Vec<String> = Vec::new();
    let mut total_proxies = 0usize;
    if root
        .get(yaml_key("proxies"))
        .is_some_and(YamlValue::is_null)
        && !proxy_providers.is_empty()
    {
        // Provider-only profiles sometimes keep an empty `proxies:` scalar.
        root.remove(yaml_key("proxies"));
    }
    if let Some(proxies_value) = root.get_mut(yaml_key("proxies")) {
        let Some(proxies) = proxies_value.as_sequence_mut() else {
            return Err(weir_text!(
                "订阅的 proxies 必须是列表",
                "Subscription `proxies` must be a list"
            )
            .to_string());
        };
        kept.reserve(proxies.len());
        for (index, proxy) in proxies.iter().enumerate() {
            match inspect_proxy(proxy, index) {
                Ok(name) => {
                    if valid_names.insert(name.clone()) {
                        kept.push(proxy.clone());
                    } else {
                        skipped.push(name);
                    }
                }
                Err(name) => skipped.push(name),
            }
        }
        if kept.is_empty() && proxy_providers.is_empty() {
            return Err(weir_text!(
                "订阅中没有可用的代理节点；已保留上一份可用配置",
                "Subscription contains no usable proxy nodes; the last-good profile was kept"
            )
            .to_string());
        }
        kept.sort_by_key(|proxy| {
            proxy
                .as_mapping()
                .and_then(|map| map_str(map, "name"))
                .is_some_and(is_informational_node)
        });
        total_proxies = kept.len();
        *proxies = kept;
    } else if proxy_providers.is_empty() {
        return Err(weir_text!(
            "订阅缺少 proxies 节点列表",
            "Subscription has no `proxies` list"
        )
        .to_string());
    }
    let mut group_names: BTreeSet<String> = BTreeSet::new();
    if let Some(groups) = root
        .get(yaml_key("proxy-groups"))
        .and_then(YamlValue::as_sequence)
    {
        for group in groups {
            if let Some(name) = group.as_mapping().and_then(|map| map_str(map, "name")) {
                group_names.insert(name.to_string());
            }
        }
    }
    let builtin = |name: &str| {
        matches!(
            name.to_ascii_uppercase().as_str(),
            "DIRECT" | "REJECT" | "REJECT-DROP" | "PASS" | "COMPATIBLE" | "GLOBAL"
        )
    };
    struct GroupInfo {
        name: String,
        empty: bool,
        has_non_group: bool,
        member_groups: BTreeMap<String, usize>,
    }
    let mut infos: Vec<GroupInfo> = Vec::new();
    let mut dependents: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    if let Some(groups) = root
        .get(yaml_key("proxy-groups"))
        .and_then(YamlValue::as_sequence)
    {
        for (index, group) in groups.iter().enumerate() {
            let Some(map) = group.as_mapping() else {
                continue;
            };
            let Some(name) = map_str(map, "name") else {
                continue;
            };
            let uses_providers = group_has_provider_use(map, &proxy_providers);
            let list = map
                .get(yaml_key("proxies"))
                .and_then(YamlValue::as_sequence);
            let empty = list.is_none_or(|items| items.is_empty());
            let mut has_non_group = empty || uses_providers;
            let mut member_groups: BTreeMap<String, usize> = BTreeMap::new();
            if let Some(items) = list {
                for member in items {
                    let Some(member) = member.as_str() else {
                        continue;
                    };
                    if valid_names.contains(member) || builtin(member) {
                        has_non_group = true;
                    } else if group_names.contains(member) {
                        *member_groups.entry(member.to_string()).or_insert(0) += 1;
                    } else if uses_providers && !member.trim().is_empty() {
                        // Provider-backed members are resolved at runtime; keep
                        // them and treat the group as anchored.
                        has_non_group = true;
                    }
                }
            }
            for member_name in member_groups.keys() {
                dependents
                    .entry(member_name.clone())
                    .or_default()
                    .push(index);
            }
            infos.push(GroupInfo {
                name: name.to_string(),
                empty,
                has_non_group,
                member_groups,
            });
        }
    }
    let mut alive_refs: Vec<usize> = infos
        .iter()
        .map(|info| info.member_groups.values().sum())
        .collect();
    let mut dropped_groups: BTreeSet<String> = BTreeSet::new();
    let mut queued: BTreeSet<String> = BTreeSet::new();
    let mut queue: VecDeque<String> = VecDeque::new();
    for (index, info) in infos.iter().enumerate() {
        let alive = alive_refs.get(index).copied().unwrap_or(0);
        if !info.empty && !info.has_non_group && alive == 0 && queued.insert(info.name.clone()) {
            dropped_groups.insert(info.name.clone());
            queue.push_back(info.name.clone());
        }
    }
    while let Some(name) = queue.pop_front() {
        if let Some(refs) = dependents.get(&name) {
            for &dep_index in refs {
                let Some(dep) = infos.get(dep_index) else {
                    continue;
                };
                let count = dep.member_groups.get(&name).copied().unwrap_or(0);
                let Some(alive) = alive_refs.get_mut(dep_index) else {
                    continue;
                };
                *alive = alive.saturating_sub(count);
                if !dep.empty
                    && !dep.has_non_group
                    && *alive == 0
                    && queued.insert(dep.name.clone())
                {
                    dropped_groups.insert(dep.name.clone());
                    queue.push_back(dep.name.clone());
                }
            }
        }
    }
    if let Some(groups) = root
        .get_mut(yaml_key("proxy-groups"))
        .and_then(YamlValue::as_sequence_mut)
    {
        groups.retain(|group| {
            group
                .as_mapping()
                .and_then(|map| map_str(map, "name"))
                .is_none_or(|name| !dropped_groups.contains(name))
        });
        for group in groups.iter_mut() {
            let Some(map) = group.as_mapping_mut() else {
                continue;
            };
            let uses_providers = group_has_provider_use(map, &proxy_providers);
            let Some(list) = map
                .get_mut(yaml_key("proxies"))
                .and_then(YamlValue::as_sequence_mut)
            else {
                continue;
            };
            let mut unique_members: BTreeSet<String> = BTreeSet::new();
            list.retain(|member| {
                let Some(member) = member.as_str() else {
                    return false;
                };
                let allowed = valid_names.contains(member)
                    || builtin(member)
                    || (group_names.contains(member) && !dropped_groups.contains(member))
                    || (uses_providers
                        && !group_names.contains(member)
                        && !member.trim().is_empty());
                allowed && unique_members.insert(member.to_string())
            });
            list.sort_by_key(|member| member.as_str().is_some_and(is_informational_node));
            let first_regular = list.iter().find_map(|member| {
                member
                    .as_str()
                    .filter(|name| !is_informational_node(name))
                    .map(str::to_string)
            });
            let now_is_info = map
                .get(yaml_key("now"))
                .and_then(YamlValue::as_str)
                .is_some_and(is_informational_node);
            if now_is_info && let Some(first_regular) = first_regular {
                map.insert(yaml_key("now"), YamlValue::String(first_regular));
            }
        }
    }
    if let Some(rules) = root
        .get_mut(yaml_key("rules"))
        .and_then(YamlValue::as_sequence_mut)
    {
        let mut seen_rules: BTreeSet<String> = BTreeSet::new();
        rules.retain(|rule| {
            let Some(text) = rule.as_str() else {
                return false;
            };
            let trimmed = text.trim();
            let parts: Vec<&str> = trimmed.split(',').map(str::trim).collect();
            let structurally_valid = parts.len() >= 2
                && parts.iter().all(|part| !part.is_empty())
                && (parts.len() > 2
                    || matches!(parts[0].to_ascii_uppercase().as_str(), "MATCH" | "FINAL"));
            if !structurally_valid {
                return false;
            }
            let valid_target = parts
                .iter()
                .skip(1)
                .all(|target| !dropped_groups.contains(*target));
            valid_target && seen_rules.insert(trimmed.to_string())
        });
    }
    let yaml = serde_yaml::to_string(&doc).map_err(|e| e.to_string())?;
    if yaml.len() > SUBSCRIPTION_MAX_BYTES {
        return Err(yaml_output_limit_error());
    }
    Ok(CleanOutcome {
        yaml,
        total_proxies,
        skipped_nodes: skipped,
        warnings,
    })
}

/// JSON helper for the UI: converts a subscription usage value into the
/// additive snapshot JSON shape used by diagnostics/tests.
pub fn usage_json(usage: &SubscriptionUsage) -> JsonValue {
    serde_json::json!({
        "upload": usage.upload,
        "download": usage.download,
        "total": usage.total,
        "expire": usage.expire,
        "used": usage.used(),
        "remaining": usage.remaining(),
    })
}
