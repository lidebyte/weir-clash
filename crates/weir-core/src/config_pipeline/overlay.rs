use super::*;

pub(super) fn apply_base_defaults(base: &mut Map<String, Value>, cfg: &PipelineConfig) {
    apply_locked_fields(base, cfg);
    base.insert(
        "profile".into(),
        json!({ "store-selected": true, "store-fake-ip": true }),
    );
    // Unified delay removes cold TCP/TLS/QUIC handshake time from latency
    // probes; user override fields applied later may still turn it off.
    base.insert("unified-delay".into(), json!(true));
    base.insert("rules".into(), json!(["MATCH,DIRECT"]));
}

/// Top-level listener/control-plane fields that external documents (profile,
/// legacy override, structured override) must never contribute. They are
/// structurally removed before Weir's locked fields are written; controlled
/// overrides may only re-add the explicitly allowed subset afterwards.
pub(super) const FIXED_LISTENER_FIELDS: &[&str] = &[
    "mixed-port",
    "port",
    "socks-port",
    "redir-port",
    "tproxy-port",
    "listeners",
    "external-controller",
    "external-controller-tls",
    "external-controller-pipe",
    "external-controller-unix",
    "external-controller-cors",
    "external-doh-server",
    "external-ui",
    "external-ui-url",
    "secret",
    "bind-address",
    "allow-lan",
    "authentication",
    "tunnels",
];

pub(super) fn is_locked_listener_key(key: &str) -> bool {
    FIXED_LISTENER_FIELDS.contains(&key)
        || key.starts_with("external-controller-")
        || key.starts_with("external-ui")
        || key.starts_with("tun-service")
        || key.starts_with("tun_service")
}

pub(super) fn is_external_protected_field(key: &str) -> bool {
    PROTECTED_FIELDS.contains(&key)
        || override_doc::PROTECTED_CONTROL_FIELDS.contains(&key)
        || is_locked_listener_key(key)
}

pub(super) fn apply_locked_fields(base: &mut Map<String, Value>, cfg: &PipelineConfig) {
    base.retain(|key, _| !is_locked_listener_key(key));
    base.insert("mixed-port".into(), json!(cfg.mixed_port));
    base.insert("bind-address".into(), json!("127.0.0.1"));
    base.insert("allow-lan".into(), json!(false));
    base.insert("mode".into(), json!(cfg.mode));
    let log_level = cfg.log_level.trim();
    base.insert(
        "log-level".into(),
        json!(if log_level.is_empty() {
            "warning"
        } else {
            log_level
        }),
    );
    base.insert(
        "external-controller".into(),
        json!(format!("127.0.0.1:{}", cfg.api_port)),
    );
    base.insert("secret".into(), json!(cfg.secret));
}

/// Removes `dns.listen` from the composed DNS object. Weir never binds a DNS
/// listener, so an externally supplied listen address (commonly
/// `0.0.0.0:53` or `127.0.0.1:53`) must never reach preflight or live reload,
/// regardless of the TUN switch state.
pub(super) fn strip_dns_listen(composed: &mut Map<String, Value>) {
    if let Some(dns) = composed.get_mut("dns").and_then(Value::as_object_mut) {
        dns.remove("listen");
    }
}

/// Creates provider cache parent directories below the core `-d` sandbox
/// (`paths.preflight_data` for `mihomo -t`, `paths.run` for the live core)
/// for every safe relative provider `path` in the composed config. Normalized
/// paths never contain `..`, drive prefixes or absolute roots, so directories
/// are only ever created inside the given sandbox bases.
pub(super) fn ensure_provider_dirs(bases: &[&Path], composed: &Map<String, Value>) {
    for section in ["rule-providers", "proxy-providers"] {
        let Some(providers) = composed.get(section).and_then(Value::as_object) else {
            continue;
        };
        for provider in providers.values() {
            let Some(raw_path) = provider.get("path").and_then(Value::as_str) else {
                continue;
            };
            let Some(normalized) = crate::subscription::normalize_provider_relative_path(raw_path)
            else {
                continue;
            };
            for base in bases {
                let target = base.join(&normalized);
                if let Some(parent) = target.parent() {
                    let _ = fs::create_dir_all(parent);
                }
            }
        }
    }
}

/// Geodata defaults:
/// - `geox-url` falls back to a reachable mirror when neither profile nor
///   override supplies one (mainland networks otherwise stall `mihomo -t`);
/// - `geodata-loader` falls back to `standard` unless either document
///   explicitly sets it. Explicit values (including `"memconservative"`) and
///   `geox-url: {}` are always respected.
pub(super) fn apply_geodata_defaults(
    composed: &mut Map<String, Value>,
    override_root: &Map<String, Value>,
    profile_root: Option<&Map<String, Value>>,
) {
    let explicit_geox = override_root.contains_key("geox-url")
        || profile_root.is_some_and(|root| root.contains_key("geox-url"));
    if !explicit_geox {
        composed.insert(
            "geox-url".to_string(),
            json!({
                "geoip": format!("{GEODATA_MIRROR_BASE}/geoip.dat"),
                "geosite": format!("{GEODATA_MIRROR_BASE}/geosite.dat"),
                "mmdb": format!("{GEODATA_MIRROR_BASE}/geoip.metadb"),
                "asn": format!("{GEODATA_MIRROR_BASE}/GeoLite2-ASN.mmdb"),
            }),
        );
    }
    let explicit_loader = override_root.contains_key("geodata-loader")
        || profile_root.is_some_and(|root| root.contains_key("geodata-loader"));
    if !explicit_loader {
        composed.insert("geodata-loader".to_string(), json!(DEFAULT_GEODATA_LOADER));
    }
}

/// Preflight runs with `-d run/preflight` while the live core runs with
/// `-d run`. Without sharing, a GeoSite.dat downloaded for `mihomo -t` is
/// invisible to the runtime core, which then tries to fetch it again and dies
/// on restricted networks. Copy geodata files into the runtime data dir after
/// a successful preflight (best-effort, atomic replace).
pub(super) fn share_preflight_geodata(paths: &RuntimePaths) {
    let _ = fs::create_dir_all(&paths.run);
    for name in GEODATA_FILES {
        let src = paths.preflight_data.join(name);
        let Ok(meta) = fs::metadata(&src) else {
            continue;
        };
        if !meta.is_file() || meta.len() == 0 {
            continue;
        }
        let dst = paths.run.join(name);
        if fs::metadata(&dst).is_ok_and(|existing| existing.len() == meta.len()) {
            continue;
        }
        let tmp = paths
            .run
            .join(format!("{name}.share-tmp-{}", next_temp_nonce()));
        let staged = (|| -> std::io::Result<()> {
            fs::copy(&src, &tmp)?;
            let file = fs::OpenOptions::new().write(true).open(&tmp)?;
            file.sync_all()?;
            drop(file);
            weir_contract::replace_path_atomic(&tmp, &dst)
        })();
        if staged.is_err() {
            let _ = fs::remove_file(&tmp);
        }
    }
}

/// TUN linkage: the Weir switch is the single authority for `tun.enable` and
/// the adapter `device`; external profile/override values can never enable TUN
/// or rename the adapter. Override/profile keep authority over allowed TUN
/// details and DNS settings; missing DNS keys fall back to neutral defaults,
/// `dns.listen` is always stripped and the Tailscale CGNAT exclude is ensured.
pub(super) fn apply_tun_linkage(
    composed: &mut Map<String, Value>,
    override_root: &Map<String, Value>,
    profile_root: Option<&Map<String, Value>>,
    tun_enabled: bool,
) {
    strip_dns_listen(composed);
    let external_tun_present = composed.contains_key("tun")
        || override_root.contains_key("tun")
        || profile_root.is_some_and(|root| root.contains_key("tun"));
    let mut tun_obj = composed
        .get("tun")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    if tun_enabled {
        // Weir owns these two fields unconditionally; allowed controlled TUN
        // keys (stack, mtu, ...) still apply on top of the composed object.
        tun_obj.insert("enable".into(), json!(true));
        tun_obj.insert("device".into(), json!("Weir"));
        tun_obj
            .entry("stack".to_string())
            .or_insert_with(|| json!(DEFAULT_TUN_STACK));
        tun_obj
            .entry("auto-route".to_string())
            .or_insert_with(|| json!(true));
        tun_obj
            .entry("auto-detect-interface".to_string())
            .or_insert_with(|| json!(true));
        tun_obj
            .entry("dns-hijack".to_string())
            .or_insert_with(|| json!(["any:53"]));
        let mut excludes: Vec<Value> = match tun_obj.get("route-exclude-address") {
            Some(Value::Array(items)) => items.clone(),
            Some(Value::String(text)) if !text.trim().is_empty() => {
                vec![json!(text.trim())]
            }
            _ => Vec::new(),
        };
        if !excludes
            .iter()
            .any(|item| item.as_str() == Some(TAILSCALE_CGNAT_EXCLUDE))
        {
            excludes.insert(0, json!(TAILSCALE_CGNAT_EXCLUDE));
        }
        tun_obj.insert("route-exclude-address".into(), Value::Array(excludes));
        composed.insert("tun".into(), Value::Object(tun_obj));

        let mut dns = composed
            .get("dns")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        dns.remove("listen");
        let final_dns_enable = dns.get("enable").and_then(Value::as_bool);
        if final_dns_enable == Some(false) {
            strip_dns_listen(composed);
            return;
        }
        if final_dns_enable.is_none() {
            dns.entry("enable".to_string())
                .or_insert_with(|| json!(true));
            dns.entry("enhanced-mode".to_string())
                .or_insert_with(|| json!("fake-ip"));
            dns.entry("fake-ip-range".to_string())
                .or_insert_with(|| json!("198.18.0.1/16"));
        }
        if !has_dns_values(&dns, "default-nameserver") {
            dns.insert(
                "default-nameserver".to_string(),
                json!(neutral_nameservers()),
            );
        }
        if !has_dns_values(&dns, "nameserver") {
            dns.insert("nameserver".to_string(), json!(neutral_nameservers()));
        }
        let fake_ip_active = dns.get("enable").and_then(Value::as_bool).unwrap_or(true)
            && dns
                .get("enhanced-mode")
                .and_then(Value::as_str)
                .unwrap_or("fake-ip")
                .eq_ignore_ascii_case("fake-ip");
        if fake_ip_active && !dns.contains_key("fake-ip-filter") {
            dns.insert("fake-ip-filter".to_string(), json!(DEFAULT_FAKE_IP_FILTER));
        }
        composed.insert("dns".into(), Value::Object(dns));
    } else if external_tun_present || !tun_obj.is_empty() {
        // TUN off: force `enable=false` for any externally supplied TUN object
        // (including an empty `tun: {}`) so external YAML can never turn TUN on.
        // No TUN object is synthesized when no source supplied one.
        tun_obj.insert("enable".into(), json!(false));
        composed.insert("tun".into(), Value::Object(tun_obj));
    }
}

pub(super) fn has_dns_values(dns: &Map<String, Value>, key: &str) -> bool {
    match dns.get(key) {
        Some(Value::Array(items)) => !items.is_empty(),
        Some(Value::String(text)) => !text.trim().is_empty(),
        _ => false,
    }
}

pub(super) fn sink_informational_entries(composed: &mut Map<String, Value>) {
    if let Some(proxies) = composed.get_mut("proxies").and_then(Value::as_array_mut) {
        proxies.sort_by_key(|proxy| {
            proxy
                .get("name")
                .and_then(Value::as_str)
                .is_some_and(weir_contract::is_informational_node)
        });
    }
    if let Some(groups) = composed
        .get_mut("proxy-groups")
        .and_then(Value::as_array_mut)
    {
        for group in groups {
            let Some(map) = group.as_object_mut() else {
                continue;
            };
            let Some(members) = map.get_mut("proxies").and_then(Value::as_array_mut) else {
                continue;
            };
            members.sort_by_key(|member| {
                member
                    .as_str()
                    .is_some_and(weir_contract::is_informational_node)
            });
            let first_regular = members.iter().find_map(|member| {
                member
                    .as_str()
                    .filter(|name| !weir_contract::is_informational_node(name))
                    .map(str::to_string)
            });
            let now_is_info = map
                .get("now")
                .and_then(Value::as_str)
                .is_some_and(weir_contract::is_informational_node);
            if now_is_info && let Some(first_regular) = first_regular {
                map.insert("now".into(), Value::String(first_regular));
            }
        }
    }
}
