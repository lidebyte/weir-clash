#[cfg(test)]
use super::*;

#[test]
fn subscription_provider_safe_paths_are_normalized_and_unsafe_paths_removed() {
    let raw = r#"
proxies:
  - { name: "Tokyo-1", type: trojan, server: jp.example.test, port: 443, password: pass }
proxy-groups:
  - name: "PROXY"
    type: select
    proxies: ["Tokyo-1"]
rule-providers:
  safe:
    type: http
    behavior: domain
    url: https://rules.example.test/set.yaml
    path: "./ruleset/safe.yaml"
  unsafe:
    type: http
    behavior: domain
    url: https://rules.example.test/other.yaml
    path: "../../escape.yaml"
proxy-providers:
  safe-provider:
    type: http
    url: https://providers.example.test/a.yaml
    path: "providers/safe.yaml"
  unsafe-provider:
    type: http
    url: https://providers.example.test/b.yaml
    path: "C:\\Users\\alice\\provider.yaml"
rules:
  - "MATCH,PROXY"
"#;
    let cleaned = clean_subscription(raw).expect("sanitized subscription");
    let doc: YamlValue = serde_yaml::from_str(&cleaned.yaml).unwrap();
    let root = doc.as_mapping().unwrap();
    let rule_providers = root
        .get(yaml_key("rule-providers"))
        .and_then(YamlValue::as_mapping)
        .unwrap();
    let safe_path = rule_providers
        .get(yaml_key("safe"))
        .and_then(YamlValue::as_mapping)
        .and_then(|map| map.get(yaml_key("path")))
        .and_then(YamlValue::as_str);
    assert_eq!(
        safe_path,
        Some("ruleset/safe.yaml"),
        "safe relative provider path must be preserved and normalized"
    );
    let unsafe_entry = rule_providers
        .get(yaml_key("unsafe"))
        .and_then(YamlValue::as_mapping)
        .expect("provider with unsafe path is kept");
    assert!(unsafe_entry.get(yaml_key("path")).is_none());
    let proxy_providers = root
        .get(yaml_key("proxy-providers"))
        .and_then(YamlValue::as_mapping)
        .unwrap();
    assert_eq!(
        proxy_providers
            .get(yaml_key("safe-provider"))
            .and_then(YamlValue::as_mapping)
            .and_then(|map| map.get(yaml_key("path")))
            .and_then(YamlValue::as_str),
        Some("providers/safe.yaml")
    );
    assert!(
        proxy_providers
            .get(yaml_key("unsafe-provider"))
            .and_then(YamlValue::as_mapping)
            .is_some_and(|map| map.get(yaml_key("path")).is_none()),
        "unsafe provider path is removed while the provider stays"
    );
}

#[test]
fn local_import_keeps_sanitized_dns_and_sniffer_and_drops_conflicting_fields() {
    let raw = r#"
mixed-port: 7890
port: 7891
socks-port: 7892
redir-port: 7893
tproxy-port: 7894
external-controller: 127.0.0.1:9090
secret: external-secret-must-go
allow-lan: true
bind-address: "*"
listeners:
  - { name: evil, type: http, port: 18080 }
tun:
  enable: true
  stack: system
dns:
  enable: true
  listen: 0.0.0.0:53
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  fake-ip-filter: ["*.lan"]
  nameserver:
    - 1.1.1.1
  default-nameserver:
    - 223.5.5.5
  nameserver-policy:
    "geosite:cn":
      - 223.5.5.5
    "geosite:private":
      - 192.168.1.1
sniffer:
  enable: true
  sniff:
    TLS:
      ports: [443]
hosts:
  "bank.example": "203.0.113.9"
proxies:
  - { name: "TUIC v5 Demo", type: tuic, server: 203.0.113.10, port: 8443, uuid: 11111111-2222-3333-4444-555555555555, password: pass }
proxy-groups:
  - name: "PROXY"
    type: select
    proxies: ["TUIC v5 Demo"]
rule-providers:
  safe:
    type: http
    behavior: domain
    url: https://rules.example.test/set.yaml
    path: "./ruleset/safe.yaml"
rules:
  - "MATCH,PROXY"
"#;
    let cleaned = clean_local_import(raw).expect("local import cleaned");
    let doc: YamlValue = serde_yaml::from_str(&cleaned.yaml).unwrap();
    let root = doc.as_mapping().unwrap();
    for key in [
        "mixed-port",
        "port",
        "socks-port",
        "redir-port",
        "tproxy-port",
        "external-controller",
        "secret",
        "allow-lan",
        "bind-address",
        "listeners",
        "tun",
        "hosts",
    ] {
        assert!(
            root.get(yaml_key(key)).is_none(),
            "{key} must be stripped from local import"
        );
    }
    let dns = root
        .get(yaml_key("dns"))
        .and_then(YamlValue::as_mapping)
        .expect("sanitized dns is preserved for local import");
    assert!(dns.get(yaml_key("listen")).is_none(), "dns.listen stripped");
    assert_eq!(
        dns.get(yaml_key("enhanced-mode"))
            .and_then(YamlValue::as_str),
        Some("fake-ip")
    );
    let policy = dns
        .get(yaml_key("nameserver-policy"))
        .and_then(YamlValue::as_mapping)
        .expect("nameserver-policy preserved");
    assert!(policy.contains_key(yaml_key("geosite:cn")));
    assert!(policy.contains_key(yaml_key("geosite:private")));
    let sniffer = root
        .get(yaml_key("sniffer"))
        .and_then(YamlValue::as_mapping)
        .expect("sniffer preserved for local import");
    assert_eq!(
        sniffer.get(yaml_key("enable")).and_then(YamlValue::as_bool),
        Some(true)
    );
    assert!(root.get(yaml_key("proxies")).is_some());
    assert!(root.get(yaml_key("proxy-groups")).is_some());
    assert!(root.get(yaml_key("rules")).is_some());
    let provider_path = root
        .get(yaml_key("rule-providers"))
        .and_then(YamlValue::as_mapping)
        .and_then(|providers| providers.get(yaml_key("safe")))
        .and_then(YamlValue::as_mapping)
        .and_then(|map| map.get(yaml_key("path")))
        .and_then(YamlValue::as_str);
    assert_eq!(provider_path, Some("ruleset/safe.yaml"));
}

#[test]
fn remote_subscription_still_strips_dns_and_sniffer() {
    let raw = r#"
sniffer:
  enable: true
dns:
  enable: true
  listen: 0.0.0.0:53
proxies:
  - { name: ok, type: trojan, server: a.example.test, port: 443, password: p }
"#;
    let cleaned = clean_subscription(raw).unwrap();
    let doc: YamlValue = serde_yaml::from_str(&cleaned.yaml).unwrap();
    let root = doc.as_mapping().unwrap();
    assert!(root.get(yaml_key("dns")).is_none());
    assert!(root.get(yaml_key("sniffer")).is_none());
}

#[test]
fn deduplicated_and_skipped_nodes_keep_group_counts_consistent() {
    let raw = r#"
proxies:
  - { name: "A", type: trojan, server: a.example.test, port: 443, password: p }
  - { name: "B", type: trojan, server: b.example.test, port: 443, password: p }
  - { name: "A", type: trojan, server: a.example.test, port: 443, password: p }
  - { name: "Bad-Port", type: ss, server: bad.example.test, port: 99999, cipher: aes-128-gcm, password: p }
  - { name: "C", type: trojan, server: c.example.test, port: 443, password: p }
  - { name: "B", type: trojan, server: b.example.test, port: 443, password: p }
proxy-groups:
  - name: "PROXY"
    type: select
    now: "A"
    proxies: ["A", "B", "A", "Bad-Port", "C", "B", "DIRECT"]
rules:
  - "MATCH,PROXY"
"#;
    let cleaned = clean_local_import(raw).expect("duplicate nodes cleaned");
    assert_eq!(cleaned.total_proxies, 3);
    assert_eq!(cleaned.skipped_count(), 3);
    let doc: YamlValue = serde_yaml::from_str(&cleaned.yaml).unwrap();
    let root = doc.as_mapping().unwrap();
    let groups = root
        .get(yaml_key("proxy-groups"))
        .and_then(YamlValue::as_sequence)
        .unwrap();
    assert_eq!(groups.len(), 1);
    let members: Vec<&str> = groups[0]
        .as_mapping()
        .and_then(|map| map.get(yaml_key("proxies")))
        .and_then(YamlValue::as_sequence)
        .unwrap()
        .iter()
        .filter_map(YamlValue::as_str)
        .collect();
    assert_eq!(members, vec!["A", "B", "C", "DIRECT"]);
    assert_eq!(
        members.iter().filter(|member| **member != "DIRECT").count(),
        cleaned.total_proxies
    );
    let notice = skipped_notice(cleaned.skipped_count(), cleaned.total_proxies as u32);
    assert!(notice.contains('3'), "{notice}");
}

#[test]
fn local_import_accepts_utf8_bom_for_small_and_multi_node_documents() {
    let small = format!(
        "\u{feff}{}",
        r#"proxies:
  - { name: "BOM One", type: trojan, server: a.example.test, port: 443, password: p }
proxy-groups:
  - name: "PROXY"
    type: select
    proxies: ["BOM One"]
rules:
  - "MATCH,PROXY"
"#
    );
    let cleaned = clean_local_import(&small).expect("small BOM local YAML");
    assert_eq!(cleaned.total_proxies, 1);
    assert_eq!(cleaned.skipped_count(), 0);
    assert!(!cleaned.yaml.starts_with('\u{feff}'));
    let doc: YamlValue = serde_yaml::from_str(&cleaned.yaml).unwrap();
    let names: Vec<&str> = doc
        .as_mapping()
        .and_then(|root| root.get(yaml_key("proxies")))
        .and_then(YamlValue::as_sequence)
        .unwrap()
        .iter()
        .filter_map(|proxy| proxy.as_mapping().and_then(|map| map_str(map, "name")))
        .collect();
    assert_eq!(names, vec!["BOM One"]);

    let multi = format!(
        "\u{feff}{}",
        r#"proxies:
  - { name: "HK BOM 1", type: trojan, server: hk.example.test, port: 443, password: p }
  - { name: "JP BOM 2", type: trojan, server: jp.example.test, port: 443, password: p }
  - { name: "SG BOM 3", type: trojan, server: sg.example.test, port: 443, password: p }
  - { name: "US BOM 4", type: trojan, server: us.example.test, port: 443, password: p }
proxy-groups:
  - name: "PROXY"
    type: select
    proxies: ["HK BOM 1", "JP BOM 2", "SG BOM 3", "US BOM 4"]
rules:
  - "MATCH,PROXY"
"#
    );
    let cleaned = clean_local_import(&multi).expect("multi-node BOM local YAML");
    assert_eq!(cleaned.total_proxies, 4);
    assert_eq!(cleaned.skipped_count(), 0);
    assert!(!cleaned.yaml.starts_with('\u{feff}'));
    let doc: YamlValue = serde_yaml::from_str(&cleaned.yaml).unwrap();
    let root = doc.as_mapping().unwrap();
    let group_members = root
        .get(yaml_key("proxy-groups"))
        .and_then(YamlValue::as_sequence)
        .and_then(|groups| groups.first())
        .and_then(YamlValue::as_mapping)
        .and_then(|group| group.get(yaml_key("proxies")))
        .and_then(YamlValue::as_sequence)
        .map(|members| members.len())
        .unwrap_or(0);
    assert_eq!(group_members, 4);

    let root = std::env::temp_dir().join(format!(
        "weir-sub-bom-test-{}-{}",
        std::process::id(),
        now_unix()
    ));
    let paths = RuntimePaths::new(&root);
    paths.ensure_dirs().unwrap();
    let mut manager = SubscriptionManager::new(&paths);
    let prepared = manager
        .prepare_local("bom.yaml", &multi)
        .expect("prepare local BOM file");
    assert_eq!(prepared.total_proxies, 4);
    manager
        .commit_local("bom.yaml", &multi, &prepared)
        .expect("commit local BOM file");
    let snapshot = manager.snapshot();
    assert_eq!(snapshot.entries.len(), 1);
    assert_eq!(snapshot.entries[0].total_nodes, 4);
    let saved = fs::read_to_string(saved_path(&paths.home, &snapshot.entries[0].id)).unwrap();
    assert!(!saved.starts_with('\u{feff}'));
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn provider_only_subscription_is_cleaned_and_keeps_use_groups_and_rules() {
    let raw = r#"
proxy-providers:
  airport:
    type: http
    url: https://providers.example.test/nodes.yaml
    path: providers/airport.yaml
proxy-groups:
  - name: PROXY
    type: select
    use: [airport]
  - name: AUTO
    type: url-test
    use: [airport]
    url: http://www.gstatic.com/generate_204
    interval: 300
rules:
  - DOMAIN-SUFFIX,example.test,PROXY
  - MATCH,AUTO
"#;
    let cleaned = clean_subscription(raw).expect("provider-only subscription cleaned");
    assert_eq!(cleaned.total_proxies, 0);
    assert_eq!(cleaned.skipped_count(), 0);
    let doc: YamlValue = serde_yaml::from_str(&cleaned.yaml).unwrap();
    let root = doc.as_mapping().unwrap();
    let providers = root
        .get(yaml_key("proxy-providers"))
        .and_then(YamlValue::as_mapping)
        .expect("proxy-providers preserved");
    assert!(providers.contains_key(yaml_key("airport")));
    let groups = root
        .get(yaml_key("proxy-groups"))
        .and_then(YamlValue::as_sequence)
        .expect("proxy-groups preserved");
    assert_eq!(groups.len(), 2);
    let first = groups[0].as_mapping().unwrap();
    let uses: Vec<&str> = first
        .get(yaml_key("use"))
        .and_then(YamlValue::as_sequence)
        .expect("use preserved")
        .iter()
        .filter_map(YamlValue::as_str)
        .collect();
    assert_eq!(uses, vec!["airport"]);
    let rules = root
        .get(yaml_key("rules"))
        .and_then(YamlValue::as_sequence)
        .expect("rules preserved");
    assert_eq!(rules.len(), 2);

    let empty_list = format!("proxies: []\n{raw}");
    let cleaned = clean_subscription(&empty_list).expect("empty proxies with provider");
    assert_eq!(cleaned.total_proxies, 0);
    let doc: YamlValue = serde_yaml::from_str(&cleaned.yaml).unwrap();
    let root = doc.as_mapping().unwrap();
    assert_eq!(
        root.get(yaml_key("proxies"))
            .and_then(YamlValue::as_sequence)
            .map(|items| items.len()),
        Some(0)
    );

    let null_list = format!("proxies:\n{raw}");
    let cleaned = clean_subscription(&null_list).expect("null proxies with provider");
    assert_eq!(cleaned.total_proxies, 0);
    let doc: YamlValue = serde_yaml::from_str(&cleaned.yaml).unwrap();
    let root = doc.as_mapping().unwrap();
    assert!(root.get(yaml_key("proxy-providers")).is_some());
}

#[test]
fn mixed_inline_and_provider_config_preserves_provider_members_use_and_rules() {
    let raw = r#"
proxies:
  - { name: "Inline A", type: trojan, server: a.example.test, port: 443, password: p }
  - { name: "Inline Bad", type: ss, server: b.example.test, port: 99999 }
proxy-providers:
  airport:
    type: http
    url: https://providers.example.test/nodes.yaml
  local:
    type: http
    url: http://127.0.0.1/private.yaml
proxy-groups:
  - name: PROXY
    type: select
    use: [airport, ghost]
    proxies: ["Inline A", "Provider Node X", "DIRECT", "Provider Node X"]
  - name: DEAD
    type: select
    proxies: ["Inline Bad"]
rules:
  - "DOMAIN-SUFFIX,example.test,PROXY"
  - "MATCH,DEAD"
"#;
    let cleaned = clean_subscription(raw).expect("mixed provider config cleaned");
    assert_eq!(cleaned.total_proxies, 1, "only inline nodes count");
    assert_eq!(cleaned.skipped_count(), 1);
    assert!(
        cleaned
            .warnings
            .iter()
            .any(|warning| warning.contains("proxy-providers"))
    );
    assert!(
        cleaned
            .warnings
            .iter()
            .any(|warning| warning.contains("`use`"))
    );
    let doc: YamlValue = serde_yaml::from_str(&cleaned.yaml).unwrap();
    let root = doc.as_mapping().unwrap();
    let providers = root
        .get(yaml_key("proxy-providers"))
        .and_then(YamlValue::as_mapping)
        .unwrap();
    assert!(providers.contains_key(yaml_key("airport")));
    assert!(!providers.contains_key(yaml_key("local")));
    let groups = root
        .get(yaml_key("proxy-groups"))
        .and_then(YamlValue::as_sequence)
        .unwrap();
    assert_eq!(groups.len(), 1);
    let group = groups[0].as_mapping().unwrap();
    let uses: Vec<&str> = group
        .get(yaml_key("use"))
        .and_then(YamlValue::as_sequence)
        .unwrap()
        .iter()
        .filter_map(YamlValue::as_str)
        .collect();
    assert_eq!(uses, vec!["airport"]);
    let members: Vec<&str> = group
        .get(yaml_key("proxies"))
        .and_then(YamlValue::as_sequence)
        .unwrap()
        .iter()
        .filter_map(YamlValue::as_str)
        .collect();
    assert_eq!(members, vec!["Inline A", "Provider Node X", "DIRECT"]);
    let rules: Vec<&str> = root
        .get(yaml_key("rules"))
        .and_then(YamlValue::as_sequence)
        .unwrap()
        .iter()
        .filter_map(YamlValue::as_str)
        .collect();
    assert_eq!(rules, vec!["DOMAIN-SUFFIX,example.test,PROXY"]);
}

#[test]
fn provider_only_without_valid_providers_is_rejected() {
    let private_and_file = r#"
proxy-providers:
  local:
    type: http
    url: http://127.0.0.1/private.yaml
  file:
    type: file
    url: https://providers.example.test/x.yaml
proxy-groups:
  - name: PROXY
    type: select
    use: [local, file]
rules:
  - MATCH,PROXY
"#;
    assert!(clean_subscription(private_and_file).is_err());
    assert!(clean_subscription("proxies: []\n").is_err());
    let dangling_use = r#"
proxy-groups:
  - name: PROXY
    type: select
    use: [ghost]
rules:
  - MATCH,PROXY
"#;
    assert!(clean_subscription(dangling_use).is_err());
}

#[test]
fn remote_provider_only_yaml_and_singbox_json_are_handled() {
    let provider_yaml = r#"proxy-providers:
  airport:
    type: http
    url: https://providers.example.test/nodes.yaml
proxy-groups:
  - name: PROXY
    type: select
    use: [airport]
rules:
  - MATCH,PROXY
"#;
    let (port, handle) = serve_once("200 OK", provider_yaml.as_bytes().to_vec());
    let url = format!("http://127.0.0.1:{port}/sub?token=must-not-leak");
    register_redacted_url(&url);
    let fetched =
        fetch_subscription_for_test(&url, None).expect("provider-only subscription imported");
    handle.join().expect("mock server");
    assert_eq!(fetched.cleaned.total_proxies, 0);
    let doc: YamlValue = serde_yaml::from_str(&fetched.cleaned.yaml).unwrap();
    let root = doc.as_mapping().unwrap();
    assert!(root.get(yaml_key("proxy-providers")).is_some());
    let groups = root
        .get(yaml_key("proxy-groups"))
        .and_then(YamlValue::as_sequence)
        .unwrap();
    assert!(
        groups[0]
            .as_mapping()
            .and_then(|map| map.get(yaml_key("use")))
            .and_then(YamlValue::as_sequence)
            .is_some_and(|items| items.iter().any(|item| item.as_str() == Some("airport")))
    );

    let singbox = r#"{"inbounds":[{"type":"mixed","tag":"mixed"}],"outbounds":[{"type":"vless","tag":"proxy","server":"a.example.test","server_port":443,"uuid":"11111111-2222-3333-4444-555555555555"}],"route":{"rules":[]}}"#;
    let (port, handle) = serve_once("200 OK", singbox.as_bytes().to_vec());
    let url = format!("http://127.0.0.1:{port}/sub?token=must-not-leak");
    register_redacted_url(&url);
    let err = fetch_subscription_for_test(&url, None).unwrap_err();
    handle.join().expect("mock server");
    assert!(err.contains("Sing-box"));
    assert!(err.contains(weir_contract::weir_text!("上一份可用配置", "last-good")));
    assert!(!err.contains("a.example.test"));
    assert!(!err.contains("must-not-leak"));
}

#[test]
fn contract_uri_schemes_align_with_core_supported_types() {
    use weir_contract::local_nodes::{
        NODE_URI_SCHEME_TYPES, SUPPORTED_NODE_URI_SCHEMES, SUPPORTED_PROXY_TYPES,
        node_uri_config_type,
    };
    assert_eq!(SUPPORTED_TYPES, SUPPORTED_PROXY_TYPES);
    assert_eq!(
        SUPPORTED_NODE_URI_SCHEMES.len(),
        NODE_URI_SCHEME_TYPES.len()
    );
    for (idx, (scheme, canonical)) in NODE_URI_SCHEME_TYPES.iter().enumerate() {
        assert_eq!(
            node_uri_config_type(scheme),
            Some(*canonical),
            "scheme mapper sample #{idx} drifted"
        );
        assert!(
            SUPPORTED_NODE_URI_SCHEMES.contains(scheme),
            "scheme list sample #{idx} missing"
        );
        assert!(
            SUPPORTED_TYPES.contains(canonical),
            "core supported type sample #{idx} missing"
        );
    }
}

#[test]
fn base64_decoder_accepts_standard_url_safe_whitespace_and_rejects_bad_input() {
    let decode_subscription_base64 =
        |input: &str| decode_base64_strict(input, SUBSCRIPTION_MAX_BYTES);
    assert_eq!(
        decode_subscription_base64("dHJvamFu").unwrap(),
        b"trojan".to_vec()
    );
    assert_eq!(
        decode_subscription_base64("dHJv\namFu\r\n").unwrap(),
        b"trojan".to_vec()
    );
    assert_eq!(decode_subscription_base64("Pz8/").unwrap(), b"???".to_vec());
    assert_eq!(decode_subscription_base64("Pz8_").unwrap(), b"???".to_vec());
    for bad in ["", "A", "====", "Pz8_*", "Pz8_=A", "AB"] {
        assert!(
            decode_subscription_base64(bad).is_none(),
            "invalid base64 must be rejected"
        );
    }
}

#[test]
fn remote_base64_subscription_decodes_standard_whitespace_payload() {
    let payload = "trojan://secret-pass@a.example.test:443#Tokyo%2001\nvless://11111111-2222-3333-4444-555555555555@b.example.test:443#Osaka";
    let encoded = base64_encode(payload);
    let wrapped = encoded
        .as_bytes()
        .chunks(24)
        .map(|chunk| std::str::from_utf8(chunk).unwrap())
        .collect::<Vec<_>>()
        .join("\r\n\t ");
    let (port, handle) = serve_once("200 OK", wrapped.into_bytes());
    let url = format!("http://127.0.0.1:{port}/sub?token=must-not-leak");
    register_redacted_url(&url);
    let fetched = fetch_subscription_for_test(&url, None).expect("base64 subscription imported");
    let request = handle.join().expect("mock server");
    assert!(request.starts_with("GET /sub"));
    assert_eq!(fetched.cleaned.total_proxies, 2);
    assert_eq!(fetched.cleaned.skipped_count(), 0);
    let doc: YamlValue = serde_yaml::from_str(&fetched.cleaned.yaml).unwrap();
    let root = doc.as_mapping().unwrap();
    let names: Vec<&str> = root
        .get(yaml_key("proxies"))
        .and_then(YamlValue::as_sequence)
        .unwrap()
        .iter()
        .filter_map(|proxy| proxy.as_mapping().and_then(|map| map_str(map, "name")))
        .collect();
    assert_eq!(names, vec!["Tokyo 01", "Osaka"]);
    let groups = root
        .get(yaml_key("proxy-groups"))
        .and_then(YamlValue::as_sequence)
        .unwrap();
    assert_eq!(
        groups[0].as_mapping().and_then(|map| map_str(map, "name")),
        Some("PROXY")
    );
}

#[test]
fn remote_url_safe_base64_subscription_decodes_node_list() {
    let payload = "trojan://pass@a.example.test:443#\u{07ff}\u{07ff}\u{07ff}";
    let standard = base64_encode(payload);
    let url_safe = standard.replace('+', "-").replace('/', "_");
    assert!(
        url_safe.contains('_') || url_safe.contains('-'),
        "fixture must exercise URL-safe alphabet characters"
    );
    let wrapped = url_safe
        .as_bytes()
        .chunks(10)
        .map(|chunk| std::str::from_utf8(chunk).unwrap())
        .collect::<Vec<_>>()
        .join("\n ");
    let (port, handle) = serve_once("200 OK", wrapped.into_bytes());
    let url = format!("http://127.0.0.1:{port}/sub?token=must-not-leak");
    register_redacted_url(&url);
    let fetched = fetch_subscription_for_test(&url, None).expect("url-safe base64 imported");
    handle.join().expect("mock server");
    assert_eq!(fetched.cleaned.total_proxies, 1);
    let doc: YamlValue = serde_yaml::from_str(&fetched.cleaned.yaml).unwrap();
    let proxy = doc
        .as_mapping()
        .unwrap()
        .get(yaml_key("proxies"))
        .and_then(YamlValue::as_sequence)
        .and_then(|items| items.first())
        .and_then(YamlValue::as_mapping)
        .unwrap();
    assert_eq!(map_str(proxy, "type"), Some("trojan"));
}

#[test]
fn remote_base64_malformed_and_unsupported_return_bilingual_errors_without_leaks() {
    let cases: Vec<(Vec<u8>, &str)> = vec![
        (b"%%% not base64 or yaml %%%".to_vec(), "Base64"),
        (
            base64_encode("hello world not a node list").into_bytes(),
            "Base64",
        ),
        (vec![0xff, 0x00, 0xfe], "UTF-8"),
        (vec![0xff, 0xfe, 0x00], "UTF-16"),
    ];
    for (body, needle) in cases {
        let (port, handle) = serve_once("200 OK", body);
        let url = format!("http://127.0.0.1:{port}/sub?token=must-not-leak");
        register_redacted_url(&url);
        let err = fetch_subscription_for_test(&url, None).unwrap_err();
        handle.join().expect("mock server");
        assert!(err.contains(needle), "error must mention {needle}: {err}");
        if needle == "Base64" {
            assert!(err.contains("YAML"), "error must mention YAML: {err}");
        }
        assert!(
            err.contains(weir_contract::weir_text!("上一份可用配置", "last-good")),
            "error must mention last-good retention"
        );
        assert!(!err.contains("must-not-leak"));
        assert!(!err.contains("127.0.0.1"));
    }
    let malformed_nodes = base64_encode("trojan://secret-pass@a.example.test:443#Ok\nnot-a-node");
    let (port, handle) = serve_once("200 OK", malformed_nodes.into_bytes());
    let url = format!("http://127.0.0.1:{port}/sub?token=must-not-leak");
    register_redacted_url(&url);
    let err = fetch_subscription_for_test(&url, None).unwrap_err();
    handle.join().expect("mock server");
    assert!(err.contains("Base64"));
    assert!(
        err.contains('2'),
        "line number must survive decoded parsing"
    );
    assert!(!err.contains("secret-pass"));
    assert!(!err.contains("must-not-leak"));
}

#[test]
fn base64_decoded_growth_beyond_limit_is_rejected() {
    let huge = "A".repeat(((SUBSCRIPTION_MAX_BYTES / 3) + 4) * 4);
    assert!(decode_base64_strict(&huge, SUBSCRIPTION_MAX_BYTES).is_none());
}

#[test]
fn auto_refresh_backoff_escalates_and_resets_after_success() {
    let now = 1_000_000u64;
    let legacy_daily_interval_secs = 24 * 60 * 60;
    let mut entry = StoredSubscription {
        auto_update: true,
        last_success_unix: now.saturating_sub(legacy_daily_interval_secs),
        ..StoredSubscription::default()
    };
    assert!(auto_refresh_due(&entry, now));
    entry.last_auto_attempt_unix = now - 299;
    entry.auto_failures = 1;
    assert!(!auto_refresh_due(&entry, now));
    entry.last_auto_attempt_unix = now - 300;
    assert!(auto_refresh_due(&entry, now));
    entry.auto_failures = 2;
    entry.last_auto_attempt_unix = now - 899;
    assert!(!auto_refresh_due(&entry, now));
    entry.last_auto_attempt_unix = now - 900;
    assert!(auto_refresh_due(&entry, now));
    entry.auto_failures = 3;
    entry.last_auto_attempt_unix = now - 3600;
    assert!(auto_refresh_due(&entry, now));
    entry.auto_failures = 4;
    entry.last_auto_attempt_unix = now - 21_599;
    assert!(!auto_refresh_due(&entry, now));
    entry.last_auto_attempt_unix = now - 21_600;
    assert!(auto_refresh_due(&entry, now));
    entry.auto_failures = 99;
    entry.last_auto_attempt_unix = now - 21_600;
    assert!(auto_refresh_due(&entry, now));
    entry.last_success_unix = now - 60;
    assert!(!auto_refresh_due(&entry, now));
    entry.auto_update = false;
    assert!(!auto_refresh_due(&entry, now));
}

#[test]
fn persistence_failure_rolls_back_saved_profile_and_keeps_previous_store() {
    let root = std::env::temp_dir().join(format!(
        "weir-sub-persist-rollback-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let paths = RuntimePaths::new(&root);
    paths.ensure_dirs().unwrap();
    let mut manager = SubscriptionManager::new(&paths);
    let yaml = "proxies:\n  - { name: ok, type: trojan, server: a.example.test, port: 443, password: p }\n";
    let cleaned = clean_local_import(yaml).expect("clean local import");
    let id = local_id(&cleaned.yaml);
    let saved = saved_path(&paths.home, &id);
    if let Some(parent) = saved.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(&saved, b"old-saved-yaml").unwrap();
    fs::create_dir_all(store_path(&paths.home)).unwrap();
    let err = manager
        .commit_local("persist.yaml", yaml, &cleaned)
        .expect_err("store persistence failure must surface");
    assert!(!err.is_empty());
    assert_eq!(fs::read(&saved).unwrap(), b"old-saved-yaml");
    assert!(manager.snapshot().entries.is_empty());
    assert_eq!(manager.snapshot().notice_seq, 0);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn repeated_success_notices_advance_the_monotonic_cursor() {
    let root = std::env::temp_dir().join(format!(
        "weir-sub-notice-seq-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let paths = RuntimePaths::new(&root);
    paths.ensure_dirs().unwrap();
    let mut manager = SubscriptionManager::new(&paths);
    let yaml = "proxies:\n  - { name: ok, type: trojan, server: a.example.test, port: 443, password: p }\n";
    let cleaned = clean_local_import(yaml).expect("clean local import");
    manager
        .commit_local("notice.yaml", yaml, &cleaned)
        .expect("first commit");
    let first = manager.snapshot();
    assert_eq!(first.notice_seq, 1);
    manager
        .commit_local("notice.yaml", yaml, &cleaned)
        .expect("second commit");
    let second = manager.snapshot();
    assert_eq!(second.notice_seq, 2);
    assert_eq!(first.last_notice, second.last_notice);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn background_spawn_failure_does_not_leave_subscription_manager_busy() {
    let root = temp_home("spawn-fail");
    let paths = RuntimePaths::new(&root);
    let mut manager = SubscriptionManager::new(&paths);
    manager.fail_next_spawn = true;
    let error = manager
        .start_add("https://provider.example.test/sub.yaml", None, None)
        .expect_err("spawn failure must surface an error");
    assert!(!error.is_empty());
    assert!(!manager.is_busy());
    let snapshot = manager.snapshot();
    assert!(!snapshot.busy);
    assert!(snapshot.busy_action.is_empty());
    assert!(snapshot.last_notice_error);
    assert!(manager.poll().is_none());
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn subscription_remark_and_url_edit_persist_with_legacy_store_compatibility() {
    let root = temp_home("edit-meta");
    let paths = RuntimePaths::new(&root);
    fs::create_dir_all(root.join("subscriptions")).unwrap();
    fs::write(
        root.join("subscriptions/sublegacy.yaml"),
        "proxies:\n  - { name: ok, type: trojan, server: a.example.test, port: 443, password: p }\n",
    )
    .unwrap();
    fs::write(
        root.join("subscriptions.json"),
        br#"{"version":1,"active_id":"sublegacy","entries":[{"id":"sublegacy","name":"Legacy","url":"https://old.example.test/api?token=old-secret","auto_update":true}]}"#,
    )
    .unwrap();
    let mut manager = SubscriptionManager::new(&paths);
    let snapshot = manager.snapshot();
    let entry = &snapshot.entries[0];
    assert_eq!(entry.remark, "");
    assert_eq!(
        entry.auto_interval_hours, 24,
        "legacy auto_update entries surface the compatible 24-hour cadence"
    );
    assert_eq!(entry.host, "old.example.test");
    assert_eq!(effective_auto_interval_hours(&manager.store.entries[0]), 24);
    assert!(
        !serde_json::to_string(&snapshot)
            .unwrap()
            .contains("old-secret")
    );

    assert!(
        manager
            .update_entry(
                "sublegacy",
                Some(" 主力机场 "),
                Some("https://new.example.test/sub?token=new-secret"),
            )
            .expect("editing remark and URL must persist")
    );
    let snapshot = manager.snapshot();
    assert_eq!(snapshot.entries[0].remark, "主力机场");
    assert_eq!(snapshot.entries[0].host, "new.example.test");
    assert_eq!(snapshot.entries[0].name, "Legacy");
    assert!(
        !serde_json::to_string(&snapshot)
            .unwrap()
            .contains("new-secret")
    );
    assert!(saved_path(&paths.home, "sublegacy").is_file());

    assert!(
        manager
            .update_entry(
                "sublegacy",
                Some("主力机场"),
                Some("ftp://bad.example.test/x")
            )
            .is_err(),
        "invalid URL edits must be rejected"
    );
    assert_eq!(manager.snapshot().entries[0].host, "new.example.test");
    manager
        .set_auto_schedule("sublegacy", 12)
        .expect("12-hour schedule must persist");
    assert_eq!(manager.snapshot().entries[0].auto_interval_hours, 12);
    assert!(
        manager.set_auto_schedule("sublegacy", 5).is_err(),
        "unsupported schedules must be rejected"
    );

    let reloaded = SubscriptionManager::new(&paths);
    let snapshot = reloaded.snapshot();
    assert_eq!(snapshot.entries[0].remark, "主力机场");
    assert_eq!(snapshot.entries[0].host, "new.example.test");
    assert_eq!(snapshot.entries[0].auto_interval_hours, 12);
    assert!(
        !serde_json::to_string(&snapshot)
            .unwrap()
            .contains("new-secret"),
        "snapshot must keep exposing host-only URLs"
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn auto_refresh_interval_respects_per_subscription_hours_and_legacy_default() {
    let now = 10_000_000u64;
    let mut entry = StoredSubscription {
        auto_update: true,
        auto_interval_hours: 12,
        last_success_unix: now - (12 * 3600 - 1),
        ..StoredSubscription::default()
    };
    assert!(!auto_refresh_due(&entry, now));
    entry.last_success_unix = now - 12 * 3600;
    assert!(auto_refresh_due(&entry, now));

    entry.auto_interval_hours = 72;
    entry.last_success_unix = now - (24 * 3600);
    assert!(!auto_refresh_due(&entry, now));
    entry.last_success_unix = now - 72 * 3600;
    assert!(auto_refresh_due(&entry, now));

    entry.auto_interval_hours = 0;
    entry.last_success_unix = now - (24 * 3600 - 1);
    assert!(!auto_refresh_due(&entry, now));
    assert_eq!(effective_auto_interval_hours(&entry), 24);
    entry.last_success_unix = now - 24 * 3600;
    assert!(auto_refresh_due(&entry, now));

    entry.auto_interval_hours = 5;
    assert_eq!(effective_auto_interval_hours(&entry), 24);
    entry.auto_interval_hours = 0;
    entry.auto_update = false;
    assert_eq!(effective_auto_interval_hours(&entry), 0);
    assert!(!auto_refresh_due(&entry, now));
}

#[test]
fn scheduled_refresh_failure_keeps_last_good_profile_and_store_active() {
    let root = temp_home("scheduled-rollback");
    let paths = RuntimePaths::new(&root);
    let mut manager = SubscriptionManager::new(&paths);
    let job = PendingJob {
        id: "sched1".into(),
        url: "https://sub.example.test/api?token=secret".into(),
        name_hint: "scheduled".into(),
        auto_update: true,
        kind: JobKind::Add,
        token: 0,
    };
    let yaml = "proxies:\n  - { name: ok, type: trojan, server: a.example.test, port: 443, password: p }\n";
    let cleaned = clean_subscription(yaml).unwrap();
    manager
        .commit_success(
            &job,
            FetchedSubscription {
                cleaned,
                usage: SubscriptionUsage::default(),
            },
        )
        .unwrap();
    let saved_before = fs::read(saved_path(&paths.home, "sched1")).unwrap();
    fs::write(&paths.profile_yaml, "active-profile-before").unwrap();
    let auto_job = PendingJob {
        id: "sched1".into(),
        url: job.url.clone(),
        name_hint: job.name_hint.clone(),
        auto_update: true,
        kind: JobKind::AutoRefresh,
        token: 0,
    };
    manager.record_failure(
        Some(&auto_job),
        "mihomo -t preflight failed; the last-good profile was kept".into(),
    );
    assert_eq!(
        fs::read(saved_path(&paths.home, "sched1")).unwrap(),
        saved_before,
        "scheduled refresh failure must keep the saved last-good YAML intact"
    );
    assert_eq!(
        fs::read(&paths.profile_yaml).unwrap(),
        b"active-profile-before",
        "scheduled refresh failure must never overwrite the active profile"
    );
    let snapshot = manager.snapshot();
    assert_eq!(snapshot.active_id, "sched1");
    assert!(snapshot.last_notice_error);
    assert!(snapshot.entries[0].last_error.contains("last-good"));
    assert_eq!(manager.store.entries[0].auto_failures, 1);
    assert_eq!(manager.last_good_for_active().unwrap().0, "sched1");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn dirty_corpus_yaml_anchor_merge_forms_are_safely_flattened() {
    let anchored = r#"
base: &base
  type: trojan
  server: a.example.test
  port: 443
  password: p
proxies:
  - <<: *base
    name: merged
"#;
    let cleaned = clean_subscription(anchored).expect("merge key must clean");
    let doc: YamlValue = serde_yaml::from_str(&cleaned.yaml).unwrap();
    assert_no_yaml_merge_keys(&doc);
    let proxy = doc
        .as_mapping()
        .unwrap()
        .get(yaml_key("proxies"))
        .and_then(YamlValue::as_sequence)
        .and_then(|items| items.first())
        .and_then(YamlValue::as_mapping)
        .unwrap();
    assert_eq!(map_str(proxy, "name"), Some("merged"));
    assert_eq!(map_str(proxy, "server"), Some("a.example.test"));
    let aliased = r#"
anchors:
  name: &node_name alias
proxies:
  - { name: *node_name, type: trojan, server: a.example.test, port: 443, password: p }
"#;
    let cleaned = clean_subscription(aliased).expect("scalar alias must clean");
    let doc: YamlValue = serde_yaml::from_str(&cleaned.yaml).unwrap();
    assert_no_yaml_merge_keys(&doc);
    let proxy = doc
        .as_mapping()
        .unwrap()
        .get(yaml_key("proxies"))
        .and_then(YamlValue::as_sequence)
        .and_then(|items| items.first())
        .and_then(YamlValue::as_mapping)
        .unwrap();
    assert_eq!(map_str(proxy, "name"), Some("alias"));
}
