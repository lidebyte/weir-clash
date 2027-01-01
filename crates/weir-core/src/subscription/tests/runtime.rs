#[cfg(test)]
use super::*;

#[test]
fn yaml_anchors_aliases_and_merge_keys_clean_into_flat_profile() {
    let raw = r#"
provider_url: &provider_url "https://rules.example.test/ads.yaml"
proxy_defaults: &proxy_defaults
  type: trojan
  server: a.example.test
  port: 443
  password: p
edge_defaults: &edge_defaults
  sni: edge.example.test
node_name: &node_name "Anchor Node"
node_two_name: &node_two_name "Multi Merge Node"
group_defaults: &group_defaults
  type: select
  proxies: [*node_name, *node_two_name, DIRECT]
provider_defaults: &provider_defaults
  type: http
  behavior: domain
  format: yaml
  url: *provider_url
  interval: 86400
path_defaults: &path_defaults
  path: ./ruleset/merged.yaml
rule_defaults: &rule_defaults
  - "DOMAIN-SUFFIX,example.test,PROXY"
  - "MATCH,PROXY"
proxies:
  - <<: *proxy_defaults
    name: *node_name
  - <<: [*proxy_defaults, *edge_defaults]
    name: *node_two_name
    password: p2
proxy-groups:
  - <<: *group_defaults
    name: PROXY
rule-providers:
  ads:
    <<: *provider_defaults
    path: ./ruleset/ads.yaml
  merged:
    <<: [*provider_defaults, *path_defaults]
rules: *rule_defaults
"#;
    let cleaned = clean_subscription(raw).expect("anchored subscription must clean");
    assert_eq!(cleaned.total_proxies, 2);
    assert_eq!(cleaned.skipped_count(), 0);
    assert_no_yaml_merge_keys(&(serde_yaml::from_str::<YamlValue>(&cleaned.yaml).unwrap()));
    for marker in ["&proxy_defaults", "*proxy_defaults", "*node_name", "<<:"] {
        assert!(
            !cleaned.yaml.contains(marker),
            "flattened output must not retain {marker}"
        );
    }
    let doc: YamlValue = serde_yaml::from_str(&cleaned.yaml).unwrap();
    let root = doc.as_mapping().unwrap();
    for stripped in [
        "proxy_defaults",
        "edge_defaults",
        "group_defaults",
        "rule_defaults",
    ] {
        assert!(!root.contains_key(yaml_key(stripped)));
    }
    let proxies = root
        .get(yaml_key("proxies"))
        .and_then(YamlValue::as_sequence)
        .unwrap();
    let first = proxies[0].as_mapping().unwrap();
    assert_eq!(map_str(first, "name"), Some("Anchor Node"));
    assert_eq!(map_str(first, "type"), Some("trojan"));
    assert_eq!(map_str(first, "server"), Some("a.example.test"));
    assert_eq!(proxy_port(first), Some(443));
    assert_eq!(map_str(first, "password"), Some("p"));
    let second = proxies[1].as_mapping().unwrap();
    assert_eq!(map_str(second, "name"), Some("Multi Merge Node"));
    assert_eq!(map_str(second, "server"), Some("a.example.test"));
    assert_eq!(proxy_port(second), Some(443));
    assert_eq!(map_str(second, "sni"), Some("edge.example.test"));
    assert_eq!(map_str(second, "password"), Some("p2"));
    let groups = root
        .get(yaml_key("proxy-groups"))
        .and_then(YamlValue::as_sequence)
        .unwrap();
    let group = groups[0].as_mapping().unwrap();
    assert_eq!(map_str(group, "name"), Some("PROXY"));
    let members: Vec<&str> = group
        .get(yaml_key("proxies"))
        .and_then(YamlValue::as_sequence)
        .unwrap()
        .iter()
        .filter_map(YamlValue::as_str)
        .collect();
    assert_eq!(members, vec!["Anchor Node", "Multi Merge Node", "DIRECT"]);
    let providers = root
        .get(yaml_key("rule-providers"))
        .and_then(YamlValue::as_mapping)
        .unwrap();
    let ads = providers
        .get(yaml_key("ads"))
        .and_then(YamlValue::as_mapping)
        .unwrap();
    assert_eq!(map_str(ads, "type"), Some("http"));
    assert_eq!(map_str(ads, "path"), Some("ruleset/ads.yaml"));
    let merged = providers
        .get(yaml_key("merged"))
        .and_then(YamlValue::as_mapping)
        .unwrap();
    assert_eq!(map_str(merged, "type"), Some("http"));
    assert_eq!(
        map_str(merged, "url"),
        Some("https://rules.example.test/ads.yaml")
    );
    assert_eq!(map_str(merged, "path"), Some("ruleset/merged.yaml"));
    let rules = root
        .get(yaml_key("rules"))
        .and_then(YamlValue::as_sequence)
        .unwrap();
    let rules: Vec<&str> = rules.iter().filter_map(YamlValue::as_str).collect();
    assert_eq!(
        rules,
        vec!["DOMAIN-SUFFIX,example.test,PROXY", "MATCH,PROXY"]
    );
    let remote = clean_remote_subscription(raw).expect("remote anchored profile must clean");
    assert_eq!(remote.total_proxies, 2);
}

#[test]
fn local_import_supports_anchor_templates_and_sanitized_overlays() {
    let raw = r#"
shared_dns: &shared_dns
  enable: true
  listen: 0.0.0.0:53
  enhanced-mode: fake-ip
node_defaults: &node_defaults
  type: trojan
  server: local.example.test
  port: 443
  password: p
proxies:
  - <<: *node_defaults
    name: Local Anchor Node
proxy-groups:
  - &group_base
    name: PROXY
    type: select
    proxies: ["Local Anchor Node", DIRECT]
rules: &rule_list
  - "MATCH,PROXY"
dns: *shared_dns
sniffer:
  enable: true
"#;
    let cleaned = clean_local_import(raw).expect("anchored local YAML must clean");
    assert_eq!(cleaned.total_proxies, 1);
    assert_no_yaml_merge_keys(&(serde_yaml::from_str::<YamlValue>(&cleaned.yaml).unwrap()));
    let doc: YamlValue = serde_yaml::from_str(&cleaned.yaml).unwrap();
    let root = doc.as_mapping().unwrap();
    let dns = root
        .get(yaml_key("dns"))
        .and_then(YamlValue::as_mapping)
        .unwrap();
    assert_eq!(
        dns.get(yaml_key("enable")).and_then(YamlValue::as_bool),
        Some(true)
    );
    assert!(dns.get(yaml_key("listen")).is_none());
    assert!(
        cleaned
            .warnings
            .iter()
            .any(|warning| warning.contains("dns.listen"))
    );
    let sniffer = root
        .get(yaml_key("sniffer"))
        .and_then(YamlValue::as_mapping)
        .unwrap();
    assert_eq!(
        sniffer.get(yaml_key("enable")).and_then(YamlValue::as_bool),
        Some(true)
    );
    assert!(root.get(yaml_key("shared_dns")).is_none());
    assert!(root.get(yaml_key("node_defaults")).is_none());
}

#[test]
fn yaml_chained_merge_keys_expand_and_strip_hidden_top_level_fields() {
    let raw = r#"
base: &base
  external-controller: 0.0.0.0:9090
  external-ui: dashboard
  geox-url: https://geo.example.test/mmdb
  rules:
    - "MATCH,PROXY"
mid: &mid
  <<: *base
  secret: "hidden"
<<: *mid
proxy_base: &proxy_base
  type: trojan
  server: chain.example.test
  port: 443
  password: p
proxy_mid: &proxy_mid
  <<: *proxy_base
  sni: edge.example.test
proxies:
  - <<: *proxy_mid
    name: Chained Node
"#;
    let cleaned = clean_subscription(raw).expect("chained merge keys must clean");
    let doc: YamlValue = serde_yaml::from_str(&cleaned.yaml).unwrap();
    assert_no_yaml_merge_keys(&doc);
    let root = doc.as_mapping().unwrap();
    for stripped in ["external-controller", "external-ui", "geox-url", "secret"] {
        assert!(
            root.get(yaml_key(stripped)).is_none(),
            "hidden dangerous key `{stripped}` must be stripped"
        );
    }
    let rules = root
        .get(yaml_key("rules"))
        .and_then(YamlValue::as_sequence)
        .expect("chained merge must preserve allowed top-level rules");
    let rule_values: Vec<&str> = rules.iter().filter_map(YamlValue::as_str).collect();
    assert_eq!(rule_values, vec!["MATCH,PROXY"]);
    let proxy = root
        .get(yaml_key("proxies"))
        .and_then(YamlValue::as_sequence)
        .and_then(|items| items.first())
        .and_then(YamlValue::as_mapping)
        .expect("chained proxy must remain usable");
    assert_eq!(map_str(proxy, "name"), Some("Chained Node"));
    assert_eq!(map_str(proxy, "type"), Some("trojan"));
    assert_eq!(map_str(proxy, "server"), Some("chain.example.test"));
    assert_eq!(proxy_port(proxy), Some(443));
    assert_eq!(map_str(proxy, "password"), Some("p"));
    assert_eq!(map_str(proxy, "sni"), Some("edge.example.test"));
    for expected_warning in ["external-controller", "external-ui", "geox-url"] {
        assert!(
            cleaned
                .warnings
                .iter()
                .any(|warning| warning.contains(expected_warning)),
            "hidden top-level key `{expected_warning}` must be recorded"
        );
    }
}

#[test]
fn yaml_chained_merge_keys_do_not_hide_dns_listen_or_provider_path() {
    let raw = r#"
dns_base: &dns_base
  enable: true
  listen: 0.0.0.0:53
  enhanced-mode: fake-ip
dns_mid: &dns_mid
  <<: *dns_base
  fallback:
    - "https://dns.example.test/dns-query"
dns:
  <<: *dns_mid
provider_base: &provider_base
  path: ../../escape.yaml
  interval: 86400
provider_mid: &provider_mid
  <<: *provider_base
  behavior: domain
rule-providers:
  ads:
    type: http
    url: https://rules.example.test/ads.yaml
    <<: *provider_mid
proxies:
  - { name: Local Node, type: trojan, server: local.example.test, port: 443, password: p }
"#;
    let cleaned = clean_local_import(raw).expect("chained local anchors must clean");
    let doc: YamlValue = serde_yaml::from_str(&cleaned.yaml).unwrap();
    assert_no_yaml_merge_keys(&doc);
    let root = doc.as_mapping().unwrap();
    let dns = root
        .get(yaml_key("dns"))
        .and_then(YamlValue::as_mapping)
        .expect("dns mapping");
    assert_eq!(
        dns.get(yaml_key("enable")).and_then(YamlValue::as_bool),
        Some(true)
    );
    assert_eq!(
        dns.get(yaml_key("enhanced-mode"))
            .and_then(YamlValue::as_str),
        Some("fake-ip")
    );
    assert!(
        dns.get(yaml_key("listen")).is_none(),
        "nested merge must not hide dns.listen"
    );
    let fallback = dns
        .get(yaml_key("fallback"))
        .and_then(YamlValue::as_sequence)
        .expect("fallback from chained merge");
    assert_eq!(
        fallback.first().and_then(YamlValue::as_str),
        Some("https://dns.example.test/dns-query")
    );
    let providers = root
        .get(yaml_key("rule-providers"))
        .and_then(YamlValue::as_mapping)
        .expect("rule providers");
    let ads = providers
        .get(yaml_key("ads"))
        .and_then(YamlValue::as_mapping)
        .expect("provider entry must survive");
    assert_eq!(map_str(ads, "type"), Some("http"));
    assert_eq!(
        map_str(ads, "url"),
        Some("https://rules.example.test/ads.yaml")
    );
    assert_eq!(map_str(ads, "behavior"), Some("domain"));
    assert_eq!(
        ads.get(yaml_key("interval")).and_then(YamlValue::as_u64),
        Some(86400)
    );
    assert!(
        ads.get(yaml_key("path")).is_none(),
        "nested merge must not hide unsafe provider path"
    );
    assert!(
        cleaned
            .warnings
            .iter()
            .any(|warning| warning.contains("dns.listen"))
    );
    assert!(
        cleaned
            .warnings
            .iter()
            .any(|warning| warning.contains("provider path"))
    );
}

#[test]
fn yaml_serialized_output_exceeding_limit_is_rejected() {
    let mut raw = String::from(
        "proxies:\n  - name: size\n    type: trojan\n    server: a.example.test\n    port: 443\n    password: p\n    extra: ",
    );
    for _ in 0..24 {
        raw.push('[');
    }
    for index in 0..90_000 {
        if index > 0 {
            raw.push(',');
        }
        raw.push_str("null");
    }
    for _ in 0..24 {
        raw.push(']');
    }
    raw.push('\n');
    assert!(
        raw.len() < SUBSCRIPTION_MAX_BYTES,
        "fixture input must stay within the 4 MiB request limit"
    );
    let expected = weir_text!(
        "清洗后的订阅 YAML 超过 4 MiB 上限；已保留上一份可用配置",
        "Cleaned subscription YAML exceeded the 4 MiB limit; the last-good profile was kept"
    )
    .to_string();
    match clean_subscription(&raw) {
        Ok(outcome) => panic!(
            "serialized output of {} bytes must be rejected before persist",
            outcome.yaml.len()
        ),
        Err(err) => assert_eq!(err, expected),
    }
    assert_eq!(clean_local_import(&raw).unwrap_err(), expected);
}

#[test]
fn yaml_anchor_expansion_bombs_cycles_and_budget_limits_are_rejected() {
    let expected_expansion = weir_text!(
        "订阅 YAML 锚点展开超过安全上限（节点数或展开体积）；已保留上一份可用配置",
        "Subscription YAML anchor expansion exceeded the safety limit (node count or expanded size); the last-good profile was kept"
    )
    .to_string();
    let expected_depth = weir_text!(
        "订阅 YAML 嵌套过深或存在循环引用；已保留上一份可用配置",
        "Subscription YAML nesting is too deep or contains a cyclic reference; the last-good profile was kept"
    )
    .to_string();
    let expected_merge = weir_text!(
        "订阅 YAML 合并键（<<）格式无效；已保留上一份可用配置",
        "Subscription YAML merge key (`<<`) is invalid; the last-good profile was kept"
    )
    .to_string();

    let mut laughs = String::from("a: &a [lol, lol, lol, lol, lol, lol, lol, lol, lol]\n");
    for level in 1..=8u8 {
        let previous = (b'a' + level - 1) as char;
        let current = (b'a' + level) as char;
        laughs.push_str(&format!(
            "{current}: &{current} [*{previous}, *{previous}, *{previous}, *{previous}, *{previous}, *{previous}, *{previous}, *{previous}, *{previous}]\n"
        ));
    }
    laughs.push_str(
        "proxies:\n  - { name: ok, type: trojan, server: a.example.test, port: 443, password: p }\n",
    );
    assert_eq!(clean_subscription(&laughs).unwrap_err(), expected_expansion);

    let cyclic = "loop: &loop [*loop]\nproxies:\n  - { name: ok, type: trojan, server: a.example.test, port: 443, password: p }\n";
    assert_eq!(clean_subscription(cyclic).unwrap_err(), expected_depth);

    let mut volume = String::from("blob: &blob \"");
    volume.push_str(&"x".repeat(1024));
    volume.push_str("\"\nitems:\n");
    for _ in 0..5000 {
        volume.push_str("  - *blob\n");
    }
    volume.push_str(
        "proxies:\n  - { name: ok, type: trojan, server: a.example.test, port: 443, password: p }\n",
    );
    assert_eq!(clean_subscription(&volume).unwrap_err(), expected_expansion);

    let mut nested = String::from("n0: &n0 { value: 1 }\n");
    for level in 1..=36usize {
        nested.push_str(&format!(
            "n{level}: &n{level} {{ child: *n{} }}\n",
            level - 1
        ));
    }
    nested.push_str(
        "proxies:\n  - { name: ok, type: trojan, server: a.example.test, port: 443, password: p }\n",
    );
    assert_eq!(clean_subscription(&nested).unwrap_err(), expected_depth);

    let mut nodes = String::new();
    for index in 0..1500 {
        nodes.push_str(&format!("padding-{index}: value\n"));
    }
    nodes.push_str("n0: &n0 [leaf]\n");
    for level in 1..=18usize {
        let previous = level - 1;
        nodes.push_str(&format!(
            "n{level}: &n{level} [*n{previous}, *n{previous}]\n"
        ));
    }
    nodes.push_str(
        "proxies:\n  - { name: ok, type: trojan, server: a.example.test, port: 443, password: p }\n",
    );
    assert_eq!(clean_subscription(&nodes).unwrap_err(), expected_expansion);

    let bad_merge = "base: &base scalar\nproxies:\n  - <<: *base\n    name: broken\n";
    assert_eq!(clean_subscription(bad_merge).unwrap_err(), expected_merge);
}

#[test]
fn bounded_yaml_parser_enforces_node_byte_and_depth_budgets() {
    let limits = YamlBudgetLimits {
        max_nodes: 4,
        max_bytes: 1024,
        max_depth: 8,
    };
    assert_eq!(
        parse_bounded_yaml_value("a: [1, 2, 3, 4]\n", limits),
        Err(BoundedYamlError::Limit)
    );
    let limits = YamlBudgetLimits {
        max_nodes: 64,
        max_bytes: 3,
        max_depth: 8,
    };
    assert_eq!(
        parse_bounded_yaml_value("a: \"abcdef\"\n", limits),
        Err(BoundedYamlError::Limit)
    );
    let limits = YamlBudgetLimits {
        max_nodes: 64,
        max_bytes: 1024,
        max_depth: 1,
    };
    assert_eq!(
        parse_bounded_yaml_value("a: { b: { c: 1 } }\n", limits),
        Err(BoundedYamlError::Depth)
    );
}

#[test]
fn dirty_corpus_bom_nonstandard_indent_tabs_and_trailing_are_bounded() {
    let tabs = "proxies:\n\t- { name: tab, type: trojan, server: a.example.test, port: 443, password: p }\n";
    assert!(
        clean_subscription(tabs).is_err(),
        "tab-indented YAML must be rejected safely"
    );
    let bom = "\u{feff}proxies:\r\n - { name: \"BOM Node\", type: trojan, server: a.example.test, port: 443, password: p }\r\nproxy-groups:\r\n - name: \"PROXY\"\r\n   type: select\r\n   proxies: [\"BOM Node\"]\r\nrules:\r\n - \"MATCH,PROXY\"\r\n";
    let cleaned = clean_subscription(bom).expect("BOM plus CRLF indentation must clean safely");
    assert!(cleaned.yaml.contains("BOM Node"));
    let trailing = "proxies:\n  - { name: ok, type: trojan, server: a.example.test, port: 443, password: p }\nnot: [valid\n";
    assert!(
        clean_subscription(trailing).is_err(),
        "malformed trailing content must be rejected safely"
    );
}

#[test]
fn dirty_corpus_conflicting_control_fields_are_stripped_or_locked() {
    let raw = r#"mode: rule
mixed-port: 7890
external-controller: 0.0.0.0:9090
secret: "airport-secret"
tun:
  enable: true
  stack: gvisor
dns:
  enable: true
  listen: 0.0.0.0:53
  enhanced-mode: fake-ip
sniffer:
  enable: true
proxies:
  - { name: good, type: trojan, server: a.example.test, port: 443, password: p }
proxy-groups:
  - name: PROXY
    type: select
    proxies: [good]
rules:
  - MATCH,PROXY
"#;
    let cleaned = clean_subscription(raw).expect("remote dirty profile should be sanitized");
    let doc: YamlValue = serde_yaml::from_str(&cleaned.yaml).expect("cleaned YAML parses");
    let root = doc.as_mapping().expect("mapping root");
    for key in [
        "tun",
        "dns",
        "sniffer",
        "external-controller",
        "secret",
        "mixed-port",
    ] {
        assert!(
            root.get(yaml_key(key)).is_none(),
            "conflicting remote field `{key}` must be stripped"
        );
    }
    assert!(root.get(yaml_key("proxies")).is_some());
    assert!(
        cleaned
            .warnings
            .iter()
            .any(|warning| warning.contains("external-controller")),
        "stripping must be recorded as a redacted policy warning"
    );
}

#[test]
fn dirty_corpus_large_ruleset_deduplicates_and_drops_invalid_entries() {
    let mut raw = String::from(
        "proxies:\n  - { name: good, type: trojan, server: a.example.test, port: 443, password: p }\nproxy-groups:\n  - name: PROXY\n    type: select\n    proxies: [good]\nrules:\n",
    );
    for index in 0..8_000 {
        raw.push_str(&format!(
            "  - \"DOMAIN-SUFFIX,site{index}.example.test,PROXY\"\n"
        ));
    }
    raw.push_str("  - \"DOMAIN-SUFFIX,site0.example.test,PROXY\"\n");
    raw.push_str("  - \"not-a-rule\"\n");
    raw.push_str("  - 123\n");
    raw.push_str("  - \"DOMAIN,missing-target\"\n");
    raw.push_str("  - \"MATCH,PROXY\"\n");
    let cleaned = clean_subscription(&raw).expect("large wild ruleset must still clean");
    let doc: YamlValue = serde_yaml::from_str(&cleaned.yaml).expect("cleaned YAML parses");
    let rules = doc
        .as_mapping()
        .and_then(|root| root.get(yaml_key("rules")))
        .and_then(YamlValue::as_sequence)
        .expect("rules sequence");
    assert_eq!(
        rules.len(),
        8_001,
        "duplicate, non-string and malformed rules must be dropped while valid rules remain"
    );
    assert!(rules.iter().all(YamlValue::is_string));
    assert!(rules.iter().all(|rule| rule.as_str() != Some("not-a-rule")));
    assert!(
        rules
            .iter()
            .all(|rule| rule.as_str() != Some("DOMAIN,missing-target")),
        "rules without a target policy must be dropped"
    );
    let unique: BTreeSet<&str> = rules.iter().filter_map(YamlValue::as_str).collect();
    assert_eq!(
        unique.len(),
        rules.len(),
        "duplicate rules must be deduplicated"
    );
}

#[test]
fn dirty_corpus_dead_providers_are_bounded_and_unsafe_entries_removed() {
    let raw = r#"proxies:
  - { name: good, type: trojan, server: a.example.test, port: 443, password: p }
proxy-groups:
  - name: PROXY
    type: select
    proxies: [good]
rule-providers:
  dead-public:
    type: http
    behavior: domain
    url: https://dead.invalid/rules.yaml
    path: ./ruleset/dead.yaml
  private:
    type: http
    behavior: domain
    url: http://127.0.0.1/rules.yaml
    path: rules/private.yaml
  escape:
    type: http
    behavior: domain
    url: https://rules.example.test/escape.yaml
    path: ../../escape.yaml
proxy-providers:
  dead-sub:
    type: http
    url: https://dead.invalid/sub.yaml
    path: proxies/dead.yaml
  local-file:
    type: file
    url: https://dead.invalid/file.yaml
    path: proxies/file.yaml
rules:
  - MATCH,PROXY
"#;
    let cleaned = clean_subscription(raw).expect("dead public providers must not crash cleaning");
    let doc: YamlValue = serde_yaml::from_str(&cleaned.yaml).expect("cleaned YAML parses");
    let root = doc.as_mapping().expect("mapping root");
    let rule_providers = root
        .get(yaml_key("rule-providers"))
        .and_then(YamlValue::as_mapping)
        .expect("rule providers");
    assert!(rule_providers.contains_key(yaml_key("dead-public")));
    assert!(!rule_providers.contains_key(yaml_key("private")));
    let escape = rule_providers
        .get(yaml_key("escape"))
        .and_then(YamlValue::as_mapping)
        .expect("public provider with unsafe path is retained after path sanitization");
    assert!(
        escape.get(yaml_key("path")).is_none(),
        "unsafe traversal path must be stripped from the provider entry"
    );
    let proxy_providers = root
        .get(yaml_key("proxy-providers"))
        .and_then(YamlValue::as_mapping)
        .expect("proxy providers");
    assert!(proxy_providers.contains_key(yaml_key("dead-sub")));
    assert!(!proxy_providers.contains_key(yaml_key("local-file")));
}

#[test]
fn dirty_corpus_html_504_and_cloudflare_pages_are_rejected_without_echo() {
    let pages = [
        (
            "html_504",
            "<html><body><h1>504 Gateway Time-out</h1><p>secret-token-504</p></body></html>",
        ),
        (
            "cloudflare",
            "<!DOCTYPE html><html><head><title>Just a moment...</title></head><body>cf-challenge-secret</body></html>",
        ),
    ];
    for (name, body) in pages {
        let err = clean_remote_subscription(body)
            .expect_err("HTML error pages must never be accepted as a subscription");
        assert!(
            err.contains("last-good") || err.contains("上一份"),
            "{name} rejection must mention the preserved last-good profile: {err}"
        );
        assert!(
            !err.contains("<html"),
            "{name} error must not echo raw HTML"
        );
        assert!(
            !err.contains("secret-token-504"),
            "{name} error must not echo body secrets"
        );
        assert!(
            !err.contains("cf-challenge-secret"),
            "{name} error must not echo body secrets"
        );
    }
}
