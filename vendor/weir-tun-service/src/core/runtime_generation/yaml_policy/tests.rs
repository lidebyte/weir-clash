use super::*;
use crate::ServiceErrorCode;

fn assert_accepted_as(yaml: &str, owner_is_admin: bool) -> String {
    match sanitize_runtime_config(yaml, owner_is_admin) {
        Ok(sanitized) => sanitized,
        Err(error) => panic!(
            "valid runtime configuration must be accepted by the config safety gate ({:?})",
            error.code
        ),
    }
}

fn assert_rejected_as(yaml: &str, owner_is_admin: bool) -> String {
    match sanitize_runtime_config(yaml, owner_is_admin) {
        Ok(_) => panic!("unsafe runtime configuration must be rejected"),
        Err(error) => {
            assert_eq!(
                error.code,
                ServiceErrorCode::InvalidRuntimeAsset,
                "config safety gate must use the stable runtime asset error"
            );
            error.message
        }
    }
}

fn assert_accepted(yaml: &str) -> String {
    assert_accepted_as(yaml, false)
}

fn assert_rejected(yaml: &str) -> String {
    assert_rejected_as(yaml, false)
}

fn single_provider_config(section: &str, provider: serde_json::Value) -> String {
    let mut providers = serde_json::Map::new();
    providers.insert("entry".to_owned(), provider);
    let mut root = serde_json::Map::new();
    root.insert(
        "mode".to_owned(),
        serde_json::Value::String("rule".to_owned()),
    );
    root.insert(section.to_owned(), serde_json::Value::Object(providers));
    serde_json::to_string(&serde_json::Value::Object(root))
        .expect("provider fixture must serialize")
}

#[test]
fn non_managed_sections_reject_nested_control_plane_keys_in_json_and_yaml() {
    let json = r#"{"mode":"rule","proxies":[{"name":"sample","secret":"value"}]}"#;
    assert_rejected(json);
    let yaml = "mode: rule\nproxies:\n  - name: sample\n    secret: value\n";
    assert_rejected(yaml);
    let inline = "mode: rule\nproxies: [{name: sample, bind-address: \"0.0.0.0\"}]\n";
    assert_rejected(inline);
}

#[test]
fn mode_only_yaml_is_preserved_exactly() {
    assert_eq!(
        assert_accepted("mode: rule\n"),
        "mode: rule\n",
        "unchanged simple configuration must retain its exact bytes"
    );
}

#[test]
fn valid_tun_style_yaml_is_accepted_and_normalized() {
    let yaml = r#"mode: rule
mixed-port: 7890
bind-address: 127.0.0.1
allow-lan: false
external-controller: 127.0.0.1:9090
secret: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
tun:
  enable: true
  device: Weir
rule-providers:
  reject:
    type: http
    behavior: domain
    url: https://rules.example.test/reject.yaml
    path: ./ruleset/reject.yaml
    interval: 86400
proxy-providers:
  airport:
    type: http
    url: http://provider.example.test/sub.yaml
    path: proxies/airport.yaml
"#;

    let sanitized = assert_accepted(yaml);
    assert!(
        sanitized.contains("mixed-port: 7890"),
        "server-owned mixed-port must be re-emitted"
    );
    assert!(
        sanitized.contains("external-controller: \"127.0.0.1:9090\""),
        "loopback controller must be re-emitted canonically"
    );
    assert!(
        sanitized.contains("path: \"ruleset/reject.yaml\""),
        "rule provider path must be normalized"
    );
    assert!(
        sanitized.contains("path: proxies/airport.yaml"),
        "already-normalized proxy provider path must be preserved"
    );
    assert!(
        sanitized.contains("interval: 86400"),
        "provider fields unrelated to policy must be preserved"
    );
    assert!(
        sanitized.contains("device: Weir"),
        "the TUN section must remain intact"
    );
}

#[test]
fn flattened_anchor_subscription_yaml_is_accepted() {
    let yaml = r#"mode: rule
mixed-port: 7890
bind-address: 127.0.0.1
allow-lan: false
external-controller: 127.0.0.1:9090
secret: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
proxies:
  - name: "Anchor Node"
    type: trojan
    server: a.example.test
    port: 443
    password: p
  - name: "Multi Merge Node"
    type: trojan
    server: a.example.test
    port: 443
    password: p2
    sni: edge.example.test
proxy-groups:
  - name: PROXY
    type: select
    proxies: ["Anchor Node", "Multi Merge Node", DIRECT]
rules:
  - "DOMAIN-SUFFIX,example.test,PROXY"
  - "MATCH,PROXY"
rule-providers:
  ads:
    type: http
    behavior: domain
    format: yaml
    url: https://rules.example.test/ads.yaml
    path: ./ruleset/ads.yaml
    interval: 86400
  merged:
    type: http
    behavior: domain
    format: yaml
    url: https://rules.example.test/ads.yaml
    path: ./ruleset/merged.yaml
    interval: 86400
"#;
    let sanitized = assert_accepted(yaml);
    assert!(
        sanitized.contains("Anchor Node"),
        "cleaned proxies must survive"
    );
    assert!(sanitized.contains("path: \"ruleset/merged.yaml\""));
    assert!(!sanitized.contains("<<"));
}

#[test]
fn valid_tun_style_yaml_with_crlf_is_accepted() {
    let yaml = "mode: rule\r\nmixed-port: 7890\r\nbind-address: 127.0.0.1\r\nallow-lan: false\r\nexternal-controller: 127.0.0.1:9090\r\nrule-providers:\r\n  reject:\r\n    type: http\r\n    url: https://rules.example.test/reject.yaml\r\n    path: ./ruleset/reject.yaml\r\n";
    let sanitized = assert_accepted(yaml);
    assert!(
        sanitized.contains("path: \"ruleset/reject.yaml\""),
        "CRLF configuration must still be normalized"
    );
}

#[test]
fn valid_json_tun_style_config_is_accepted() {
    let config = serde_json::json!({
        "mode": "rule",
        "mixed-port": 7890,
        "bind-address": "127.0.0.1",
        "allow-lan": false,
        "external-controller": "127.0.0.1:9090",
        "secret": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "rule-providers": {
            "reject": {
                "type": "http",
                "behavior": "domain",
                "url": "https://rules.example.test/reject.yaml",
                "path": "./ruleset/reject.yaml"
            }
        },
        "proxy-providers": {
            "airport": {
                "type": "http",
                "url": "https://provider.example.test/sub.yaml",
                "path": "proxies/airport.yaml"
            }
        }
    });
    let text = serde_json::to_string_pretty(&config).expect("fixture must serialize");
    let sanitized = assert_accepted(&text);
    let parsed: serde_json::Value =
        serde_json::from_str(&sanitized).expect("sanitized output must remain valid JSON");
    assert_eq!(parsed["mixed-port"], 7890);
    assert_eq!(parsed["external-controller"], "127.0.0.1:9090");
    assert_eq!(
        parsed["rule-providers"]["reject"]["path"],
        "ruleset/reject.yaml"
    );
    assert_eq!(
        parsed["proxy-providers"]["airport"]["path"],
        "proxies/airport.yaml"
    );
}

#[test]
fn valid_allow_lan_opt_in_pair_is_accepted_for_administrator_owner_only() {
    let yaml =
        "mode: rule\nallow-lan: true\nbind-address: \"*\"\nexternal-controller: 127.0.0.1:9090\n";
    let sanitized = assert_accepted_as(yaml, true);
    assert!(
        sanitized.contains("allow-lan: true"),
        "explicit administrator allow-lan opt-in with wildcard bind stays consistent"
    );
    assert!(
        sanitized.contains("bind-address: \"*\""),
        "wildcard bind must be re-emitted as a quoted scalar"
    );
    for rejected in [
        "mode: rule\nallow-lan: true\nbind-address: \"*\"\n",
        "mode: rule\nallow-lan: true\n",
        "mode: rule\nbind-address: \"*\"\n",
    ] {
        let message = assert_rejected_as(rejected, false);
        assert!(
            message.contains("control-plane"),
            "non-administrator owner must reject LAN exposure: {message}"
        );
    }
}

#[test]
fn dns_listen_is_rejected_recursively_for_json_and_yaml() {
    for fixture in [
        "mode: rule\ndns:\n  enable: true\n  listen: 0.0.0.0:53\n",
        "mode: rule\ndns: {enable: true, listen: 127.0.0.1:53}\n",
        "mode: rule\ndns:\n  nested:\n    Listen: 0.0.0.0:53\n",
        "{\"mode\":\"rule\",\"dns\":{\"enable\":true,\"listen\":\"0.0.0.0:53\"}}",
        "{\"mode\":\"rule\",\"dns\":{\"nested\":{\"LISTEN\":\"127.0.0.1:53\"}}}",
    ] {
        let message = assert_rejected(fixture);
        assert!(
            message.contains("control-plane"),
            "dns.listen must use the sanitized control-plane error: {message}"
        );
    }
}

#[test]
fn geox_url_requires_public_https_urls() {
    for url in [
        "http://cdn.example.test/geoip.dat",
        "https://127.0.0.1/geoip.dat",
        "https://10.0.0.1/geoip.dat",
        "https://192.168.1.10/geoip.dat",
        "https://169.254.169.254/latest/meta-data/",
        "https://[::1]/geoip.dat",
        "https://[fe80::1]/geoip.dat",
        "file:///C:/geoip.dat",
        "not-a-url",
    ] {
        for fixture in [
            format!("mode: rule\ngeox-url:\n  geoip: \"{url}\"\n"),
            format!("mode: rule\ngeox-url: {{geoip: \"{url}\"}}\n"),
            serde_json::json!({"mode": "rule", "geox-url": {"geoip": url}}).to_string(),
        ] {
            let message = assert_rejected(&fixture);
            assert!(
                message.contains("geox-url") || message.contains("control-plane"),
                "non-public HTTPS geox-url must be rejected: {message}"
            );
        }
    }
    let valid = assert_accepted(
        "mode: rule\ngeox-url:\n  geoip: https://cdn.example.test/geoip.dat\n  geosite: https://cdn.example.test/geosite.dat\n",
    );
    assert!(valid.contains("cdn.example.test"));
}

#[test]
fn dangerous_nested_tun_keys_are_rejected() {
    for fixture in [
        "mode: rule\ntun:\n  enable: true\n  script: /tmp/evil\n",
        "mode: rule\ntun:\n  enable: true\n  hooks:\n    post-up: evil\n",
        "mode: rule\ntun: {enable: true, external-controller: 0.0.0.0:9090}\n",
        "{\"mode\":\"rule\",\"tun\":{\"enable\":true,\"exec\":\"evil\"}}",
        "{\"mode\":\"rule\",\"tun\":{\"nested\":{\"tun-service-path\":\"evil\"}}}",
    ] {
        let message = assert_rejected(fixture);
        assert!(
            message.contains("control-plane"),
            "dangerous nested tun key must use the sanitized control-plane error: {message}"
        );
    }
    let valid =
        assert_accepted("mode: rule\ntun:\n  enable: true\n  device: Weir\n  stack: system\n");
    assert!(valid.contains("device: Weir"));
}

#[test]
fn inline_flow_provider_form_is_accepted_and_normalized() {
    let yaml = "mode: rule\nrule-providers: {good: {type: http, url: \"https://rules.example.test/rules.yaml\", path: \"./ruleset/good.yaml\"}}\n";
    let sanitized = assert_accepted(yaml);
    assert!(
        sanitized.contains("\"ruleset/good.yaml\""),
        "inline provider path must be normalized"
    );
}

#[test]
fn traversal_provider_paths_are_rejected_for_both_sections() {
    let unsafe_paths = [
        "../../escape.yaml",
        "rules/../../escape.yaml",
        "/etc/passwd",
        "//server/share/escape.yaml",
        r"\\server\share\escape.yaml",
        r"C:\escape.yaml",
        "C:/escape.yaml",
        "CON",
        "rules/./../escape.yaml",
    ];
    for section in ["rule-providers", "proxy-providers"] {
        for (index, path) in unsafe_paths.iter().enumerate() {
            let yaml = single_provider_config(
                section,
                serde_json::json!({
                    "type": "http",
                    "url": "https://rules.example.test/rules.yaml",
                    "path": path
                }),
            );
            let message = assert_rejected(&yaml);
            assert!(
                message.contains("provider path"),
                "provider path fixture {} must fail the path policy",
                index
            );
        }
    }
}

#[test]
fn traversal_provider_path_in_block_yaml_is_rejected() {
    let yaml = "mode: rule\nrule-providers:\n  bad:\n    type: http\n    url: https://rules.example.test/rules.yaml\n    path: ../../escape.yaml\n";
    let message = assert_rejected(yaml);
    assert!(
        message.contains("provider path"),
        "block provider path traversal must fail the path policy"
    );
}

#[test]
fn traversal_provider_path_in_inline_yaml_is_rejected() {
    let yaml = "mode: rule\nproxy-providers: {bad: {type: http, url: \"https://rules.example.test/rules.yaml\", path: \"../../escape.yaml\"}}\n";
    let message = assert_rejected(yaml);
    assert!(
        message.contains("provider path"),
        "inline provider path traversal must fail the path policy"
    );
}

#[test]
fn private_and_reserved_provider_urls_are_rejected() {
    let unsafe_urls = [
        "http://127.0.0.1/rules.yaml",
        "http://localhost/rules.yaml",
        "http://10.0.0.1/rules.yaml",
        "http://172.16.0.1/rules.yaml",
        "http://192.168.1.10/rules.yaml",
        "http://169.254.169.254/latest/meta-data/",
        "http://100.64.0.1/rules.yaml",
        "http://198.18.0.1/rules.yaml",
        "http://192.0.2.1/rules.yaml",
        "http://198.51.100.1/rules.yaml",
        "http://203.0.113.1/rules.yaml",
        "http://[::1]/rules.yaml",
        "http://[::ffff:127.0.0.1]/rules.yaml",
        "http://[fe80::1]/rules.yaml",
        "http://[fd00::1]/rules.yaml",
        "http://[2001:db8::1]/rules.yaml",
        "https://printer.local/rules.yaml",
        "file:///C:/rules.yaml",
        "ftp://rules.example.test/rules.yaml",
        "not-a-url",
    ];
    for section in ["rule-providers", "proxy-providers"] {
        for (index, url) in unsafe_urls.iter().enumerate() {
            let yaml = single_provider_config(
                section,
                serde_json::json!({
                    "type": "http",
                    "url": url,
                    "path": "rules/rules.yaml"
                }),
            );
            let message = assert_rejected(&yaml);
            assert!(
                message.contains("provider URL"),
                "provider URL fixture {} must fail the public URL policy",
                index
            );
        }
    }
}

#[test]
fn provider_type_and_required_url_are_enforced() {
    let file_type = "mode: rule\nrule-providers:\n  bad:\n    type: file\n    url: https://rules.example.test/rules.yaml\n    path: rules/rules.yaml\n";
    let message = assert_rejected(file_type);
    assert!(
        message.contains("http provider"),
        "file providers must be rejected"
    );

    let missing_url = single_provider_config(
        "proxy-providers",
        serde_json::json!({"type": "http", "path": "proxies/missing.yaml"}),
    );
    let message = assert_rejected(&missing_url);
    assert!(
        message.contains("provider URL"),
        "proxy providers without a URL must be rejected"
    );
}

#[test]
fn dangerous_control_plane_keys_and_values_are_rejected() {
    let fixtures = [
        "mode: rule\nexternal-controller: 0.0.0.0:9090\n",
        "mode: rule\nexternal-controller: \"0.0.0.0:9090\"\n",
        "mode: rule\n\"external-controller\": \"0.0.0.0:9090\"\n",
        "mode: rule\nExternal-Controller: 0.0.0.0:9090\n",
        "mode: rule\nexternal-controller-tls: 0.0.0.0:9443\n",
        "mode: rule\nexternal-controller-pipe: pipe-name\n",
        "mode: rule\nexternal-ui: ui\n",
        "mode: rule\nlisteners:\n  - name: evil\n",
        "mode: rule\nredir-port: 7892\n",
        "mode: rule\ntproxy-port: 7893\n",
        "mode: rule\nsecret: \"bad secret\"\n",
        "mode: rule\nallow-lan: true\nbind-address: 0.0.0.0\n",
        "mode: rule\nallow-lan: true\n",
        "mode: rule\nbind-address: \"*\"\n",
        "mode: rule\nmixed-port: 70000\n",
    ];
    for (index, fixture) in fixtures.iter().enumerate() {
        let message = assert_rejected(fixture);
        assert!(
            message.contains("control-plane"),
            "control-plane fixture {} must be rejected",
            index
        );
        assert!(
            !message.contains("0.0.0.0"),
            "control-plane errors must stay redacted"
        );
    }

    let missing_path_control = serde_json::json!({
        "mode": "rule",
        "external-controller": "0.0.0.0:9090"
    });
    let text = serde_json::to_string(&missing_path_control).expect("fixture must serialize");
    let message = assert_rejected(&text);
    assert!(
        message.contains("control-plane"),
        "JSON control-plane injection must be rejected"
    );
}

#[test]
fn oversized_line_and_duplicate_keys_are_rejected() {
    let oversized = "a".repeat(MAX_CONFIG_BYTES + 1);
    let message = assert_rejected(&oversized);
    assert!(
        message.contains("too large"),
        "oversized config must be rejected"
    );

    let long_line = format!("mode: {}", "a".repeat(MAX_LINE_BYTES + 1));
    let message = assert_rejected(&long_line);
    assert!(
        message.contains("line is too long"),
        "long line must be rejected"
    );

    let duplicate = "mode: rule\nmode: global\n";
    let message = assert_rejected(duplicate);
    assert!(
        message.contains("duplicate"),
        "duplicate top-level keys must be rejected"
    );
}

#[test]
fn malformed_yaml_is_rejected_with_a_sanitized_error() {
    let fixtures = [
        "mode: \"unterminated\n",
        "mode: rule\nrule-providers: [\n",
        "mode: rule\nrule-providers:\n  bad: {type: http, url: \"unterminated}\n",
        ": value\n",
        "---\nmode: rule\n",
    ];
    for (index, fixture) in fixtures.iter().enumerate() {
        let message = assert_rejected(fixture);
        assert!(
            message.starts_with("runtime configuration"),
            "malformed fixture {} must return a sanitized error",
            index
        );
        assert!(
            !message.contains("unterminated"),
            "malformed errors must not echo raw YAML"
        );
    }
}

#[test]
fn deep_indentation_is_rejected() {
    let deep = format!(
        "mode: rule\ndns:\n{}value: x\n",
        " ".repeat(MAX_YAML_INDENT + 2)
    );
    let message = assert_rejected(&deep);
    assert!(
        message.contains("nesting"),
        "excessive nesting must be rejected"
    );
}
