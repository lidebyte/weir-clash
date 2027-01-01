#[cfg(test)]
use super::*;

#[test]
fn golden_minimal_config_locks_control_fields() {
    let bytes = minimal_base_config(&test_cfg());
    let value: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(value["mixed-port"], 53670);
    assert_eq!(value["external-controller"], "127.0.0.1:53671");
    assert_eq!(value["bind-address"], "127.0.0.1");
    assert_eq!(value["allow-lan"], false);
    assert_eq!(value["mode"], "rule");
    assert_eq!(value["unified-delay"], true);
    assert_eq!(value["rules"][0], "MATCH,DIRECT");
    assert_eq!(
        value["secret"],
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    );
}

#[test]
fn compose_enables_unified_delay_by_default_and_allows_user_override() {
    let cfg = test_cfg();
    let empty_doc = override_doc::validate_document(&json!({})).unwrap();
    let whitelist = app_whitelist::AppWhitelistConfig::default();
    let composed = compose_config(None, &empty_doc, &whitelist, &cfg).expect("default compose");
    assert_eq!(composed["unified-delay"], json!(true));

    let profile = json!({ "unified-delay": false, "rules": ["MATCH,DIRECT"] });
    let profile_map = profile.as_object().expect("profile object");
    let composed =
        compose_config(Some(profile_map), &empty_doc, &whitelist, &cfg).expect("profile compose");
    assert_eq!(
        composed["unified-delay"],
        json!(true),
        "profile content must not disable unified delay"
    );

    let override_doc = override_doc::validate_document(&json!({ "unified-delay": false })).unwrap();
    let composed = compose_config(Some(profile_map), &override_doc, &whitelist, &cfg)
        .expect("override compose");
    assert_eq!(composed["unified-delay"], json!(false));
}

#[test]
fn golden_schema_rejects_protected_override_field_with_location() {
    let parsed = json!({
        "mixed-port": 7890,
        "dns": {}
    });
    let err = override_doc::validate_document(&parsed).unwrap_err();
    assert_eq!(err.code, "PROTECTED_FIELD");
    assert_eq!(err.field.as_deref(), Some("mixed-port"));
    assert!(
        err.summary.contains("protected field `mixed-port`"),
        "{}",
        err.summary
    );
    let raw = "{\n  \"mixed-port\": 7890,\n  \"dns\": {}\n}";
    assert_eq!(locate_key(raw, "mixed-port", false), (2, 3));
}

#[test]
fn golden_unknown_field_uses_prefix_tie_break() {
    let parsed = json!({ "snif": {} });
    let err = override_doc::validate_document(&parsed).unwrap_err();
    assert_eq!(err.code, "UNKNOWN_FIELD");
    assert!(
        err.summary.contains("did you mean `sniffer`"),
        "{}",
        err.summary
    );
    let raw = "{\n  \"snif\": {}\n}";
    assert_eq!(locate_key(raw, "snif", false), (2, 3));
}

#[test]
fn compose_applies_rule_slots_controlled_overrides_and_locks_last() {
    let profile = json!({
        "proxies": [{"name": "n1", "type": "ss"}],
        "proxy-groups": [{"name": "Proxy", "type": "select", "proxies": ["n1"]}],
        "rules": [
            "DOMAIN-SUFFIX,ads.test,REJECT",
            "DOMAIN-SUFFIX,corp.test,Proxy",
            "MATCH,DIRECT"
        ],
        "dns": {"enable": true, "nameserver": ["1.1.1.1"], "fake-ip-range": "198.18.0.1/16"},
        "secret": "must-be-stripped",
        "external-controller": "0.0.0.0:9090"
    });
    let doc = parse_doc(json!({
        "schema_version": 1,
        "rules": {
            "prepend": ["DOMAIN,first.test,Proxy"],
            "append": ["IP-CIDR,10.0.0.0/8,DIRECT,no-resolve"],
            "disable": ["DOMAIN-SUFFIX,ads.test,REJECT"]
        },
        "overrides": {
            "mixed-port": 7890,
            "allow-lan": false,
            "dns": {"nameserver": ["9.9.9.9"]},
            "tun": {"stack": "gvisor", "mtu": 1400}
        }
    }));
    let profile_map = profile.as_object().unwrap();
    let composed = compose_config(
        Some(profile_map),
        &doc,
        &app_whitelist::AppWhitelistConfig::default(),
        &test_cfg(),
    )
    .unwrap();
    assert_eq!(
        composed["rules"],
        json!([
            "DOMAIN,first.test,Proxy",
            "DOMAIN-SUFFIX,corp.test,Proxy",
            "MATCH,DIRECT",
            "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve"
        ])
    );
    assert_eq!(composed["mixed-port"], 7890);
    assert_eq!(composed["allow-lan"], false);
    assert_eq!(composed["bind-address"], "127.0.0.1");
    assert_eq!(composed["dns"]["nameserver"], json!(["9.9.9.9"]));
    assert_eq!(composed["dns"]["enable"], true);
    assert_eq!(composed["tun"]["stack"], "gvisor");
    assert_eq!(composed["tun"]["mtu"], 1400);
    assert_eq!(composed["tun"]["enable"], false);
    // Control-plane fields stay locked regardless of profile content.
    assert_eq!(composed["external-controller"], "127.0.0.1:53671");
    assert_eq!(
        composed["secret"],
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    );
    assert_eq!(composed["log-level"], "warning");
}

#[test]
fn compose_honors_log_level_and_allow_lan_opt_in() {
    let mut cfg = test_cfg();
    cfg.log_level = "info".to_string();
    let doc = parse_doc(json!({
        "schema_version": 1,
        "overrides": {"allow-lan": true}
    }));
    let composed = compose_config(
        None,
        &doc,
        &app_whitelist::AppWhitelistConfig::default(),
        &cfg,
    )
    .unwrap();
    assert_eq!(composed["log-level"], "info");
    assert_eq!(composed["allow-lan"], true);
    assert_eq!(composed["bind-address"], "*");

    let collision = parse_doc(json!({
        "schema_version": 1,
        "overrides": {"mixed-port": 53671}
    }));
    let err = compose_config(
        None,
        &collision,
        &app_whitelist::AppWhitelistConfig::default(),
        &cfg,
    )
    .unwrap_err();
    assert!(err.contains("control API port"), "{err}");
}

#[test]
fn non_subscription_profile_and_override_providers_use_public_url_policy() {
    let cfg = test_cfg();
    let whitelist = app_whitelist::AppWhitelistConfig::default();
    let empty_doc = parse_doc(json!({}));
    for bad in [
        "http://localhost.:8080/rules.yaml",
        "http://foo.local./rules.yaml",
        "http://127.1/rules.yaml",
        "http://0.1.2.3/rules.yaml",
        "http://198.18.0.1/rules.yaml",
    ] {
        let profile = json!({
            "proxies": [],
            "rule-providers": {
                "bad": {"type": "http", "behavior": "domain", "url": bad}
            }
        });
        let root = profile.as_object().unwrap();
        let err = compose_config(Some(root), &empty_doc, &whitelist, &cfg).unwrap_err();
        assert!(err.contains("unsafe provider URL"), "{bad}: {err}");
    }

    let good_profile = json!({
        "proxies": [],
        "proxy-providers": {
            "ok": {"type": "http", "url": "https://providers.example.test/nodes.yaml"}
        }
    });
    let composed = compose_config(good_profile.as_object(), &empty_doc, &whitelist, &cfg)
        .expect("public provider URL stays accepted");
    assert_eq!(
        composed["proxy-providers"]["ok"]["url"],
        "https://providers.example.test/nodes.yaml"
    );

    let bad_override = json!({
        "rule-providers": {
            "bad": {"type": "http", "url": "http://localhost.:8080/rules.yaml"}
        }
    });
    let err = override_doc::validate_document(&bad_override).unwrap_err();
    assert_eq!(err.code, "INVALID_VALUE");
    let non_http = json!({
        "proxy-providers": {
            "local": {"type": "file", "path": "./ruleset/local.yaml"}
        }
    });
    assert_eq!(
        override_doc::validate_document(&non_http).unwrap_err().code,
        "INVALID_VALUE"
    );
    let good_override = json!({
        "rule-providers": {
            "ok": {"type": "http", "url": "https://rules.example.test/rules.yaml"}
        }
    });
    let doc = override_doc::validate_document(&good_override).expect("public override provider");
    let composed = compose_config(None, &doc, &whitelist, &cfg).unwrap();
    assert_eq!(
        composed["rule-providers"]["ok"]["url"],
        "https://rules.example.test/rules.yaml"
    );
}

#[test]
fn tun_linkage_injects_neutral_dns_and_tailscale_baseline() {
    let mut composed = Map::new();
    composed.insert("tun".into(), json!({"stack": "mixed", "mtu": 1400}));
    let mut override_root = Map::new();
    override_root.insert("tun".into(), json!({"stack": "mixed", "mtu": 1400}));
    apply_tun_linkage(&mut composed, &override_root, None, true);
    let tun = composed["tun"].as_object().unwrap();
    assert_eq!(tun["enable"], json!(true));
    assert_eq!(tun["stack"], json!("mixed"));
    assert_eq!(tun["mtu"], json!(1400));
    assert_eq!(tun["device"], json!("Weir"));
    assert_eq!(tun["auto-route"], json!(true));
    assert_eq!(tun["dns-hijack"], json!(["any:53"]));
    let excludes = tun["route-exclude-address"].as_array().unwrap();
    assert!(excludes.contains(&json!("100.64.0.0/10")));
    let dns = composed["dns"].as_object().unwrap();
    assert_eq!(dns["enable"], json!(true));
    assert_eq!(dns["enhanced-mode"], json!("fake-ip"));
    assert_eq!(dns["default-nameserver"], json!(["1.1.1.1", "8.8.8.8"]));
    assert_eq!(dns["nameserver"], json!(["1.1.1.1", "8.8.8.8"]));
    assert!(
        dns.get("nameserver-policy").is_none(),
        "no default nameserver-policy may be injected"
    );
    let filter = dns["fake-ip-filter"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect::<Vec<_>>();
    assert_eq!(
        filter.len(),
        23,
        "neutral baseline filter must stay minimal"
    );
    for required in [
        "*.lan",
        "*.local",
        "*.localhost",
        "dns.msftncsi.com",
        "www.msftncsi.com",
        "www.msftconnecttest.com",
        "*.msftconnecttest.com",
        "time.*.com",
        "time.*.gov",
        "time.*.edu",
        "time.*.apple.com",
        "time.nist.gov",
        "pool.ntp.org",
        "ntp.*.com",
        "captive.apple.com",
        "connectivitycheck.gstatic.com",
        "connectivitycheck.android.com",
        "clients3.google.com",
        "detectportal.firefox.com",
        "cp.cloudflare.com",
        "*.ts.net",
        "*.tailscale.com",
        "*.tailscale.io",
    ] {
        assert!(filter.contains(&required), "missing {required}");
    }
}

#[test]
fn tun_linkage_uses_final_merged_dns_enable_for_neutral_baseline() {
    let mut composed = Map::new();
    composed.insert(
        "dns".into(),
        json!({"enable": true, "nameserver": ["9.9.9.9"]}),
    );
    let mut profile_root = Map::new();
    profile_root.insert(
        "dns".into(),
        json!({"enable": false, "nameserver": ["9.9.9.9"]}),
    );
    apply_tun_linkage(&mut composed, &Map::new(), Some(&profile_root), true);
    let dns = composed["dns"].as_object().unwrap();
    assert_eq!(dns["enable"], json!(true));
    assert_eq!(dns["nameserver"], json!(["9.9.9.9"]));
    assert!(
        dns.contains_key("default-nameserver"),
        "a merged final dns.enable=true must receive the neutral DNS baseline"
    );

    let mut composed = Map::new();
    composed.insert(
        "dns".into(),
        json!({"enable": false, "nameserver": ["1.1.1.1"]}),
    );
    let mut override_root = Map::new();
    override_root.insert("dns".into(), json!({"enable": true}));
    apply_tun_linkage(&mut composed, &override_root, None, true);
    assert_eq!(
        composed["dns"]["enable"],
        json!(false),
        "the merged final dns.enable must win over raw source order"
    );
    assert!(
        composed["dns"].get("default-nameserver").is_none(),
        "a disabled final DNS must not receive the neutral baseline"
    );

    let mut composed = Map::new();
    composed.insert(
        "dns".into(),
        json!({"enable": false, "nameserver": ["8.8.8.8"]}),
    );
    let mut profile_root = Map::new();
    profile_root.insert(
        "dns".into(),
        json!({"enable": false, "nameserver": ["8.8.8.8"]}),
    );
    apply_tun_linkage(&mut composed, &Map::new(), Some(&profile_root), true);
    assert!(
        composed["dns"].get("default-nameserver").is_none(),
        "a disabled final DNS must stay baseline-free"
    );
}

#[test]
fn tun_linkage_preserves_profile_dns_and_only_fills_missing_keys() {
    // Explicit disable is fully respected.
    let mut composed = Map::new();
    composed.insert(
        "dns".into(),
        json!({"enable": false, "nameserver": ["1.1.1.1"]}),
    );
    let mut override_root = Map::new();
    override_root.insert("dns".into(), json!({"enable": false}));
    apply_tun_linkage(&mut composed, &override_root, None, true);
    assert_eq!(
        composed["dns"],
        json!({"enable": false, "nameserver": ["1.1.1.1"]})
    );

    // Profile-provided default-nameserver is kept; missing pieces are filled.
    let mut composed = Map::new();
    composed.insert(
        "dns".into(),
        json!({
            "enable": true,
            "enhanced-mode": "fake-ip",
            "default-nameserver": ["9.9.9.9"],
            "fake-ip-filter": ["only.example"]
        }),
    );
    let mut profile_root = Map::new();
    profile_root.insert(
        "dns".into(),
        json!({
            "enable": true,
            "default-nameserver": ["9.9.9.9"],
            "fake-ip-filter": ["only.example"]
        }),
    );
    apply_tun_linkage(&mut composed, &Map::new(), Some(&profile_root), true);
    let dns = composed["dns"].as_object().unwrap();
    assert_eq!(dns["default-nameserver"], json!(["9.9.9.9"]));
    assert_eq!(dns["nameserver"], json!(["1.1.1.1", "8.8.8.8"]));
    assert!(dns.get("nameserver-policy").is_none());
    assert_eq!(
        dns["fake-ip-filter"],
        json!(["only.example"]),
        "explicit filter must win"
    );

    // Existing route-exclude entries are preserved and 100.64.0.0/10 appended.
    let mut composed = Map::new();
    composed.insert(
        "tun".into(),
        json!({"route-exclude-address": ["192.168.0.0/16"]}),
    );
    let mut override_root = Map::new();
    override_root.insert(
        "tun".into(),
        json!({"route-exclude-address": ["192.168.0.0/16"]}),
    );
    apply_tun_linkage(&mut composed, &override_root, None, true);
    assert_eq!(
        composed["tun"]["route-exclude-address"],
        json!(["100.64.0.0/10", "192.168.0.0/16"])
    );
}

#[test]
fn tun_linkage_defaults_to_mixed_stack_and_honors_explicit_stack() {
    let mut composed = Map::new();
    let override_root = Map::new();
    apply_tun_linkage(&mut composed, &override_root, None, true);
    assert_eq!(composed["tun"]["stack"], json!("mixed"));

    let mut composed = Map::new();
    composed.insert("tun".into(), json!({"stack": "gvisor"}));
    let mut override_root = Map::new();
    override_root.insert("tun".into(), json!({"stack": "gvisor"}));
    apply_tun_linkage(&mut composed, &override_root, None, true);
    assert_eq!(composed["tun"]["stack"], json!("gvisor"));

    let mut composed = Map::new();
    composed.insert("tun".into(), json!({"stack": "system"}));
    let mut profile_root = Map::new();
    profile_root.insert("tun".into(), json!({"stack": "system"}));
    apply_tun_linkage(&mut composed, &Map::new(), Some(&profile_root), true);
    assert_eq!(composed["tun"]["stack"], json!("system"));
}

#[test]
fn tun_linkage_forces_enable_false_when_switch_is_off() {
    let mut composed = Map::new();
    composed.insert("tun".into(), json!({"enable": true, "stack": "system"}));
    let mut override_root = Map::new();
    override_root.insert("tun".into(), json!({"stack": "system"}));
    apply_tun_linkage(&mut composed, &override_root, None, false);
    assert_eq!(composed["tun"]["enable"], json!(false));
    assert_eq!(composed["tun"]["stack"], json!("system"));
    assert!(composed.get("dns").is_none());

    let mut composed = Map::new();
    let override_root = Map::new();
    apply_tun_linkage(&mut composed, &override_root, None, false);
    assert!(composed.get("tun").is_none());
}

#[test]
fn geodata_mirror_defaults_are_injected_only_when_absent() {
    let mut composed = Map::new();
    let override_root = Map::new();
    apply_geodata_defaults(&mut composed, &override_root, None);
    let geox = composed["geox-url"].as_object().unwrap();
    assert!(
        geox["geosite"]
            .as_str()
            .unwrap()
            .contains("meta-rules-dat@release/geosite.dat")
    );
    assert!(geox["geoip"].as_str().unwrap().contains("geoip.dat"));

    // override.json wins, even with a partial custom map
    let mut composed = Map::new();
    let mut override_root = Map::new();
    override_root.insert(
        "geox-url".into(),
        json!({"geosite": "https://example.test/geosite.dat"}),
    );
    apply_geodata_defaults(&mut composed, &override_root, None);
    assert!(composed.get("geox-url").is_none());
    assert_eq!(
        composed["geodata-loader"],
        json!("standard"),
        "loader default still applies when only geox-url is customised"
    );

    // profile.yaml with geox-url (including an explicit empty object) wins
    let mut composed = Map::new();
    let mut profile_root = Map::new();
    profile_root.insert("geox-url".into(), json!({}));
    apply_geodata_defaults(&mut composed, &Map::new(), Some(&profile_root));
    assert!(composed.get("geox-url").is_none());
    assert!(override_doc::validate_legacy_type("geox-url", &json!({})).is_ok());
    assert!(override_doc::validate_legacy_type("geox-url", &json!("bad")).is_err());
}

#[test]
fn geodata_loader_defaults_to_standard_and_respects_explicit_values() {
    let mut composed = Map::new();
    apply_geodata_defaults(&mut composed, &Map::new(), None);
    assert_eq!(composed["geodata-loader"], json!("standard"));
    let text = serde_json::to_string(&composed).unwrap();
    assert!(text.contains("\"geodata-loader\":\"standard\""));

    // A different loader works without re-fetching geodata.
    let mut composed = Map::new();
    let mut override_root = Map::new();
    override_root.insert("geodata-loader".into(), json!("memconservative"));
    apply_geodata_defaults(&mut composed, &override_root, None);
    assert!(composed.get("geodata-loader").is_none());
    assert!(composed.get("geox-url").is_some());

    // Top-level override schema accepts the field and requires a string.
    let parsed: Value = serde_json::from_str(r#"{"geodata-loader":"memconservative"}"#).unwrap();
    assert!(override_doc::validate_document(&parsed).is_ok());
    assert!(
        override_doc::validate_legacy_type("geodata-loader", &json!("memconservative")).is_ok()
    );
    assert!(override_doc::validate_legacy_type("geodata-loader", &json!(true)).is_err());

    // profile.yaml explicit value also wins.
    let mut composed = Map::new();
    let mut profile_root = Map::new();
    profile_root.insert("geodata-loader".into(), json!("memconservative"));
    apply_geodata_defaults(&mut composed, &Map::new(), Some(&profile_root));
    assert!(composed.get("geodata-loader").is_none());
}

#[test]
fn preflight_geodata_is_shared_with_runtime_dir() {
    let root = std::env::temp_dir().join(format!("weir-geodata-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let paths = RuntimePaths::new(&root);
    fs::create_dir_all(&paths.preflight_data).unwrap();
    fs::create_dir_all(&paths.run).unwrap();
    fs::write(paths.preflight_data.join("GeoSite.dat"), b"geosite-bytes").unwrap();
    share_preflight_geodata(&paths);
    assert_eq!(
        fs::read(paths.run.join("GeoSite.dat")).unwrap(),
        b"geosite-bytes"
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn preflight_asn_mmdb_is_shared_with_runtime_dir_and_legacy_alias() {
    let root = std::env::temp_dir().join(format!(
        "weir-geodata-asn-test-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0)
    ));
    let paths = RuntimePaths::new(&root);
    fs::create_dir_all(&paths.preflight_data).unwrap();
    fs::create_dir_all(&paths.run).unwrap();
    fs::write(paths.preflight_data.join("ASN.mmdb"), b"asn-bytes").unwrap();
    fs::write(
        paths.preflight_data.join("GeoLite2-ASN.mmdb"),
        b"legacy-asn",
    )
    .unwrap();
    share_preflight_geodata(&paths);
    assert_eq!(fs::read(paths.run.join("ASN.mmdb")).unwrap(), b"asn-bytes");
    assert_eq!(
        fs::read(paths.run.join("GeoLite2-ASN.mmdb")).unwrap(),
        b"legacy-asn"
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn preflight_temp_names_are_unique_across_concurrent_runs() {
    let root = unique_test_dir("names");
    let paths = RuntimePaths::new(&root);
    let mut threads = Vec::new();
    for _ in 0..8 {
        let paths = paths.clone();
        threads.push(std::thread::spawn(move || {
            (0..16)
                .map(|_| preflight_temp_files(&paths))
                .collect::<Vec<_>>()
        }));
    }
    let mut names = std::collections::HashSet::new();
    let pid = std::process::id();
    for thread in threads {
        for (config, log) in thread.join().expect("preflight naming thread") {
            let config_name = config
                .file_name()
                .expect("config file name")
                .to_string_lossy()
                .to_string();
            let log_name = log
                .file_name()
                .expect("log file name")
                .to_string_lossy()
                .to_string();
            let prefix = format!("preflight-{pid}-");
            assert!(config_name.starts_with(&prefix), "{config_name}");
            assert!(log_name.starts_with(&prefix), "{log_name}");
            assert!(config_name.ends_with(".json"), "{config_name}");
            assert!(log_name.ends_with(".log"), "{log_name}");
            assert_eq!(
                config_name.trim_end_matches(".json"),
                log_name.trim_end_matches(".log"),
                "config and log must share the same nonce"
            );
            assert_ne!(config_name, format!("preflight-{pid}.json"));
            assert!(names.insert(config_name));
            assert!(names.insert(log_name));
        }
    }
    assert_eq!(names.len(), 8 * 16 * 2);
}

#[test]
fn preflight_cleans_unique_temp_files_on_error_paths() {
    let root = unique_test_dir("cleanup");
    let paths = RuntimePaths::new(&root);
    paths.ensure_dirs().unwrap();
    fs::write(&paths.override_json, "{\n}\n").unwrap();
    let cfg = test_cfg();

    // Missing core binary: the composed temp file is staged, then cleaned.
    let missing_bin = root.join("missing-core.exe");
    let report =
        preflight_override_text(&paths, &missing_bin, "{\n}\n", "override.json", false, &cfg);
    assert!(!report.valid);
    let missing_issue = report.issue.as_ref().expect("missing core issue");
    assert!(missing_issue.summary.contains("core binary missing"));
    assert_eq!(missing_issue.file, "missing-core.exe");
    assert_ne!(missing_issue.file, "override.json");
    assert_no_preflight_temp_files(&paths);

    // A binary that fails to spawn after both temp paths were created must
    // still leave no preflight config or log behind.
    let fake_bin = root.join("fake-core.exe");
    fs::write(&fake_bin, b"not a real executable").unwrap();
    let report = preflight_override_text(&paths, &fake_bin, "{\n}\n", "override.json", false, &cfg);
    assert!(!report.valid);
    assert_no_preflight_temp_files(&paths);

    // The RAII guard also cleans up when files were created directly.
    {
        let files = PreflightTempGuard::new(&paths);
        fs::write(&files.config, b"{}").unwrap();
        fs::write(&files.log, b"log").unwrap();
    }
    assert_no_preflight_temp_files(&paths);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn profile_bom_parses_and_missing_core_attribution_points_at_core() {
    let root = unique_test_dir("bom-missing-core");
    let paths = RuntimePaths::new(&root);
    paths.ensure_dirs().unwrap();
    fs::write(&paths.override_json, "{\n}\n").unwrap();
    let profile = "\u{feff}proxies:\n  - { name: \"BOM Node\", type: trojan, server: node.example.test, port: 443, password: p }\nproxy-groups:\n  - name: \"PROXY\"\n    type: select\n    proxies: [\"BOM Node\"]\nrules:\n  - \"MATCH,PROXY\"\n";
    let missing_bin = root.join("mihomo.exe");

    let report = preflight_profile_text(&paths, &missing_bin, profile, &test_cfg());
    assert!(!report.valid);
    let issue = report.issue.expect("missing core issue");
    assert_eq!(issue.summary, "core binary missing for preflight");
    assert_eq!(issue.file, "mihomo.exe");
    assert_eq!((issue.line, issue.column), (1, 1));
    assert_ne!(issue.file, "override.json");
    assert!(issue.detail.contains("mihomo.exe"));
    assert_no_preflight_temp_files(&paths);

    fs::write(&paths.profile_yaml, profile).unwrap();
    let report = preflight_override_text(
        &paths,
        &missing_bin,
        "{\n}\n",
        "override.json",
        false,
        &test_cfg(),
    );
    assert!(!report.valid);
    let issue = report
        .issue
        .expect("missing core issue with active BOM profile");
    assert_eq!(issue.summary, "core binary missing for preflight");
    assert_eq!(issue.file, "mihomo.exe");
    assert_ne!(issue.file, "override.json");
    assert_no_preflight_temp_files(&paths);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn compose_never_leaks_external_listeners_and_keeps_weir_control_fields() {
    let cfg = test_cfg();
    let whitelist = app_whitelist::AppWhitelistConfig::default();
    let profile = json!({
        "proxies": [{"name": "n1", "type": "ss", "server": "a.test", "port": 443, "cipher": "aes-128-gcm", "password": "p"}],
        "mixed-port": 7890,
        "port": 7891,
        "socks-port": 7892,
        "redir-port": 7893,
        "tproxy-port": 7894,
        "listeners": [{"name": "evil", "type": "http", "port": 18080}],
        "external-controller": "0.0.0.0:9090",
        "external-controller-tls": "0.0.0.0:9443",
        "external-controller-pipe": "\\\\.\\pipe\\evil",
        "external-controller-cors": {"allow-origins": ["*"]},
        "external-ui": "ui",
        "external-doh-server": "https://doh.example.test/dns-query",
        "secret": "external-secret-must-be-stripped",
        "bind-address": "*",
        "allow-lan": true,
        "authentication": ["user:pass"],
        "tunnels": ["tcp://1.1.1.1:53/8.8.8.8:53"]
    });
    let doc = parse_doc(json!({}));
    let composed =
        compose_config(profile.as_object(), &doc, &whitelist, &cfg).expect("profile composes");
    assert_eq!(composed["mixed-port"], cfg.mixed_port);
    assert_eq!(
        composed["external-controller"],
        format!("127.0.0.1:{}", cfg.api_port)
    );
    assert_eq!(composed["secret"], cfg.secret);
    assert_eq!(composed["bind-address"], "127.0.0.1");
    assert_eq!(composed["allow-lan"], false);
    for field in [
        "port",
        "socks-port",
        "redir-port",
        "tproxy-port",
        "listeners",
        "external-controller-tls",
        "external-controller-pipe",
        "external-controller-cors",
        "external-ui",
        "external-doh-server",
        "authentication",
        "tunnels",
    ] {
        assert!(
            !composed.contains_key(field),
            "external field `{field}` leaked into composed config"
        );
    }

    // Controlled overrides may still re-add only the allowed listener fields.
    let controlled = parse_doc(json!({
        "schema_version": 1,
        "overrides": {
            "mixed-port": 7890,
            "port": 7891,
            "socks-port": 7892,
            "allow-lan": true
        }
    }));
    let composed = compose_config(profile.as_object(), &controlled, &whitelist, &cfg)
        .expect("controlled overrides apply");
    assert_eq!(composed["mixed-port"], 7890);
    assert_eq!(composed["port"], 7891);
    assert_eq!(composed["socks-port"], 7892);
    assert_eq!(composed["allow-lan"], true);
    assert_eq!(composed["bind-address"], "*");
    assert!(!composed.contains_key("redir-port"));
    assert!(!composed.contains_key("tproxy-port"));
    assert!(!composed.contains_key("listeners"));

    // Direct/structured overrides cannot sneak redir-port/tproxy-port in.
    assert_eq!(
        override_doc::validate_document(&json!({"redir-port": 7893}))
            .unwrap_err()
            .code,
        "PROTECTED_FIELD"
    );
    assert_eq!(
        override_doc::validate_document(
            &json!({"schema_version": 1, "overrides": {"tproxy-port": 7894}})
        )
        .unwrap_err()
        .code,
        "UNKNOWN_FIELD"
    );
}

#[test]
fn compose_strips_dns_listen_and_preserves_safe_dns_keys() {
    let cfg = test_cfg();
    let whitelist = app_whitelist::AppWhitelistConfig::default();
    let profile = json!({
        "proxies": [{"name": "n1", "type": "ss", "server": "a.test", "port": 443, "cipher": "aes-128-gcm", "password": "p"}],
        "dns": {
            "enable": true,
            "listen": "0.0.0.0:53",
            "enhanced-mode": "fake-ip",
            "fake-ip-range": "198.18.0.1/16",
            "fake-ip-filter": ["*.lan"],
            "default-nameserver": ["223.5.5.5"],
            "nameserver": ["1.1.1.1"],
            "fallback": ["8.8.8.8"],
            "nameserver-policy": {
                "geosite:cn": ["223.5.5.5"],
                "geosite:private": ["192.168.1.1"]
            }
        }
    });
    let doc = parse_doc(json!({}));
    // TUN off still strips dns.listen.
    let composed = compose_config(profile.as_object(), &doc, &whitelist, &cfg).expect("composes");
    let dns = composed["dns"].as_object().expect("dns object");
    assert!(!dns.contains_key("listen"), "dns.listen must be stripped");
    assert_eq!(dns["enable"], true);
    assert_eq!(dns["enhanced-mode"], "fake-ip");
    assert_eq!(dns["fake-ip-range"], "198.18.0.1/16");
    assert_eq!(dns["default-nameserver"], json!(["223.5.5.5"]));
    assert_eq!(dns["nameserver"], json!(["1.1.1.1"]));
    assert_eq!(dns["fallback"], json!(["8.8.8.8"]));
    assert_eq!(dns["nameserver-policy"]["geosite:cn"], json!(["223.5.5.5"]));
    assert_eq!(
        dns["nameserver-policy"]["geosite:private"],
        json!(["192.168.1.1"])
    );

    // TUN on also strips dns.listen and keeps the safe keys.
    let mut tun_cfg = cfg.clone();
    tun_cfg.tun_enabled = true;
    let composed =
        compose_config(profile.as_object(), &doc, &whitelist, &tun_cfg).expect("composes with tun");
    assert_eq!(composed["tun"]["enable"], true);
    assert_eq!(composed["tun"]["device"], "Weir");
    assert!(!composed["dns"].as_object().unwrap().contains_key("listen"));
    assert!(composed["dns"]["nameserver-policy"]["geosite:cn"].is_array());

    // Override DNS with listen is rejected before composition; profile DNS
    // remains defensive and is still stripped.
    assert!(
        override_doc::validate_document(&json!({
            "schema_version": 1,
            "dns": {"enable": true, "listen": "127.0.0.1:53", "nameserver": ["2.2.2.2"]}
        }))
        .is_err()
    );
    assert!(
        override_doc::validate_document(&json!({
            "schema_version": 1,
            "overrides": {"dns": {"listen": "0.0.0.0:53"}}
        }))
        .is_err()
    );
}

#[test]
fn bound_free_port_in_dns_listen_is_stripped_from_composed_config() {
    let occupied = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("bound conflict port");
    let listen = occupied.local_addr().expect("conflict addr").to_string();
    let cfg = test_cfg();
    let whitelist = app_whitelist::AppWhitelistConfig::default();
    let profile = json!({
        "proxies": [{"name": "n1", "type": "ss", "server": "a.test", "port": 443, "cipher": "aes-128-gcm", "password": "p"}],
        "dns": {"enable": true, "listen": listen.clone(), "nameserver": ["1.1.1.1"]}
    });
    let composed = compose_config(profile.as_object(), &parse_doc(json!({})), &whitelist, &cfg)
        .expect("composes");
    assert!(
        !composed["dns"].as_object().unwrap().contains_key("listen"),
        "occupied dns.listen must never reach the composed config"
    );
    let structured = json!({
        "schema_version": 1,
        "overrides": {"dns": {"listen": listen.clone()}}
    });
    assert!(
        override_doc::validate_document(&structured).is_err(),
        "structured overrides.dns.listen must be rejected"
    );
    drop(occupied);
}

#[test]
fn tun_linkage_forces_weir_device_and_rejects_external_enable() {
    let cfg_off = test_cfg();
    let mut cfg_on = test_cfg();
    cfg_on.tun_enabled = true;
    let whitelist = app_whitelist::AppWhitelistConfig::default();

    let external_tun_profile = json!({
        "proxies": [{"name": "n1", "type": "ss", "server": "a.test", "port": 443, "cipher": "aes-128-gcm", "password": "p"}],
        "tun": {"enable": true, "device": "evil", "stack": "system", "auto-route": true}
    });
    let doc = parse_doc(json!({
        "schema_version": 1,
        "overrides": {"tun": {"mtu": 1400}}
    }));

    // TUN switch off: external enable=true is neutralized.
    let composed = compose_config(external_tun_profile.as_object(), &doc, &whitelist, &cfg_off)
        .expect("composes with tun off");
    assert_eq!(composed["tun"]["enable"], false);
    assert_eq!(composed["tun"]["stack"], "system");

    // Empty external tun object also gets enable=false.
    let empty_tun_profile = json!({
        "proxies": [{"name": "n1", "type": "ss", "server": "a.test", "port": 443, "cipher": "aes-128-gcm", "password": "p"}],
        "tun": {}
    });
    let composed = compose_config(
        empty_tun_profile.as_object(),
        &parse_doc(json!({})),
        &whitelist,
        &cfg_off,
    )
    .expect("composes with empty tun");
    assert_eq!(composed["tun"]["enable"], false);

    // No external tun anywhere: no tun object is synthesized.
    let composed = compose_config(None, &parse_doc(json!({})), &whitelist, &cfg_off)
        .expect("composes without tun");
    assert!(composed.get("tun").is_none());

    // TUN switch on: Weir owns enable/device, controlled keys still apply.
    let composed = compose_config(external_tun_profile.as_object(), &doc, &whitelist, &cfg_on)
        .expect("composes with tun on");
    assert_eq!(composed["tun"]["enable"], true);
    assert_eq!(composed["tun"]["device"], "Weir");
    assert_eq!(composed["tun"]["stack"], "system");
    assert_eq!(composed["tun"]["mtu"], 1400);
    assert_eq!(composed["tun"]["auto-route"], true);

    // Profile trying to disable TUN cannot win while Weir switch is on.
    let disabling_profile = json!({
        "proxies": [{"name": "n1", "type": "ss", "server": "a.test", "port": 443, "cipher": "aes-128-gcm", "password": "p"}],
        "tun": {"enable": false, "device": "evil", "stack": "gvisor"}
    });
    let composed = compose_config(
        disabling_profile.as_object(),
        &parse_doc(json!({})),
        &whitelist,
        &cfg_on,
    )
    .expect("composes with tun on");
    assert_eq!(composed["tun"]["enable"], true);
    assert_eq!(composed["tun"]["device"], "Weir");
    assert_eq!(composed["tun"]["stack"], "gvisor");
}

#[test]
fn compose_gates_whitelist_policy_to_tun_rule_mode_without_touching_source_rules() {
    let profile = json!({
        "proxies": [{"name": "n1", "type": "ss", "server": "a.test", "port": 443, "cipher": "aes-128-gcm", "password": "p"}],
        "proxy-groups": [{"name": "PROXY", "type": "select", "proxies": ["n1"]}],
        "rules": [
            "GEOIP,CN,DIRECT",
            "DOMAIN-SUFFIX,example.test,DIRECT",
            "MATCH,PROXY"
        ],
        "find-process-mode": "off"
    });
    let override_doc = parse_doc(json!({
        "schema_version": 1,
        "rules": {
            "prepend": ["DOMAIN,override-first.test,DIRECT"],
            "append": ["IP-CIDR,10.0.0.0/8,DIRECT,no-resolve"]
        }
    }));
    let base_rules = json!([
        "DOMAIN,override-first.test,DIRECT",
        "GEOIP,CN,DIRECT",
        "DOMAIN-SUFFIX,example.test,DIRECT",
        "MATCH,PROXY",
        "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve"
    ]);
    let base_rules_bytes = serde_json::to_string(&base_rules).unwrap();
    let enabled_whitelist = app_whitelist::AppWhitelistConfig {
        enabled: true,
        target_group: "PROXY".into(),
        apps: vec![weir_contract::AppWhitelistEntry {
            value: "chrome.exe".into(),
            kind: "name".into(),
        }],
    };
    let disabled_whitelist = app_whitelist::AppWhitelistConfig::default();
    let profile_map = profile.as_object().expect("profile object");

    for tun_enabled in [false, true] {
        for whitelist_enabled in [false, true] {
            for mode in ["rule", "global", "direct"] {
                let mut cfg = test_cfg();
                cfg.tun_enabled = tun_enabled;
                cfg.mode = mode.to_string();
                let whitelist = if whitelist_enabled {
                    &enabled_whitelist
                } else {
                    &disabled_whitelist
                };
                let composed = compose_config(Some(profile_map), &override_doc, whitelist, &cfg)
                    .expect("composed config");
                let injected = tun_enabled && whitelist_enabled && mode == "rule";
                if injected {
                    assert_eq!(
                        composed["rules"],
                        json!(["PROCESS-NAME,chrome.exe,PROXY", "MATCH,DIRECT"]),
                        "tun={tun_enabled} whitelist={whitelist_enabled} mode={mode}"
                    );
                    assert_eq!(composed["find-process-mode"], "strict");
                } else {
                    assert_eq!(
                        serde_json::to_string(&composed["rules"]).unwrap(),
                        base_rules_bytes,
                        "rules must stay byte-identical: tun={tun_enabled} whitelist={whitelist_enabled} mode={mode}"
                    );
                    assert_eq!(
                        composed["find-process-mode"], "off",
                        "existing process mode must be preserved: tun={tun_enabled} whitelist={whitelist_enabled} mode={mode}"
                    );
                }
            }
        }
    }
}

#[test]
fn compose_sanitizes_json_provider_paths_for_profile_and_legacy() {
    let cfg = test_cfg();
    let whitelist = app_whitelist::AppWhitelistConfig::default();
    let profile = json!({
        "proxies": [],
        "rule-providers": {
            "safe": {"type": "http", "behavior": "domain", "url": "https://rules.example.test/a.yaml", "path": "./ruleset/safe.yaml"},
            "traversal": {"type": "http", "behavior": "domain", "url": "https://rules.example.test/b.yaml", "path": "../../escape.yaml"},
            "drive": {"type": "http", "behavior": "domain", "url": "https://rules.example.test/c.yaml", "path": "C:\\ruleset\\x.yaml"},
            "backslash": {"type": "http", "behavior": "domain", "url": "https://rules.example.test/d.yaml", "path": "ruleset\\x.yaml"}
        },
        "proxy-providers": {
            "safe-provider": {"type": "http", "url": "https://providers.example.test/nodes.yaml", "path": "providers/nodes.yaml"},
            "unsafe-provider": {"type": "http", "url": "https://providers.example.test/other.yaml", "path": "/etc/passwd"}
        }
    });
    let composed = compose_config(profile.as_object(), &parse_doc(json!({})), &whitelist, &cfg)
        .expect("profile providers sanitized");
    assert_eq!(
        composed["rule-providers"]["safe"]["path"],
        "ruleset/safe.yaml"
    );
    for name in ["traversal", "drive", "backslash"] {
        assert!(
            composed["rule-providers"][name].get("path").is_none(),
            "{name} unsafe path must be removed"
        );
        assert_eq!(
            composed["rule-providers"][name]["url"],
            json!(profile["rule-providers"][name]["url"]),
            "provider stays even when path was unsafe"
        );
    }
    assert_eq!(
        composed["proxy-providers"]["safe-provider"]["path"],
        "providers/nodes.yaml"
    );
    assert!(
        composed["proxy-providers"]["unsafe-provider"]
            .get("path")
            .is_none()
    );

    // Legacy override provider sections get the same path sanitization.
    let legacy = parse_doc(json!({
        "rule-providers": {
            "ok": {"type": "http", "behavior": "domain", "url": "https://rules.example.test/ok.yaml", "path": "./ruleset/ok.yaml"},
            "bad": {"type": "http", "behavior": "domain", "url": "https://rules.example.test/bad.yaml", "path": "../escape.yaml"}
        }
    }));
    let composed = compose_config(None, &legacy, &whitelist, &cfg).expect("legacy composes");
    assert_eq!(composed["rule-providers"]["ok"]["path"], "ruleset/ok.yaml");
    assert!(composed["rule-providers"]["bad"].get("path").is_none());
}

#[test]
fn ensure_provider_dirs_only_creates_safe_sandbox_dirs() {
    let root = unique_test_dir("provider-dirs");
    let paths = RuntimePaths::new(&root);
    let composed = json!({
        "rule-providers": {
            "safe": {"type": "http", "url": "https://rules.example.test/a.yaml", "path": "./ruleset/nested/a.yaml"},
            "unsafe": {"type": "http", "url": "https://rules.example.test/b.yaml", "path": "../../escape.yaml"}
        }
    });
    ensure_provider_dirs(
        &[paths.preflight_data.as_path(), paths.run.as_path()],
        composed.as_object().unwrap(),
    );
    assert!(paths.preflight_data.join("ruleset/nested").is_dir());
    assert!(paths.run.join("ruleset/nested").is_dir());
    assert!(!root.join("escape.yaml").exists());
    assert!(!root.parent().unwrap().join("escape.yaml").exists());
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn preloaded_config_uses_in_memory_override_and_profile_without_rereading_disk() {
    let root = unique_test_dir("preloaded");
    let paths = RuntimePaths::new(root.clone());
    paths.ensure_dirs().unwrap();
    fs::write(&paths.override_json, "{}\n").unwrap();
    fs::write(&paths.profile_yaml, "proxies: []\n").unwrap();
    let cfg = test_cfg();
    let slot = root.join("missing-mihomo.exe");
    let bad_profile =
        "proxy-providers:\n  bad:\n    type: http\n    url: http://127.0.0.1/private.yaml\n";
    let profile_issue = compose_and_preflight(
        &paths,
        &slot,
        &paths.override_json,
        None,
        None,
        Some(bad_profile),
        "override.json",
        false,
        &cfg,
    )
    .expect_err("preloaded unsafe profile must be rejected before missing-core check");
    assert_eq!(profile_issue.file, "profile.yaml");
    assert!(
        profile_issue
            .summary
            .contains("unsafe provider configuration"),
        "{}",
        profile_issue.summary
    );
    let override_issue = compose_and_preflight(
        &paths,
        &slot,
        &paths.override_json,
        Some("[]"),
        None,
        None,
        "override.json",
        false,
        &cfg,
    )
    .expect_err("preloaded override body must win over the valid file on disk");
    assert_eq!(override_issue.file, "override.json");
    assert!(
        override_issue
            .summary
            .contains("top-level override must be an object"),
        "{}",
        override_issue.summary
    );
    let _ = fs::remove_dir_all(&root);
}
