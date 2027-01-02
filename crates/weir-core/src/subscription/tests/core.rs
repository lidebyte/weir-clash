#[cfg(test)]
use super::*;

#[test]
fn parses_subscription_userinfo_header() {
    let usage = parse_userinfo("upload=100; download=250; total=1000; expire=1767225600");
    assert_eq!(usage.upload, 100);
    assert_eq!(usage.download, 250);
    assert_eq!(usage.used(), 350);
    assert_eq!(usage.remaining(), Some(650));
    assert_eq!(usage.expire, 1767225600);
    let empty = parse_userinfo("garbage; total=nope");
    assert!(!empty.has_any());
}

#[test]
fn strips_bad_nodes_and_dangling_group_references() {
    let raw = r#"
proxies:
  - { name: "Tokyo-1", type: ss, server: jp.example.test, port: 443, cipher: aes-128-gcm, password: pass }
  - { name: "Bad-Port", type: ss, server: jp.example.test, port: 99999, cipher: aes-128-gcm, password: pass }
  - { name: "Bad-Type", type: mystery, server: jp.example.test, port: 443 }
  - { name: "Bad-Missing", type: vmess, server: jp.example.test, port: 443 }
  - "not-a-map"
  - { name: "Tokyo-1", type: ss, server: jp.example.test, port: 443, cipher: aes-128-gcm, password: pass }
  - { name: "Osaka-2", type: trojan, server: osaka.example.test, port: "8443", password: pass }
proxy-groups:
  - name: "PROXY"
    type: select
    proxies: ["Bad-Port", "Tokyo-1", "Bad-Type", "Bad-Missing", "not-a-map", "Osaka-2"]
  - name: "Empty-After-Clean"
    type: select
    proxies: ["Bad-Port", "Bad-Type"]
rules:
  - "DOMAIN-SUFFIX,example.test,PROXY"
  - "MATCH,Empty-After-Clean"
"#;
    let cleaned = clean_subscription(raw).unwrap();
    assert_eq!(cleaned.total_proxies, 2);
    assert_eq!(cleaned.skipped_count(), 5);
    let doc: YamlValue = serde_yaml::from_str(&cleaned.yaml).unwrap();
    let root = doc.as_mapping().unwrap();
    let groups = root
        .get(yaml_key("proxy-groups"))
        .and_then(YamlValue::as_sequence)
        .unwrap();
    assert_eq!(groups.len(), 1);
    let group = groups[0].as_mapping().unwrap();
    let members: Vec<&str> = group
        .get(yaml_key("proxies"))
        .and_then(YamlValue::as_sequence)
        .unwrap()
        .iter()
        .filter_map(YamlValue::as_str)
        .collect();
    assert_eq!(members, vec!["Tokyo-1", "Osaka-2"]);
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
fn rejects_subscription_when_no_usable_proxy_remains() {
    let raw = "proxies:\n  - { name: broken, type: ss, server: x, port: 0 }\n";
    assert!(clean_subscription(raw).is_err());
    assert!(clean_subscription("proxies: not-a-list").is_err());
    assert!(clean_subscription("not: [valid").is_err());
}

#[test]
fn display_url_never_exposes_path_or_query_tokens() {
    assert_eq!(
        url_host("https://user:pass@sub.example.test:8443/api?token=secret"),
        "sub.example.test"
    );
    let err = validate_subscription_url("ftp://example.test/x").unwrap_err();
    assert!(!err.contains("example.test") || !err.contains("x"));
    assert!(validate_subscription_url("https://sub.example.test/x?token=secret").is_ok());
}

#[test]
fn fetch_uses_clash_compatible_ua_and_keeps_userinfo() {
    let body = "proxies:\n  - { name: ok, type: trojan, server: a.test, port: 443, password: p }\n  - { name: bad, type: ss, server: a.test, port: 99999 }\n";
    let (port, handle) = spawn_mock_connection(move |stream| {
        let request = read_mock_request(stream).expect("read subscription request");
        let text = String::from_utf8_lossy(&request).to_string();
        assert!(
            text.to_ascii_lowercase().contains("user-agent: clash.meta"),
            "request must send the Clash-compatible User-Agent"
        );
        write_mock_response(
            stream,
            "200 OK",
            &[(
                "Subscription-Userinfo",
                "upload=1; download=2; total=10; expire=2000000000",
            )],
            body.as_bytes(),
        )
        .expect("write subscription response");
        text
    });
    let url = format!("http://127.0.0.1:{port}/sub?token=local-secret");
    register_redacted_url(&url);
    let fetched = fetch_subscription_for_test(&url, None).unwrap();
    handle.join().unwrap();
    assert_eq!(fetched.cleaned.total_proxies, 1);
    assert_eq!(fetched.cleaned.skipped_count(), 1);
    assert_eq!(fetched.usage.total, 10);
    assert_eq!(fetched.usage.remaining(), Some(7));
}

#[test]
fn fetch_failure_keeps_previous_store_without_error_url() {
    let (port, handle) = spawn_mock_connection(|stream| {
        let _request = read_mock_request(stream).expect("read subscription request");
        write_mock_response(stream, "503 Unavailable", &[], b"").expect("write 503 response");
        String::new()
    });
    let url = format!("http://127.0.0.1:{port}/sub?token=must-not-leak");
    let err = fetch_subscription_for_test(&url, None).unwrap_err();
    handle.join().unwrap();
    assert!(
        err.contains("503"),
        "subscription fetch error must preserve the HTTP status"
    );
    assert!(
        !err.contains("must-not-leak"),
        "subscription fetch error must omit the URL token"
    );
    assert!(
        !err.contains("127.0.0.1"),
        "subscription fetch error must omit loopback hosts"
    );
}

#[test]
fn fetch_subscription_basic_auth_percent_decodes_credentials() {
    let body =
        "proxies:\n  - { name: auth-ok, type: trojan, server: a.test, port: 443, password: p }\n";
    let (port, handle) = spawn_mock_connection(move |stream| {
        let request = read_mock_request(stream).expect("read subscription request");
        let text = String::from_utf8_lossy(&request).to_string();
        write_mock_response(stream, "200 OK", &[], body.as_bytes())
            .expect("write subscription response");
        text
    });
    let url = format!("http://user:p%40ss%3Aword@127.0.0.1:{port}/sub");
    register_redacted_url(&url);
    let fetched = fetch_subscription_for_test(&url, None).expect("basic auth subscription fetch");
    let request = handle.join().expect("join mock server");
    assert_eq!(fetched.cleaned.total_proxies, 1);
    let expected_header = format!("Authorization: Basic {}", "dXNlcjpwQHNzOndvcmQ=");
    assert!(
        request.contains(&expected_header),
        "initial request must include decoded basic header"
    );
    let expected_head = format!("GET /sub HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n");
    assert!(
        request.starts_with(&expected_head),
        "request line and host must omit userinfo"
    );
    let has_raw_userinfo = request.contains("user:p%40ss%3Aword");
    assert!(!has_raw_userinfo, "request must not contain raw userinfo");
}

#[test]
fn fetch_subscription_strips_basic_header_on_cross_origin_redirect() {
    let body = "proxies:\n  - { name: redirect-ok, type: trojan, server: a.test, port: 443, password: p }\n";
    let (target_port, target_handle) = spawn_mock_connection(move |stream| {
        let request = read_mock_request(stream).expect("read redirect target request");
        let text = String::from_utf8_lossy(&request).to_string();
        write_mock_response(stream, "200 OK", &[], body.as_bytes())
            .expect("write redirect target response");
        text
    });
    let (start_port, start_handle) = spawn_mock_connection(move |stream| {
        let request = read_mock_request(stream).expect("read initial request");
        let text = String::from_utf8_lossy(&request).to_string();
        let location = format!("http://127.0.0.1:{target_port}/target");
        write_mock_response(stream, "302 Found", &[("Location", location.as_str())], b"")
            .expect("write redirect response");
        text
    });
    let url = format!("http://user:p%40ss%3Aword@127.0.0.1:{start_port}/start");
    register_redacted_url(&url);
    let fetched = fetch_subscription_for_test(&url, None).expect("redirect subscription fetch");
    let start_request = start_handle.join().expect("join start server");
    let target_request = target_handle.join().expect("join target server");
    assert_eq!(fetched.cleaned.total_proxies, 1);
    let expected_header = format!("Authorization: Basic {}", "dXNlcjpwQHNzOndvcmQ=");
    assert!(
        start_request.contains(&expected_header),
        "initial origin must receive basic header"
    );
    let expected_start_head = format!("GET /start HTTP/1.1\r\nHost: 127.0.0.1:{start_port}\r\n");
    assert!(
        start_request.starts_with(&expected_start_head),
        "initial request line and host must omit userinfo"
    );
    let target_lower = target_request.to_ascii_lowercase();
    let target_has_header = target_lower.contains("authorization:");
    assert!(
        !target_has_header,
        "redirect target must not receive basic header"
    );
    let expected_target_head = format!("GET /target HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\n");
    assert!(
        target_request.starts_with(&expected_target_head),
        "redirect request line and host must be sanitized"
    );
}

#[test]
fn fetch_subscription_rejects_redirect_location_with_userinfo() {
    let (port, handle) = spawn_mock_connection(|stream| {
        let request = read_mock_request(stream).expect("read initial request");
        let text = String::from_utf8_lossy(&request).to_string();
        let location = "http://user:p%40ss%3Aword@127.0.0.1:9/redirected";
        write_mock_response(stream, "302 Found", &[("Location", location)], b"")
            .expect("write redirect response");
        text
    });
    let url = format!("http://user:p%40ss%3Aword@127.0.0.1:{port}/start");
    register_redacted_url(&url);
    let err = fetch_subscription_for_test(&url, None).expect_err("redirect must be rejected");
    let start_request = handle.join().expect("join mock server");
    let reached_server = !start_request.is_empty();
    assert!(reached_server, "initial request must reach mock server");
    let protocol_error = err.contains("protocol");
    assert!(
        protocol_error,
        "redirect userinfo must fail protocol policy"
    );
    let leaked_fragment = err.contains("p%40ss") || err.contains("user:");
    assert!(
        !leaked_fragment,
        "redirect policy error must not echo credentials"
    );
}

#[test]
fn fetch_subscription_rejects_control_characters_in_userinfo() {
    let body =
        "proxies:\n  - { name: unused, type: trojan, server: a.test, port: 443, password: p }\n";
    for encoded_userinfo in ["user%00:p", "user:p%0d", "user:p%0a"] {
        let (port, handle) = spawn_mock_connection(move |stream| {
            let request = read_mock_request(stream).expect("read rejected request");
            let text = String::from_utf8_lossy(&request).to_string();
            write_mock_response(stream, "200 OK", &[], body.as_bytes())
                .expect("write unexpected response");
            text
        });
        let url = format!("http://{encoded_userinfo}@127.0.0.1:{port}/sub");
        let err = fetch_subscription_for_test(&url, None).expect_err("control chars must fail");
        let request = handle.join().expect("join mock server");
        let reached_server = !request.is_empty();
        assert!(
            !reached_server,
            "control character userinfo must not reach network"
        );
        let protocol_error = err.contains("protocol");
        assert!(
            protocol_error,
            "control character userinfo must fail protocol"
        );
    }
}

#[test]
fn literal_fake_ip_subscription_is_rejected_before_proxy_fallback() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    let proxy = format!("http://127.0.0.1:{port}");
    let err = fetch_subscription("http://198.18.0.1/sub", Some(&proxy)).unwrap_err();
    assert_eq!(
        err,
        validate_subscription_url("http://198.18.0.1/sub").unwrap_err()
    );
    assert!(
        !err.contains("Fake-IP"),
        "literal rejection must not include Fake-IP guidance"
    );
    let rejected = listener.accept();
    assert!(
        rejected
            .as_ref()
            .err()
            .is_some_and(|err| err.kind() == std::io::ErrorKind::WouldBlock),
        "literal fake-ip URL must not reach the local proxy"
    );
    assert!(!provider_url_is_safe("http://198.18.0.1/rules.yaml"));
}

#[test]
fn fake_ip_domain_retries_subscription_fetch_through_local_proxy() {
    let _dns = crate::probe::test_dns::override_host(
        "fakeip-proxy.example.test",
        &["198.18.0.10".parse().unwrap()],
    );
    let (proxy_port, handle) = spawn_mock_connection(|stream| {
        let connect_request =
            read_mock_request(stream).expect("proxy connection closed before CONNECT headers");
        let connect = String::from_utf8_lossy(&connect_request).to_string();
        assert!(
            connect.starts_with("CONNECT fakeip-proxy.example.test:80 "),
            "CONNECT request must use the tunnel authority form"
        );
        // A 2xx CONNECT response must not carry Content-Length and must keep
        // the tunnel open for the tunneled GET request below.
        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .expect("write CONNECT response");
        stream.flush().expect("flush CONNECT response");
        let get_request =
            read_mock_request(stream).expect("proxy connection closed before GET headers");
        let request = String::from_utf8_lossy(&get_request).to_string();
        assert!(
            request.starts_with("GET http://fakeip-proxy.example.test/sub "),
            "tunneled request must preserve the absolute subscription URL"
        );
        let body =
            "proxies:\n  - { name: ok, type: trojan, server: a.test, port: 443, password: p }\n";
        write_mock_response(stream, "200 OK", &[], body.as_bytes())
            .expect("write proxied subscription response");
        String::new()
    });
    let proxy = format!("http://127.0.0.1:{proxy_port}");
    let fetched = fetch_subscription("http://fakeip-proxy.example.test/sub", Some(&proxy))
        .expect("local proxy fallback should succeed");
    handle.join().unwrap();
    assert_eq!(fetched.cleaned.total_proxies, 1);
}

#[test]
fn fake_ip_direct_fetch_without_local_proxy_returns_actionable_guidance() {
    let _dns = crate::probe::test_dns::override_host(
        "fakeip-direct.example.test",
        &["198.18.0.10".parse().unwrap()],
    );
    let err = fetch_subscription("http://fakeip-direct.example.test/sub", None).unwrap_err();
    assert!(
        err.contains("Fake-IP"),
        "direct fetch guidance must mention Fake-IP"
    );
    assert!(
        err.contains("TUN"),
        "direct fetch guidance must mention TUN"
    );
    assert!(
        err.contains(weir_contract::weir_text!("上一份可用配置", "last-good")),
        "direct fetch guidance must mention the last-good profile"
    );
    assert!(
        !err.contains("fakeip-direct.example.test"),
        "direct fetch guidance must omit the probe hostname"
    );
}

#[test]
fn deleting_the_last_active_subscription_discards_last_good_backup() {
    let root = std::env::temp_dir().join(format!(
        "weir-sub-delete-last-test-{}-{}",
        std::process::id(),
        now_unix()
    ));
    let paths = RuntimePaths::new(&root);
    paths.ensure_dirs().unwrap();
    let mut manager = SubscriptionManager::new(&paths);
    let raw = "proxies:\n  - { name: only, type: trojan, server: a.example.test, port: 443, password: p }\n";
    let cleaned = manager.prepare_local("only", raw).unwrap();
    manager.commit_local("only", raw, &cleaned).unwrap();
    let id = manager.active_id().to_string();
    fs::write(&paths.profile_yaml, &cleaned.yaml).unwrap();
    let last_good = paths.run.join("last-good-subscription.yaml");
    fs::write(&last_good, b"stale-last-good").unwrap();

    let outcome = manager.delete(&id).unwrap();

    assert_eq!(outcome.as_deref(), Some(""));
    assert!(!paths.profile_yaml.exists());
    assert!(
        !last_good.exists(),
        "the last-good backup must be removed with the last active subscription"
    );
    assert!(!paths.profile_json.exists());
    let snapshot = manager.snapshot();
    assert!(snapshot.entries.is_empty());
    assert!(!snapshot.has_profile);
    let restarted = SubscriptionManager::new(&paths);
    assert!(restarted.snapshot().entries.is_empty());
    assert!(!restarted.snapshot().has_profile);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn local_id_is_content_based_and_legacy_entries_migrate_without_duplicates() {
    let root = temp_home("local-id-rename");
    let paths = RuntimePaths::new(&root);
    let mut manager = SubscriptionManager::new(&paths);
    let raw_a = "proxies:\n  - { name: alpha, type: trojan, server: a.example.test, port: 443, password: p }\n";
    let cleaned_a = manager.prepare_local("first.yaml", raw_a).unwrap();
    manager
        .commit_local("first.yaml", raw_a, &cleaned_a)
        .unwrap();
    let first_id = manager.active_id().to_string();
    assert!(saved_path(&paths.home, &first_id).is_file());

    manager
        .commit_local("renamed.yaml", raw_a, &cleaned_a)
        .unwrap();
    let snapshot = manager.snapshot();
    assert_eq!(snapshot.entries.len(), 1, "rename must not duplicate");
    assert_eq!(snapshot.entries[0].name, "renamed.yaml");
    assert_eq!(
        snapshot.entries[0].id, first_id,
        "same content must keep the content-derived id"
    );
    assert_eq!(saved_profile_ids(&paths.home).len(), 1);

    let raw_b = "proxies:\n  - { name: beta, type: trojan, server: b.example.test, port: 443, password: p }\n";
    let cleaned_b = manager.prepare_local("renamed.yaml", raw_b).unwrap();
    manager
        .commit_local("renamed.yaml", raw_b, &cleaned_b)
        .unwrap();
    let snapshot = manager.snapshot();
    assert_eq!(
        snapshot.entries.len(),
        1,
        "same-name update must replace in place"
    );
    let updated_id = snapshot.entries[0].id.clone();
    assert_ne!(updated_id, first_id);
    assert!(
        !saved_path(&paths.home, &first_id).exists(),
        "old saved profile must be cleaned"
    );
    assert!(saved_path(&paths.home, &updated_id).is_file());
    assert_eq!(saved_profile_ids(&paths.home).len(), 1);

    let legacy_root = temp_home("local-id-legacy");
    let legacy_paths = RuntimePaths::new(&legacy_root);
    let mut legacy_owner = SubscriptionManager::new(&legacy_paths);
    let legacy_cleaned = legacy_owner.prepare_local("legacy.yaml", raw_a).unwrap();
    let mut hasher = Sha256::new();
    hasher.update(b"legacy.yaml");
    hasher.update(b"\0");
    hasher.update(raw_a.as_bytes());
    let legacy_digest = hasher.finalize();
    let legacy_id = format!(
        "local-{}",
        legacy_digest
            .iter()
            .take(5)
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    );
    write_saved(&legacy_paths.home, &legacy_id, &legacy_cleaned.yaml).unwrap();
    let legacy_store = SubscriptionStore {
        version: 1,
        active_id: legacy_id.clone(),
        entries: vec![StoredSubscription {
            id: legacy_id.clone(),
            name: "legacy.yaml".to_string(),
            ..StoredSubscription::default()
        }],
    };
    save_store(&legacy_paths.home, &legacy_store).unwrap();
    let mut legacy_manager = SubscriptionManager::new(&legacy_paths);
    let migrated_cleaned = legacy_manager.prepare_local("renamed.yaml", raw_a).unwrap();
    legacy_manager
        .commit_local("renamed.yaml", raw_a, &migrated_cleaned)
        .unwrap();
    let migrated = legacy_manager.snapshot();
    assert_eq!(
        migrated.entries.len(),
        1,
        "legacy entry must migrate in place"
    );
    let migrated_id = migrated.entries[0].id.clone();
    assert_ne!(migrated_id, legacy_id);
    assert_eq!(migrated.entries[0].name, "renamed.yaml");
    assert!(
        !saved_path(&legacy_paths.home, &legacy_id).exists(),
        "legacy saved profile must be cleaned"
    );
    assert!(saved_path(&legacy_paths.home, &migrated_id).is_file());
    assert_eq!(saved_profile_ids(&legacy_paths.home).len(), 1);
    assert_eq!(migrated.active_id, migrated_id);
    let _ = fs::remove_dir_all(&legacy_root);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn stale_job_tokens_are_discarded_and_never_overwrite_local_import() {
    let root = std::env::temp_dir().join(format!(
        "weir-sub-token-gate-{}-{}",
        std::process::id(),
        now_unix()
    ));
    let paths = RuntimePaths::new(&root);
    paths.ensure_dirs().unwrap();
    let mut manager = SubscriptionManager::new(&paths);
    let stale_job = PendingJob {
        id: "stale".into(),
        url: "https://sub.example.test/stale".into(),
        name_hint: "stale".into(),
        auto_update: true,
        kind: JobKind::Refresh,
        token: 1,
    };
    let fetched = || {
        FetchedSubscription {
        cleaned: clean_subscription(
            "proxies:\n  - { name: ok, type: trojan, server: a.example.test, port: 443, password: p }\n",
        )
        .unwrap(),
        usage: SubscriptionUsage::default(),
    }
    };
    manager.pending = Some(PendingJob {
        token: 2,
        ..stale_job.clone()
    });
    manager
        .tx
        .send(JobOutcome {
            job: stale_job.clone(),
            result: Ok(fetched()),
        })
        .unwrap();
    assert!(
        manager.poll().is_none(),
        "an outcome from an older job token must be discarded"
    );
    let current_job = manager.pending.clone().unwrap();
    manager
        .tx
        .send(JobOutcome {
            job: current_job,
            result: Ok(fetched()),
        })
        .unwrap();
    assert!(
        manager.poll().is_some(),
        "the matching current job token must still be accepted"
    );

    manager.pending = Some(PendingJob {
        token: 3,
        ..stale_job.clone()
    });
    manager
        .tx
        .send(JobOutcome {
            job: PendingJob {
                token: 3,
                ..stale_job
            },
            result: Ok(fetched()),
        })
        .unwrap();
    let raw = "proxies:\n  - { name: local, type: trojan, server: b.example.test, port: 443, password: p }\n";
    let cleaned = manager.prepare_local("local", raw).unwrap();
    assert!(
        manager.poll().is_none(),
        "local import must invalidate any in-flight refresh outcome"
    );
    manager.commit_local("local", raw, &cleaned).unwrap();
    assert_eq!(manager.snapshot().entries.len(), 1);
    assert_eq!(manager.snapshot().entries[0].id, local_id(&cleaned.yaml));
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn refresh_commit_never_resurrects_a_deleted_subscription() {
    let root = std::env::temp_dir().join(format!(
        "weir-sub-no-resurrect-{}-{}",
        std::process::id(),
        now_unix()
    ));
    let paths = RuntimePaths::new(&root);
    paths.ensure_dirs().unwrap();
    let mut manager = SubscriptionManager::new(&paths);
    let stale = PendingJob {
        id: "deleted-id".into(),
        url: "https://sub.example.test/deleted".into(),
        name_hint: "deleted".into(),
        auto_update: true,
        kind: JobKind::Refresh,
        token: 9,
    };
    let fetched = FetchedSubscription {
        cleaned: clean_subscription(
            "proxies:\n  - { name: ok, type: trojan, server: a.example.test, port: 443, password: p }\n",
        )
        .unwrap(),
        usage: SubscriptionUsage::default(),
    };
    let error = manager
        .commit_success(&stale, fetched)
        .expect_err("refresh/auto-refresh results must not create a deleted entry");
    assert!(
        error.contains("deleted") || error.contains("已删除"),
        "{error}"
    );
    assert!(manager.snapshot().entries.is_empty());
    assert!(!saved_path(&paths.home, "deleted-id").exists());
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn delete_prepare_is_non_mutating_until_commit() {
    let root = std::env::temp_dir().join(format!(
        "weir-sub-delete-tx-{}-{}",
        std::process::id(),
        now_unix()
    ));
    let paths = RuntimePaths::new(&root);
    paths.ensure_dirs().unwrap();
    let mut manager = SubscriptionManager::new(&paths);
    let raw_a =
        "proxies:\n  - { name: a, type: trojan, server: a.example.test, port: 443, password: p }\n";
    let cleaned_a = manager.prepare_local("A", raw_a).unwrap();
    manager.commit_local("A", raw_a, &cleaned_a).unwrap();
    let id_a = manager.active_id().to_string();
    let raw_b =
        "proxies:\n  - { name: b, type: trojan, server: b.example.test, port: 443, password: p }\n";
    let cleaned_b = manager.prepare_local("B", raw_b).unwrap();
    manager.commit_local("B", raw_b, &cleaned_b).unwrap();
    manager.commit_select(&id_a).unwrap();

    let plan = manager
        .plan_delete(&id_a)
        .expect("active delete must prepare a plan");
    assert_eq!(
        manager.snapshot().entries.len(),
        2,
        "planning must not mutate the store before fallback/TUN safety checks"
    );
    assert!(saved_path(&paths.home, &id_a).is_file());
    assert_eq!(manager.active_id(), id_a);

    let outcome = manager.commit_delete(plan).unwrap();
    assert!(
        outcome
            .as_deref()
            .is_some_and(|yaml| yaml.contains("name: b")),
        "commit must return the fallback YAML"
    );
    assert!(
        manager
            .snapshot()
            .entries
            .iter()
            .all(|entry| entry.id != id_a)
    );
    assert!(!saved_path(&paths.home, &id_a).exists());
    assert!(!manager.active_id().is_empty());
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn manager_persists_entries_and_restores_last_good() {
    let root = std::env::temp_dir().join(format!(
        "weir-sub-store-test-{}-{}",
        std::process::id(),
        now_unix()
    ));
    let paths = RuntimePaths::new(&root);
    paths.ensure_dirs().unwrap();
    let mut manager = SubscriptionManager::new(&paths);
    let job = PendingJob {
        id: "abc123".into(),
        url: "https://sub.example.test/api?token=secret".into(),
        name_hint: "demo".into(),
        auto_update: true,
        kind: JobKind::Add,
        token: 0,
    };
    let cleaned = clean_subscription(
        "proxies:\n  - { name: ok, type: trojan, server: a.test, port: 443, password: p }\n",
    )
    .unwrap();
    manager
        .commit_success(
            &job,
            FetchedSubscription {
                cleaned,
                usage: SubscriptionUsage {
                    upload: 5,
                    download: 7,
                    total: 100,
                    expire: 2000000000,
                },
            },
        )
        .unwrap();
    assert!(saved_path(&paths.home, "abc123").is_file());
    let snapshot = manager.snapshot();
    assert_eq!(snapshot.entries.len(), 1);
    assert!(snapshot.entries[0].host.contains("sub.example.test"));
    assert!(!serde_json::to_string(&snapshot).unwrap().contains("secret"));
    manager.record_failure(
        Some(&job),
        "fetch failed; the last-good profile was kept".to_string(),
    );
    assert!(saved_path(&paths.home, "abc123").is_file());
    assert!(manager.snapshot().last_notice_error);
    assert_eq!(
        manager.last_good_for_active().unwrap().0,
        "abc123",
        "failed refresh keeps the verified last-good YAML"
    );
    assert_eq!(manager.active_usage().unwrap().total, 100);
    let restored = SubscriptionManager::new(&paths);
    assert_eq!(restored.last_good_for_active().unwrap().0, "abc123");
    assert_eq!(restored.active_usage().unwrap().total, 100);
    assert!(
        restored.snapshot().entries[0]
            .last_error
            .contains("last-good")
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn strips_dangerous_top_level_keys_and_sanitizes_providers() {
    let raw = r#"
dns:
  enable: true
  nameserver: ["6.6.6.6"]
hosts:
  "bank.example": "203.0.113.9"
tunnels: []
geox-url:
  geoip: "http://127.0.0.1/geoip.dat"
proxies:
  - { name: "Tokyo-1", type: trojan, server: jp.example.test, port: 443, password: pass }
proxy-groups:
  - name: "PROXY"
    type: select
    proxies: ["Tokyo-1"]
rule-providers:
  good:
    type: http
    url: https://rules.example.test/set.yaml
    path: "../../escape.yaml"
  bad-scheme:
    type: file
    url: https://rules.example.test/x
  bad-host:
    type: http
    url: http://127.0.0.1/r.yaml
proxy-providers:
  good-proxy:
    type: http
    url: https://providers.example.test/a.yaml
    path: "../../p.yaml"
  local:
    type: http
    url: http://10.0.0.1/x.yaml
rules:
  - "MATCH,PROXY"
"#;
    let cleaned = clean_subscription(raw).expect("sanitized subscription");
    assert!(!cleaned.warnings.is_empty());
    let doc: YamlValue = serde_yaml::from_str(&cleaned.yaml).unwrap();
    let root = doc.as_mapping().unwrap();
    for key in ["dns", "hosts", "tunnels", "geox-url"] {
        assert!(root.get(yaml_key(key)).is_none(), "{key} must be stripped");
    }
    let rule_providers = root
        .get(yaml_key("rule-providers"))
        .and_then(YamlValue::as_mapping)
        .unwrap();
    assert!(rule_providers.contains_key(yaml_key("good")));
    assert!(
        rule_providers
            .get(yaml_key("good"))
            .and_then(YamlValue::as_mapping)
            .unwrap()
            .get(yaml_key("path"))
            .is_none()
    );
    assert!(!rule_providers.contains_key(yaml_key("bad-scheme")));
    assert!(!rule_providers.contains_key(yaml_key("bad-host")));
    let proxy_providers = root
        .get(yaml_key("proxy-providers"))
        .and_then(YamlValue::as_mapping)
        .unwrap();
    assert!(proxy_providers.contains_key(yaml_key("good-proxy")));
    assert!(
        proxy_providers
            .get(yaml_key("good-proxy"))
            .and_then(YamlValue::as_mapping)
            .unwrap()
            .get(yaml_key("path"))
            .is_none()
    );
    assert!(!proxy_providers.contains_key(yaml_key("local")));
}

#[test]
fn accepts_yaml_anchors_and_rejects_unknown_alias_and_deep_flow_nesting() {
    let anchored = r#"
proxies: &nodes
  - { name: "ok", type: trojan, server: a.test, port: 443, password: p }
"#;
    let cleaned = clean_subscription(anchored).expect("anchored sequence must clean");
    assert_eq!(cleaned.total_proxies, 1);
    let aliased = r#"
proxies:
  - *nodes
"#;
    assert!(clean_subscription(aliased).is_err());
    let deep = format!("proxies: {}x{}", "[".repeat(40), "]".repeat(40));
    assert!(clean_subscription(&deep).is_err());
    let ampersand_inside_scalar = r#"
proxies:
  - { name: "a&b", type: trojan, server: a.test, port: 443, password: p&q }
"#;
    assert!(clean_subscription(ampersand_inside_scalar).is_ok());
}

#[test]
fn subscription_ids_reject_path_traversal() {
    let root = std::env::temp_dir().join(format!(
        "weir-sub-id-test-{}-{}",
        std::process::id(),
        now_unix()
    ));
    let paths = RuntimePaths::new(&root);
    fs::create_dir_all(subscription_dir(&paths.home)).unwrap();
    fs::write(
        store_path(&paths.home),
        r#"{"version":1,"active_id":"../evil","entries":[{"id":"../evil","name":"x","url":"https://sub.example.test/x"}]}"#,
    )
    .unwrap();
    let manager = SubscriptionManager::new(&paths);
    assert!(manager.snapshot().entries.is_empty());
    let path = saved_path(&paths.home, "../evil");
    assert_eq!(path.parent(), Some(subscription_dir(&paths.home).as_path()));
    assert!(!path.to_string_lossy().contains("evil"));
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn provider_urls_reject_loopback_and_private_hosts() {
    assert!(!provider_url_is_safe("http://127.0.0.1/r.yaml"));
    assert!(!provider_url_is_safe("http://10.0.0.1/r.yaml"));
    assert!(!provider_url_is_safe("http://169.254.169.254/latest"));
    assert!(!provider_url_is_safe("http://localhost/r.yaml"));
    assert!(provider_url_is_safe("https://rules.example.test/set.yaml"));
}

#[test]
fn url_host_normalizes_case_trailing_dots_and_ports() {
    assert_eq!(
        url_host("https://User:Pass@Sub.Example.Test.:8443/api?token=secret"),
        "sub.example.test"
    );
    assert_eq!(url_host("http://localhost.:8080/"), "localhost");
    assert_eq!(url_host("http://foo.local./"), "foo.local");
    assert_eq!(url_host("http://[2001:DB8::1]:8080/x"), "[2001:db8::1]");
    assert_eq!(url_host("http://[2606:4700::1]junk/x"), "");
    assert_eq!(url_host("http://[2606:4700::1]:bad/x"), "");
    assert_eq!(url_host("http://2606:4700::1/x"), "");
    assert_eq!(url_host("http://bad..example.test/x"), "");
    assert_eq!(url_host("http://example.test:bad/x"), "");
}

#[test]
fn validate_rejects_ssrf_hosts_and_accepts_public_hosts() {
    for bad in [
        "http://localhost.:8080/",
        "http://foo.local./",
        "http://127.1/",
        "http://0x7f000001/",
        "http://2130706433/",
        "http://0177.0.0.1/",
        "http://0.1.2.3/",
        "http://198.18.0.1/",
        "http://192.0.0.1/",
        "http://240.0.0.1/",
        "http://[::ffff:127.0.0.1]/",
        "http://[fec0::1]/",
        "http://bad..example.test/sub",
        "http://.example.test/sub",
        "http://exa\u{0001}mple.test/sub",
        "http://example.test\\@127.0.0.1/sub",
    ] {
        assert!(
            validate_subscription_url(bad).is_err(),
            "must reject {bad:?}"
        );
        assert!(!provider_url_is_safe(bad), "provider must reject {bad:?}");
    }
    for good in [
        "https://1.1.1.1/sub",
        "https://example.com/sub",
        "https://example.com./sub",
        "https://[2606:4700:4700::1111]/sub",
        "https://sub.example.test/api?token=secret",
    ] {
        assert!(
            validate_subscription_url(good).is_ok(),
            "must accept {good:?}"
        );
        assert!(provider_url_is_safe(good), "provider must accept {good:?}");
    }
}

#[test]
fn provider_sections_reject_ssrf_urls_for_rule_and_proxy_providers() {
    let bad_urls = [
        "http://localhost.:8080/r.yaml",
        "http://foo.local./r.yaml",
        "http://127.1/r.yaml",
        "http://0x7f000001/r.yaml",
        "http://2130706433/r.yaml",
        "http://0177.0.0.1/r.yaml",
        "http://0.1.2.3/r.yaml",
        "http://198.18.0.1/r.yaml",
        "http://192.0.0.1/r.yaml",
        "http://240.0.0.1/r.yaml",
        "http://[::ffff:127.0.0.1]/r.yaml",
        "http://[fec0::1]/r.yaml",
        "http://bad..example.test/r.yaml",
    ];
    let mut raw = String::from(
        "proxies:\n  - { name: \"ok\", type: trojan, server: a.example.test, port: 443, password: p }\n",
    );
    raw.push_str("rule-providers:\n");
    for (ix, url) in bad_urls.iter().enumerate() {
        raw.push_str(&format!(
            "  bad-rule-{ix}:\n    type: http\n    behavior: domain\n    url: \"{url}\"\n"
        ));
    }
    raw.push_str("  good-rule:\n    type: http\n    behavior: domain\n    url: \"https://rules.example.test/set.yaml\"\n");
    raw.push_str("proxy-providers:\n");
    for (ix, url) in bad_urls.iter().enumerate() {
        raw.push_str(&format!(
            "  bad-proxy-{ix}:\n    type: http\n    url: \"{url}\"\n"
        ));
    }
    raw.push_str(
        "  good-proxy:\n    type: http\n    url: \"https://providers.example.test/a.yaml\"\n",
    );
    let cleaned = clean_subscription(&raw).expect("sanitized subscription");
    assert!(
        cleaned
            .warnings
            .iter()
            .any(|warning| warning.contains("rule-providers"))
    );
    assert!(
        cleaned
            .warnings
            .iter()
            .any(|warning| warning.contains("proxy-providers"))
    );
    let doc: YamlValue = serde_yaml::from_str(&cleaned.yaml).unwrap();
    let root = doc.as_mapping().unwrap();
    for key in ["rule-providers", "proxy-providers"] {
        let providers = root
            .get(yaml_key(key))
            .and_then(YamlValue::as_mapping)
            .expect("provider section");
        assert_eq!(
            providers.len(),
            1,
            "{key} must keep only the public provider"
        );
    }
}

#[test]
fn store_and_saved_profile_writes_leave_no_temp_files() {
    let root = std::env::temp_dir().join(format!(
        "weir-sub-acl-test-{}-{}",
        std::process::id(),
        now_unix()
    ));
    let paths = RuntimePaths::new(&root);
    paths.ensure_dirs().unwrap();
    let mut manager = SubscriptionManager::new(&paths);
    let job = PendingJob {
        id: "acl123".into(),
        url: "https://sub.example.test/api?token=secret".into(),
        name_hint: "acl".into(),
        auto_update: true,
        kind: JobKind::Add,
        token: 0,
    };
    let cleaned = clean_subscription(
        "proxies:\n  - { name: ok, type: trojan, server: a.example.test, port: 443, password: p }\n",
    )
    .unwrap();
    manager
        .commit_success(
            &job,
            FetchedSubscription {
                cleaned,
                usage: SubscriptionUsage::default(),
            },
        )
        .unwrap();
    let saved = saved_path(&paths.home, "acl123");
    assert!(saved.is_file());
    assert!(!saved.with_extension("yaml.tmp").exists());
    let store = store_path(&paths.home);
    assert!(store.is_file());
    assert!(!store.with_extension("json.tmp").exists());
    let parsed: serde_json::Value = serde_json::from_slice(&fs::read(&store).unwrap()).unwrap();
    assert_eq!(parsed["version"], 1);
    manager.record_failure(Some(&job), "retry".into());
    assert!(store.is_file());
    assert!(!store.with_extension("json.tmp").exists());
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn corrupt_store_recovers_saved_profile_and_backs_up_original() {
    let root = std::env::temp_dir().join(format!(
        "weir-sub-recover-test-{}-{}",
        std::process::id(),
        now_unix()
    ));
    let paths = RuntimePaths::new(&root);
    paths.ensure_dirs().unwrap();
    fs::create_dir_all(subscription_dir(&paths.home)).unwrap();
    let yaml = "proxies:\n  - { name: ok, type: trojan, server: a.example.test, port: 443, password: p }\n";
    fs::write(saved_path(&paths.home, "acl123"), yaml).unwrap();
    fs::write(&paths.profile_yaml, yaml).unwrap();
    fs::write(store_path(&paths.home), b"{truncated").unwrap();
    let manager = SubscriptionManager::new(&paths);
    let snapshot = manager.snapshot();
    assert_eq!(snapshot.entries.len(), 1);
    assert_eq!(snapshot.entries[0].id, "acl123");
    assert!(snapshot.entries[0].active && snapshot.entries[0].has_saved);
    assert_eq!(snapshot.entries[0].total_nodes, 1);
    assert_eq!(manager.active_id(), "acl123");
    assert!(snapshot.has_profile);
    assert_eq!(
        fs::read(root.join("subscriptions.json.corrupt")).unwrap(),
        b"{truncated"
    );
    let repaired: SubscriptionStore =
        serde_json::from_slice(&fs::read(store_path(&paths.home)).unwrap()).unwrap();
    assert_eq!(repaired.active_id, "acl123");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn missing_store_and_mismatched_active_id_recover_from_profile_state() {
    let root = std::env::temp_dir().join(format!(
        "weir-sub-active-repair-{}-{}",
        std::process::id(),
        now_unix()
    ));
    let paths = RuntimePaths::new(&root);
    paths.ensure_dirs().unwrap();
    fs::create_dir_all(subscription_dir(&paths.home)).unwrap();
    let yaml_a =
        "proxies:\n  - { name: A, type: trojan, server: a.example.test, port: 443, password: p }\n";
    let yaml_b =
        "proxies:\n  - { name: B, type: trojan, server: b.example.test, port: 443, password: p }\n";
    fs::write(saved_path(&paths.home, "sub_a"), yaml_a).unwrap();
    fs::write(saved_path(&paths.home, "sub_b"), yaml_b).unwrap();
    fs::write(
        store_path(&paths.home),
        r#"{"version":1,"active_id":"missing","entries":[{"id":"sub_a","name":"A","url":"https://sub.example.test/a"},{"id":"sub_b","name":"B","url":"https://sub.example.test/b"}]}"#,
    )
    .unwrap();
    fs::write(&paths.profile_yaml, yaml_b).unwrap();
    let manager = SubscriptionManager::new(&paths);
    assert_eq!(manager.active_id(), "sub_b");
    assert_eq!(manager.snapshot().entries.len(), 2);

    let root2 = std::env::temp_dir().join(format!(
        "weir-sub-profile-only-{}-{}",
        std::process::id(),
        now_unix()
    ));
    let paths2 = RuntimePaths::new(&root2);
    paths2.ensure_dirs().unwrap();
    fs::write(&paths2.profile_yaml, yaml_a).unwrap();
    let manager2 = SubscriptionManager::new(&paths2);
    let snapshot = manager2.snapshot();
    assert_eq!(snapshot.entries.len(), 1);
    assert_eq!(snapshot.entries[0].id, RECOVERED_PROFILE_ID);
    assert!(snapshot.entries[0].active && snapshot.entries[0].has_saved);
    assert_eq!(manager2.active_id(), RECOVERED_PROFILE_ID);
    assert_eq!(
        fs::read(saved_path(&paths2.home, RECOVERED_PROFILE_ID)).unwrap(),
        yaml_a.as_bytes()
    );
    let _ = fs::remove_dir_all(&root);
    let _ = fs::remove_dir_all(&root2);
}

#[test]
fn info_rows_sink_below_real_nodes_and_never_become_default() {
    let raw = r#"
proxies:
  - { name: "官网：任意.快车.com", type: ss, server: info.example.test, port: 443, cipher: aes-128-gcm, password: pass }
  - { name: "香港 01", type: ss, server: hk.example.test, port: 443, cipher: aes-128-gcm, password: pass }
  - { name: "永久流量:20.0G", type: ss, server: info.example.test, port: 443, cipher: aes-128-gcm, password: pass }
  - { name: "马来西亚·AWS", type: ss, server: my.example.test, port: 443, cipher: aes-128-gcm, password: pass }
  - { name: "剩余流量：120GB", type: ss, server: info.example.test, port: 443, cipher: aes-128-gcm, password: pass }
  - { name: "印度·电信", type: ss, server: in.example.test, port: 443, cipher: aes-128-gcm, password: pass }
  - { name: "距离下次重置还有 12 天", type: ss, server: info.example.test, port: 443, cipher: aes-128-gcm, password: pass }
proxy-groups:
  - name: "PROXY"
    type: select
    now: "官网：任意.快车.com"
    proxies: ["官网：任意.快车.com", "香港 01", "永久流量:20.0G", "马来西亚·AWS", "剩余流量：120GB", "印度·电信", "距离下次重置还有 12 天", "DIRECT"]
rules:
  - "MATCH,PROXY"
"#;
    let cleaned = clean_subscription(raw).unwrap();
    assert_eq!(cleaned.total_proxies, 7);
    let doc: YamlValue = serde_yaml::from_str(&cleaned.yaml).unwrap();
    let root = doc.as_mapping().unwrap();
    let proxy_names: Vec<&str> = root
        .get(yaml_key("proxies"))
        .and_then(YamlValue::as_sequence)
        .unwrap()
        .iter()
        .filter_map(|proxy| proxy.as_mapping().and_then(|map| map_str(map, "name")))
        .collect();
    assert_eq!(&proxy_names[..3], &["香港 01", "马来西亚·AWS", "印度·电信"]);
    let group = root
        .get(yaml_key("proxy-groups"))
        .and_then(YamlValue::as_sequence)
        .unwrap()[0]
        .as_mapping()
        .unwrap();
    let members: Vec<&str> = group
        .get(yaml_key("proxies"))
        .and_then(YamlValue::as_sequence)
        .unwrap()
        .iter()
        .filter_map(YamlValue::as_str)
        .collect();
    assert_eq!(members[0], "香港 01");
    assert!(members[..4].contains(&"DIRECT"));
    assert_eq!(
        &members[4..],
        &[
            "官网：任意.快车.com",
            "永久流量:20.0G",
            "剩余流量：120GB",
            "距离下次重置还有 12 天",
        ]
    );
    assert_eq!(
        group.get(yaml_key("now")).and_then(YamlValue::as_str),
        Some("香港 01"),
        "a persisted info-row selection falls back to the first real node"
    );
}

#[test]
fn normalize_provider_relative_path_accepts_safe_relative_paths_only() {
    assert_eq!(
        normalize_provider_relative_path("./ruleset/foo.yaml").as_deref(),
        Some("ruleset/foo.yaml")
    );
    assert_eq!(
        normalize_provider_relative_path("ruleset/foo.yaml").as_deref(),
        Some("ruleset/foo.yaml")
    );
    assert_eq!(
        normalize_provider_relative_path("ruleset//nested/./bar.yml").as_deref(),
        Some("ruleset/nested/bar.yml")
    );
    for bad in [
        "",
        "   ",
        "/etc/passwd",
        "//server/share/x.yaml",
        "C:/ruleset/foo.yaml",
        "C:\\ruleset\\foo.yaml",
        "ruleset\\foo.yaml",
        "../escape.yaml",
        "ruleset/../../escape.yaml",
        "ruleset/./../escape.yaml",
        "ruleset/foo.yaml:stream",
        "ruleset/foo\x00.yaml",
        "ruleset/foo\n.yaml",
        "ruleset/.hidden.yaml",
        "ruleset/foo.yaml.",
        "ruleset/foo bar.yaml",
        "ruleset\\..\\escape.yaml",
    ] {
        assert!(
            normalize_provider_relative_path(bad).is_none(),
            "must reject provider path {bad:?}"
        );
    }
    let too_long = format!("ruleset/{}.yaml", "a".repeat(200));
    assert!(normalize_provider_relative_path(&too_long).is_none());
}
