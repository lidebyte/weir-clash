#[cfg(test)]
use super::*;

#[test]
fn hot_reload_mode_patch_failure_is_logged_redacted_and_retried_by_next_sync() {
    use std::sync::{Arc, Mutex};

    let root = unique_test_dir("hotreload-mode-patch");
    let paths = RuntimePaths::new(&root);
    paths.ensure_dirs().unwrap();
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind mode patch API");
    listener
        .set_nonblocking(true)
        .expect("nonblocking mode patch API");
    let port = listener.local_addr().expect("mode patch API addr").port();
    let cfg = fake_cfg(port);
    let sensitive_marker = cfg.secret.clone();
    let server_marker = sensitive_marker.clone();
    let recorded = Arc::new(Mutex::new(Vec::<Value>::new()));
    let recorded_server = Arc::clone(&recorded);
    let server = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut requests = 0usize;
        let mut patches = 0usize;
        while requests < 4 && Instant::now() < deadline {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let Some((method, path, body)) =
                        read_test_request_method_path_body(&mut stream)
                    else {
                        continue;
                    };
                    requests += 1;
                    if method.eq_ignore_ascii_case("PUT") && path.starts_with("/configs") {
                        let _ = write_test_response(&mut stream, "204 No Content", None, "");
                    } else if method.eq_ignore_ascii_case("PATCH") && path.starts_with("/configs") {
                        if let Ok(value) = serde_json::from_slice::<Value>(&body) {
                            recorded_server.lock().unwrap().push(value);
                        }
                        patches += 1;
                        if patches == 1 {
                            let body = json!({
                                "message": format!(
                                    "mode patch failed for {server_marker} https://sub.example.test/p?key=leak123 C:\\Users\\alice\\Desktop\\weir\\ai.log"
                                )
                            })
                            .to_string();
                            let _ = write_test_response(
                                &mut stream,
                                "500 Internal Server Error",
                                Some("application/json"),
                                &body,
                            );
                        } else {
                            let _ = write_test_response(&mut stream, "204 No Content", None, "");
                        }
                    } else {
                        let _ = write_test_response(&mut stream, "404 Not Found", None, "");
                    }
                }
                Err(err) if err.kind() == ErrorKind::WouldBlock => {
                    if Instant::now() >= deadline {
                        break;
                    }
                    std::thread::sleep(LISTENER_POLL_INTERVAL);
                }
                Err(_) => break,
            }
        }
    });

    let first = commit_composed_named(
        &paths,
        r#"{"mixed-port":53670,"mode":"rule"}"#,
        &cfg,
        "override.json",
    );
    assert!(first.issue.is_none(), "{:?}", first.issue);
    assert!(first.hot_reloaded);
    let warning = first
        .config_warning
        .expect("mode patch failure must surface a config warning");
    let log = fs::read_to_string(&paths.supervisor_log).expect("supervisor log written");
    for (idx, forbidden) in [
        sensitive_marker.as_str(),
        "sub.example.test",
        "leak123",
        "alice",
        "C:\\Users",
    ]
    .into_iter()
    .enumerate()
    {
        assert!(
            !warning.contains(forbidden),
            "warning fixture #{idx} was not redacted"
        );
        assert!(
            !log.contains(forbidden),
            "log fixture #{idx} was not redacted"
        );
    }
    assert!(
        warning.contains("mode sync failed") || warning.contains("PATCH /configs"),
        "warning must identify the mode sync failure"
    );
    assert!(
        log.contains("mode sync failed") || log.contains("PATCH /configs"),
        "supervisor log must record the mode sync failure"
    );

    let second = commit_composed_named(
        &paths,
        r#"{"mixed-port":53670,"mode":"rule"}"#,
        &cfg,
        "override.json",
    );
    assert!(second.issue.is_none(), "{:?}", second.issue);
    assert!(second.hot_reloaded);
    assert!(
        second.config_warning.is_none(),
        "the next config sync must retry and clear the mode warning"
    );
    server.join().expect("mode patch API thread");
    let bodies = recorded.lock().unwrap();
    assert_eq!(bodies.len(), 2);
    assert_eq!(bodies[0], json!({"mode": "rule"}));
    assert_eq!(bodies[1], json!({"mode": "rule"}));
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn hot_reload_port_conflict_issue_blames_profile_and_restores_previous_bytes() {
    let root = unique_test_dir("hotreload-port");
    let paths = RuntimePaths::new(&root);
    paths.ensure_dirs().unwrap();
    fs::write(&paths.profile_yaml, "proxies: []\n").unwrap();
    fs::write(&paths.effective_config, b"previous-effective-config-bytes").unwrap();
    fs::write(&paths.last_good_config, b"previous-last-good-bytes").unwrap();
    let body =
        json!({"message": "listen tcp 0.0.0.0:53: bind: address already in use"}).to_string();
    let (port, server) = spawn_fake_api("400 Bad Request", body);
    let cfg = fake_cfg(port);
    let result = commit_composed_named(&paths, r#"{"mixed-port":53670}"#, &cfg, "override.json");
    server.join().expect("fake API thread");
    let issue = result.issue.expect("hot reload rejection issue");
    assert!(!result.hot_reloaded);
    assert_eq!(issue.file, "profile.yaml");
    assert_ne!(issue.file, "override.json");
    assert!(
        issue
            .summary
            .contains(weir_text!("端口已被占用", "port is already in use")),
        "{}",
        issue.summary
    );
    assert!(
        issue.summary.contains("address already in use"),
        "{}",
        issue.summary
    );
    assert!(issue.detail.contains("HTTP 400"), "{}", issue.detail);
    assert!(
        issue.detail.contains("address already in use"),
        "{}",
        issue.detail
    );
    assert!(issue.detail.chars().count() <= 900);
    assert_eq!(
        fs::read(&paths.effective_config).unwrap(),
        b"previous-effective-config-bytes"
    );
    assert_eq!(
        fs::read(&paths.last_good_config).unwrap(),
        b"previous-last-good-bytes"
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn hot_reload_without_profile_blames_config_json_not_override_json() {
    let root = unique_test_dir("hotreload-noprofile");
    let paths = RuntimePaths::new(&root);
    paths.ensure_dirs().unwrap();
    fs::write(&paths.effective_config, b"previous-bytes").unwrap();
    let body = json!({"message": "invalid mode"}).to_string();
    let (port, server) = spawn_fake_api("400 Bad Request", body);
    let cfg = fake_cfg(port);
    let result = commit_composed_named(&paths, r#"{"mixed-port":53670}"#, &cfg, "override.json");
    server.join().expect("fake API thread");
    let issue = result.issue.expect("hot reload rejection issue");
    assert_eq!(issue.file, "config.json");
    assert_ne!(issue.file, "override.json");
    assert!(
        issue.summary.contains(weir_text!(
            "配置或字段无效",
            "invalid config or field rejected"
        )),
        "{}",
        issue.summary
    );
    assert!(issue.summary.contains("invalid mode"), "{}", issue.summary);
    assert_eq!(
        fs::read(&paths.effective_config).unwrap(),
        b"previous-bytes"
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn hot_reload_provider_failure_is_sanitized_bounded_and_keeps_previous_config() {
    let root = unique_test_dir("hotreload-provider");
    let paths = RuntimePaths::new(&root);
    paths.ensure_dirs().unwrap();
    fs::write(&paths.profile_yaml, "proxies: []\n").unwrap();
    fs::write(&paths.effective_config, b"previous-effective-bytes").unwrap();
    fs::write(&paths.last_good_config, b"previous-last-good-bytes").unwrap();
    let padding = "z".repeat(1200);
    let message = format!(
        "initial rule provider ads error: Get \"https://rules.example.test/ads.yaml?token=supersecrettoken\": dial tcp 127.0.0.1:9: connectex refused; secret=topsecretpassword; C:\\Users\\alice\\Desktop\\weir\\run\\config.json {padding}"
    );
    let body = json!({ "message": message }).to_string();
    let (port, server) = spawn_fake_api("400 Bad Request", body);
    let cfg = fake_cfg(port);
    let result = commit_composed_named(&paths, r#"{"mixed-port":53670}"#, &cfg, "override.json");
    server.join().expect("fake API thread");
    let issue = result.issue.expect("hot reload rejection issue");
    assert_eq!(issue.file, "profile.yaml");
    assert_ne!(issue.file, "override.json");
    assert!(
        issue
            .summary
            .contains(weir_text!("提供者下载失败", "provider download failed")),
        "issue summary must identify a provider download failure"
    );
    assert!(issue.detail.chars().count() <= 900);
    assert!(
        issue.detail.contains("HTTP 400"),
        "rejection detail must include HTTP 400"
    );
    let serialized = serde_json::to_string(&issue).unwrap();
    for (idx, leaked) in [
        "supersecrettoken",
        "rules.example.test",
        "topsecretpassword",
        "alice",
        cfg.secret.as_str(),
    ]
    .iter()
    .enumerate()
    {
        assert!(
            !serialized.contains(*leaked),
            "unexpected sensitive token at index {idx}"
        );
    }
    assert!(
        serialized.contains("[redacted-url]"),
        "sanitized issue must include a redacted URL marker"
    );
    assert!(
        serialized.contains("[secret-redacted]"),
        "sanitized issue must include a redacted secret marker"
    );
    assert_eq!(
        fs::read(&paths.effective_config).unwrap(),
        b"previous-effective-bytes"
    );
    assert_eq!(
        fs::read(&paths.last_good_config).unwrap(),
        b"previous-last-good-bytes"
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn hot_reload_failure_classification_and_summary_categories() {
    let timeout_err = "PUT /configs -> timeout after 20s: timeout during response read";
    assert_eq!(
        classify_hot_reload_failure(timeout_err),
        ReloadFailureCategory::Timeout
    );
    let summary = hot_reload_failure_summary(
        classify_hot_reload_failure(timeout_err),
        &hot_reload_snippet(timeout_err),
    );
    assert!(
        summary.contains(weir_text!("重载超时", "reload timed out")),
        "timeout summary must mention reload timeout"
    );

    let connect_err = "PUT /configs -> connect failed: connection refused";
    assert_eq!(
        classify_hot_reload_failure(connect_err),
        ReloadFailureCategory::ApiUnreachable
    );
    let summary = hot_reload_failure_summary(
        classify_hot_reload_failure(connect_err),
        &hot_reload_snippet(connect_err),
    );
    assert!(
        summary.contains(weir_text!(
            "无法连接内核控制 API",
            "cannot reach the core control API"
        )),
        "unreachable summary must mention the core control API"
    );

    let port_err = "PUT /configs -> HTTP 400: listen tcp 0.0.0.0:53: bind: address already in use";
    assert_eq!(
        classify_hot_reload_failure(port_err),
        ReloadFailureCategory::PortInUse
    );

    let provider_err = "PUT /configs -> HTTP 400: initial rule provider ads error: Get \"https://rules.example.test/ads.yaml?token=abc\": dial tcp 127.0.0.1:9: connectex: connection refused";
    assert_eq!(
        classify_hot_reload_failure(provider_err),
        ReloadFailureCategory::ProviderDownload
    );
    let snippet = hot_reload_snippet(provider_err);
    assert!(
        !snippet.contains("rules.example.test"),
        "provider snippet must omit the provider host"
    );
    assert!(
        !snippet.contains("token=abc"),
        "provider snippet must omit URL tokens"
    );
    assert!(
        snippet.contains("connection refused"),
        "provider snippet must retain the connection error"
    );

    let invalid_err = "PUT /configs -> HTTP 400: invalid mode";
    assert_eq!(
        classify_hot_reload_failure(invalid_err),
        ReloadFailureCategory::InvalidConfig
    );

    let generic_err = "PUT /configs -> HTTP 500: internal error";
    assert_eq!(
        classify_hot_reload_failure(generic_err),
        ReloadFailureCategory::HttpStatus(500)
    );
    let summary = hot_reload_failure_summary(
        classify_hot_reload_failure(generic_err),
        &hot_reload_snippet(generic_err),
    );
    assert!(
        summary.contains("HTTP 500"),
        "HTTP 500 summary must include the status"
    );
}

#[test]
fn real_core_composed_fixture_keeps_weir_control_strips_conflicts_and_reloads() {
    if real_core_skip("real_core_composed_fixture_keeps_weir_control_strips_conflicts_and_reloads")
    {
        return;
    }
    let _lock = REAL_CORE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let root = unique_test_dir("realcore-fixture");
    let _root_guard = TempRootGuard { root: root.clone() };
    let exe = copy_mihomo_to_temp(&root);
    let paths = RuntimePaths::new(root.join("runtime"));
    paths.ensure_dirs().expect("runtime dirs");
    fs::write(&paths.override_json, "{\n}\n").expect("default override");
    let cfg = real_core_cfg();
    seed_offline_geosite(&paths);

    let prepared = prepare_profile_text_result(&paths, &exe, DAILY_FIXTURE, &cfg)
        .expect("fixture preflight passes with real mihomo");
    let composed: Value = serde_json::from_str(&prepared.text).expect("composed JSON");
    assert_eq!(composed["mixed-port"], cfg.mixed_port);
    assert_ne!(composed["mixed-port"], 7890);
    assert_eq!(
        composed["external-controller"],
        format!("127.0.0.1:{}", cfg.api_port)
    );
    assert_eq!(composed["secret"], cfg.secret);
    assert_eq!(composed["allow-lan"], false);
    assert_eq!(composed["bind-address"], "127.0.0.1");
    for absent in [
        "port",
        "socks-port",
        "redir-port",
        "tproxy-port",
        "listeners",
    ] {
        assert!(composed.get(absent).is_none(), "{absent} must be absent");
    }
    let dns = composed["dns"].as_object().expect("composed dns");
    assert!(!dns.contains_key("listen"), "dns.listen must be stripped");
    assert_eq!(
        dns["nameserver-policy"]["geosite:cn"],
        json!(["223.5.5.5", "119.29.29.29"])
    );
    assert_eq!(
        dns["nameserver-policy"]["geosite:private"],
        json!(["192.168.1.1"])
    );
    assert_eq!(dns["enhanced-mode"], "fake-ip");
    assert_eq!(composed["sniffer"]["enable"], true);
    assert_eq!(composed["tun"]["enable"], false);
    assert_eq!(
        composed["rule-providers"]["ads"]["path"],
        "ruleset/ads.yaml"
    );
    assert_eq!(
        composed["rule-providers"]["proxy"]["path"],
        "ruleset/proxy.yaml"
    );
    assert_eq!(composed["rule-providers"]["cn"]["path"], "ruleset/cn.yaml");
    assert!(
        paths.run.join("GeoSite.dat").is_file(),
        "geosite data must be cached under the runtime sandbox after preflight"
    );
    assert_no_preflight_temp_files(&paths);

    let guard = spawn_real_core(&root, &exe, &paths, &cfg);
    let server = TestProviderServer::start();
    let live_text = rewrite_provider_endpoints(&prepared.text, server.port, None, "");
    let mut live_cfg = cfg.clone();
    live_cfg.core_running = true;
    let result = commit_composed_config(&paths, &live_text, &live_cfg);
    assert!(result.issue.is_none(), "{:?}", result.issue);
    assert!(result.hot_reloaded, "live PUT /configs must succeed");
    for name in ["ads.yaml", "proxy.yaml", "cn.yaml"] {
        assert!(
            paths.run.join("ruleset").join(name).is_file(),
            "provider cache {name} must resolve under the temp sandbox"
        );
    }
    let live = mihomo_api::get_configs(cfg.api_port, &cfg.secret).expect("GET /configs");
    assert_eq!(live["mixed-port"], cfg.mixed_port);
    assert_eq!(live["tun"]["enable"], false);
    assert_eq!(live["allow-lan"], false);
    for port_key in ["port", "socks-port", "redir-port", "tproxy-port"] {
        assert_eq!(
            live.get(port_key).and_then(Value::as_u64).unwrap_or(0),
            0,
            "{port_key} must stay inactive: {live}"
        );
    }
    let effective: Value =
        serde_json::from_str(&fs::read_to_string(&paths.effective_config).unwrap()).unwrap();
    assert!(effective["dns"].get("listen").is_none());
    assert_eq!(effective["mixed-port"], cfg.mixed_port);
    assert_eq!(
        effective["external-controller"],
        format!("127.0.0.1:{}", cfg.api_port)
    );
    drop(server);
    drop(guard);
}

#[test]
fn real_core_port_conflict_import_still_reloads_with_weir_listeners() {
    if real_core_skip("real_core_port_conflict_import_still_reloads_with_weir_listeners") {
        return;
    }
    let _lock = REAL_CORE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    // Attempt to occupy 0.0.0.0:53 for TCP and UDP; if either bind fails the
    // port is already unavailable, which is an equally valid conflict.
    let tcp_conflict = std::net::TcpListener::bind(("0.0.0.0", 53)).ok();
    let udp_conflict = std::net::UdpSocket::bind(("0.0.0.0", 53)).ok();
    let root = unique_test_dir("realcore-port-conflict");
    let _root_guard = TempRootGuard { root: root.clone() };
    let exe = copy_mihomo_to_temp(&root);
    let paths = RuntimePaths::new(root.join("runtime"));
    paths.ensure_dirs().expect("runtime dirs");
    fs::write(&paths.override_json, "{\n}\n").expect("default override");
    let cfg = real_core_cfg();
    seed_offline_geosite(&paths);

    let prepared = prepare_profile_text_result(&paths, &exe, DAILY_FIXTURE, &cfg)
        .expect("fixture with dns.listen/tun/mixed-port still preflights");
    let composed: Value = serde_json::from_str(&prepared.text).expect("composed JSON");
    assert_eq!(composed["mixed-port"], cfg.mixed_port);
    assert_ne!(composed["mixed-port"], 7890);
    assert_eq!(
        composed["external-controller"],
        format!("127.0.0.1:{}", cfg.api_port)
    );
    assert!(composed["dns"].get("listen").is_none());
    assert_eq!(composed["tun"]["enable"], false);

    let guard = spawn_real_core(&root, &exe, &paths, &cfg);
    let server = TestProviderServer::start();
    let live_text = rewrite_provider_endpoints(&prepared.text, server.port, None, "");
    let mut live_cfg = cfg.clone();
    live_cfg.core_running = true;
    let result = commit_composed_config(&paths, &live_text, &live_cfg);
    assert!(result.issue.is_none(), "{:?}", result.issue);
    assert!(
        result.hot_reloaded,
        "live PUT must succeed despite port 53 conflict"
    );
    let live = mihomo_api::get_configs(cfg.api_port, &cfg.secret).expect("GET /configs");
    assert_eq!(live["mixed-port"], cfg.mixed_port);
    assert_eq!(live["tun"]["enable"], false);
    assert_eq!(live["allow-lan"], false);
    assert_eq!(live["bind-address"], "127.0.0.1");
    for port_key in ["port", "socks-port", "redir-port", "tproxy-port"] {
        assert_eq!(
            live.get(port_key).and_then(Value::as_u64).unwrap_or(0),
            0,
            "{port_key} must stay inactive: {live}"
        );
    }
    let effective_text = fs::read_to_string(&paths.effective_config).unwrap();
    let effective: Value = serde_json::from_str(&effective_text).unwrap();
    assert!(effective["dns"].get("listen").is_none());
    assert_ne!(effective["mixed-port"], 7890);
    assert_eq!(effective["mixed-port"], cfg.mixed_port);
    assert_eq!(
        effective["external-controller"],
        format!("127.0.0.1:{}", cfg.api_port)
    );
    assert_ne!(
        effective["external-controller"], "127.0.0.1:9090",
        "fixture external-controller must never survive composition"
    );
    let log = guard.read_log().to_ascii_lowercase();
    assert!(
        !log.contains("address already in use"),
        "core must not attempt the conflicting listen address: {log}"
    );
    drop(tcp_conflict);
    drop(udp_conflict);
    drop(server);
    drop(guard);
}

#[test]
fn real_core_slow_provider_reload_succeeds_and_provider_failure_is_investigated() {
    if real_core_skip(
        "real_core_slow_provider_reload_succeeds_and_provider_failure_is_investigated",
    ) {
        return;
    }
    let _lock = REAL_CORE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let root = unique_test_dir("realcore-slow-provider");
    let _root_guard = TempRootGuard { root: root.clone() };
    let exe = copy_mihomo_to_temp(&root);
    let paths = RuntimePaths::new(root.join("runtime"));
    paths.ensure_dirs().expect("runtime dirs");
    fs::write(&paths.override_json, "{\n}\n").expect("default override");
    let cfg = real_core_cfg();
    seed_offline_geosite(&paths);

    let prepared = prepare_profile_text_result(&paths, &exe, DAILY_FIXTURE, &cfg)
        .expect("fixture preflight passes");
    assert!(paths.run.join("GeoSite.dat").is_file());

    let guard = spawn_real_core(&root, &exe, &paths, &cfg);
    let server = TestProviderServer::start();
    server.set_mode(ProviderMode::Slow(3_200));
    let slow_text = rewrite_provider_endpoints(&prepared.text, server.port, None, "");
    let mut live_cfg = cfg.clone();
    live_cfg.core_running = true;
    let started = Instant::now();
    let result = commit_composed_config(&paths, &slow_text, &live_cfg);
    let slow_elapsed = started.elapsed();
    eprintln!(
        "real-core slow provider reload elapsed={}ms issue={}",
        slow_elapsed.as_millis(),
        result.issue.is_some()
    );
    assert!(result.issue.is_none(), "{:?}", result.issue);
    assert!(result.hot_reloaded, "slow provider reload must succeed");
    assert!(
        slow_elapsed.as_millis() >= 2_800,
        "hot reload must await the 3.2s provider fetch (old 2.5s timeout bug), elapsed={}ms",
        slow_elapsed.as_millis()
    );
    assert!(
        slow_elapsed.as_millis() < 20_000,
        "hot reload must finish inside the 20s timeout budget, elapsed={}ms",
        slow_elapsed.as_millis()
    );
    assert!(server.request_count() >= 1);
    for name in ["ads.yaml", "proxy.yaml", "cn.yaml"] {
        assert!(paths.run.join("ruleset").join(name).is_file());
    }

    // Provider failure after a slow success: HTTP 500 first.
    server.set_mode(ProviderMode::Fail500);
    let fail_text =
        rewrite_provider_endpoints(&prepared.text, server.port, Some("ruleset/fail"), "fail/");
    let before_fail_effective = fs::read(&paths.effective_config).unwrap();
    let before_fail_last_good = fs::read(&paths.last_good_config).unwrap();
    let fail_result = commit_composed_config(&paths, &fail_text, &live_cfg);
    eprintln!(
        "real-core provider HTTP 500 outcome: rejected={} hot_reloaded={}",
        fail_result.issue.is_some(),
        fail_result.hot_reloaded
    );
    match fail_result.issue {
        Some(issue) => {
            assert_eq!(issue.file, "profile.yaml");
            assert_ne!(issue.file, "override.json");
            assert!(!issue.detail.is_empty());
            assert_eq!(
                fs::read(&paths.effective_config).unwrap(),
                before_fail_effective
            );
            assert_eq!(
                fs::read(&paths.last_good_config).unwrap(),
                before_fail_last_good
            );
        }
        None => {
            // Actual mihomo v1.19.35 behavior: PUT /configs returns 204 even
            // when the initial rule-provider fetch fails. The error is only
            // logged by the core and no provider cache file is written.
            assert!(fail_result.hot_reloaded);
            std::thread::sleep(Duration::from_millis(300));
            assert!(
                !paths.run.join("ruleset/fail/ads.yaml").exists(),
                "failed provider must not leave a cache file"
            );
            let log = guard.read_log().to_ascii_lowercase();
            assert!(
                log.contains("provider"),
                "core log should mention provider failure: {}",
                truncate(&log, 600)
            );
        }
    }

    // Provider failure with connection refused (server shut down, fresh paths).
    let closed_port = server.port;
    drop(server);
    let refused_text = rewrite_provider_endpoints(
        &prepared.text,
        closed_port,
        Some("ruleset/refused"),
        "refused/",
    );
    let before_refused_effective = fs::read(&paths.effective_config).unwrap();
    let before_refused_last_good = fs::read(&paths.last_good_config).unwrap();
    let started = Instant::now();
    let refused_result = commit_composed_config(&paths, &refused_text, &live_cfg);
    eprintln!(
        "real-core provider connection-refused outcome: rejected={} hot_reloaded={} elapsed={}ms",
        refused_result.issue.is_some(),
        refused_result.hot_reloaded,
        started.elapsed().as_millis()
    );
    match refused_result.issue {
        Some(issue) => {
            assert_ne!(issue.file, "override.json");
            assert!(
                issue
                    .summary
                    .contains(weir_text!("提供者下载失败", "provider download failed"))
                    || issue.detail.to_ascii_lowercase().contains("provider"),
                "{} / {}",
                issue.summary,
                issue.detail
            );
            assert_eq!(
                fs::read(&paths.effective_config).unwrap(),
                before_refused_effective
            );
            assert_eq!(
                fs::read(&paths.last_good_config).unwrap(),
                before_refused_last_good
            );
        }
        None => {
            assert!(refused_result.hot_reloaded);
            std::thread::sleep(Duration::from_millis(300));
            assert!(!paths.run.join("ruleset/refused/ads.yaml").exists());
            let log = guard.read_log().to_ascii_lowercase();
            assert!(
                log.contains("provider") || log.contains("refused"),
                "core log should mention the refused provider fetch: {}",
                truncate(&log, 600)
            );
        }
    }

    // Real core rejection path: an invalid reloaded config returns HTTP 400.
    fs::write(&paths.profile_yaml, DAILY_FIXTURE).expect("write active profile");
    let before_invalid_effective = fs::read(&paths.effective_config).unwrap();
    let before_invalid_last_good = fs::read(&paths.last_good_config).unwrap();
    let invalid_text = json!({ "mode": "bogus" }).to_string();
    let invalid_result = commit_composed_named(&paths, &invalid_text, &live_cfg, "override.json");
    let issue = invalid_result
        .issue
        .expect("invalid config must be rejected by the real core");
    assert!(!invalid_result.hot_reloaded);
    assert_eq!(issue.file, "profile.yaml");
    assert_ne!(issue.file, "override.json");
    assert!(
        issue.summary.contains(weir_text!(
            "配置或字段无效",
            "invalid config or field rejected"
        )),
        "rejection summary must describe an invalid config or field"
    );
    assert!(
        issue.detail.contains("invalid mode"),
        "rejection detail must mention the invalid mode"
    );
    assert!(
        !issue.detail.contains(&cfg.secret),
        "rejection detail must omit the configured secret"
    );
    assert!(issue.detail.chars().count() <= 900);
    assert_eq!(
        fs::read(&paths.effective_config).unwrap(),
        before_invalid_effective,
        "previous effective config bytes must be restored after core rejection"
    );
    assert_eq!(
        fs::read(&paths.last_good_config).unwrap(),
        before_invalid_last_good,
        "last-good config must stay untouched after core rejection"
    );
    let live = mihomo_api::get_configs(cfg.api_port, &cfg.secret)
        .expect("running core keeps serving after rejected reload");
    assert_eq!(live["mixed-port"], cfg.mixed_port);
    drop(guard);
}

#[test]
fn real_core_proxy_group_nodes_switch_and_node_detail() {
    if real_core_skip("real_core_proxy_group_nodes_switch_and_node_detail") {
        return;
    }
    let _lock = REAL_CORE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let cleaned = crate::subscription::clean_local_import(DAILY_FIXTURE)
        .expect("local import cleans daily fixture");
    let cleaned_value: Value = serde_yaml::from_str(&cleaned.yaml).expect("cleaned YAML");
    let proxy_names: Vec<&str> = cleaned_value["proxies"]
        .as_array()
        .expect("cleaned proxies")
        .iter()
        .filter_map(|entry| entry.get("name").and_then(Value::as_str))
        .collect();
    assert_eq!(proxy_names, vec!["TUIC v5 Demo", "VLESS Reality Demo"]);
    let group = &cleaned_value["proxy-groups"][0];
    assert_eq!(group["name"], "PROXY");
    let members: Vec<&str> = group["proxies"]
        .as_array()
        .expect("group members")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(members, vec!["TUIC v5 Demo", "VLESS Reality Demo"]);
    assert!(cleaned_value["dns"].get("listen").is_none());
    assert_eq!(cleaned_value["sniffer"]["enable"], true);

    let tuic = crate::node_detail::lookup_detail(&cleaned.yaml, "TUIC v5 Demo", "", "profile.yaml")
        .expect("TUIC node detail");
    assert_eq!(tuic.protocol, "TUIC v5");
    assert_eq!(tuic.group, "PROXY");
    assert_eq!(tuic.uuid, "11111111-2222-3333-4444-555555555555");
    assert_eq!(tuic.password, "fixture-tuic-password");
    let tuic_summary = tuic.redacted_summary("42 ms");
    assert!(
        !tuic_summary.contains(&tuic.uuid) && !tuic_summary.contains(&tuic.password),
        "redacted summary must omit node credentials"
    );
    assert!(
        !weir_contract::node_detail::mask_secret(&tuic.password).contains("fixture-tuic-password")
    );
    let vless =
        crate::node_detail::lookup_detail(&cleaned.yaml, "VLESS Reality Demo", "", "profile.yaml")
            .expect("VLESS node detail");
    assert_eq!(vless.protocol, "VLESS · TCP · Reality");
    assert_eq!(vless.group, "PROXY");
    assert_eq!(
        vless.public_key,
        "SbV9o0m7dY2t4Gq1Xc8pZ3nR6uKjHfEwLaQiTyUvBxM"
    );
    assert_eq!(vless.short_id, "a1b2c3d4");
    let vless_summary = vless.redacted_summary("88 ms");
    assert!(
        !vless_summary.contains(&vless.uuid)
            && !vless_summary.contains(&vless.public_key)
            && !vless_summary.contains(&vless.short_id),
        "redacted summary must omit node credentials"
    );

    let root = unique_test_dir("realcore-nodes");
    let _root_guard = TempRootGuard { root: root.clone() };
    let exe = copy_mihomo_to_temp(&root);
    let paths = RuntimePaths::new(root.join("runtime"));
    let cfg = real_core_cfg();
    let server = TestProviderServer::start();
    let composed = compose_daily_fixture(&cfg);
    let composed_text = serde_json::to_string_pretty(&Value::Object(composed)).unwrap();
    let live_text = rewrite_provider_endpoints(&composed_text, server.port, None, "");
    assert_eq!(
        serde_json::from_str::<Value>(&live_text).unwrap()["mixed-port"],
        cfg.mixed_port
    );
    seed_offline_run_geosite(&paths);
    let guard = spawn_real_core_with_initial(&root, &exe, &paths, &cfg, &live_text);
    let proxies = mihomo_api::get_proxies(cfg.api_port, &cfg.secret).expect("GET /proxies");
    let listed = proxies
        .get("proxies")
        .and_then(Value::as_object)
        .expect("proxies map");
    for name in ["PROXY", "TUIC v5 Demo", "VLESS Reality Demo"] {
        assert!(listed.contains_key(name), "missing node {name} in /proxies");
    }
    let (status, body) = mihomo_api::http_request(
        cfg.api_port,
        "GET",
        "/proxies/PROXY",
        &cfg.secret,
        None,
        Duration::from_secs(2),
    )
    .expect("GET /proxies/PROXY");
    assert_eq!(status, 200);
    let group_value: Value = serde_json::from_str(&body).expect("group JSON");
    assert_eq!(group_value["name"], "PROXY");
    assert_eq!(group_value["now"], "TUIC v5 Demo");
    let all: Vec<&str> = group_value["all"]
        .as_array()
        .expect("group all")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(all, vec!["TUIC v5 Demo", "VLESS Reality Demo"]);
    mihomo_api::put_proxy(cfg.api_port, &cfg.secret, "PROXY", "VLESS Reality Demo")
        .expect("switch PROXY to second node");
    let (status, body) = mihomo_api::http_request(
        cfg.api_port,
        "GET",
        "/proxies/PROXY",
        &cfg.secret,
        None,
        Duration::from_secs(2),
    )
    .expect("GET /proxies/PROXY after switch");
    assert_eq!(status, 200);
    let group_after: Value = serde_json::from_str(&body).expect("group JSON");
    assert_eq!(group_after["now"], "VLESS Reality Demo");
    drop(server);
    drop(guard);
}

#[test]
fn real_core_empty_cache_first_import_and_failed_candidate_keeps_last_good() {
    if real_core_skip("real_core_empty_cache_first_import_and_failed_candidate_keeps_last_good") {
        return;
    }
    let _lock = REAL_CORE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let root = unique_test_dir("realcore-empty-cache");
    let _root_guard = TempRootGuard { root: root.clone() };
    let exe = copy_mihomo_to_temp(&root);
    let paths = RuntimePaths::new(root.join("runtime"));
    paths.ensure_dirs().expect("runtime dirs");
    fs::write(&paths.override_json, "{\n}\n").expect("default override");
    let cfg = real_core_cfg();
    // Fresh runtime: no geodata, no provider cache, no saved profile.
    assert!(!paths.run.join("GeoSite.dat").exists());
    seed_offline_geosite(&paths);

    let started = Instant::now();
    let prepared = prepare_profile_text_result(&paths, &exe, DAILY_FIXTURE, &cfg)
        .expect("first import with empty cache succeeds deterministically");
    let first_elapsed = started.elapsed();
    assert!(
        first_elapsed < PREFLIGHT_TIMEOUT,
        "first import must stay inside the preflight timeout, elapsed={:?}",
        first_elapsed
    );
    let composed: Value = serde_json::from_str(&prepared.text).expect("composed JSON");
    assert_eq!(composed["mixed-port"], cfg.mixed_port);
    assert!(composed["dns"].get("listen").is_none());
    assert_eq!(composed["tun"]["enable"], false);
    assert!(
        paths.run.join("GeoSite.dat").is_file(),
        "geosite cache must be shared into the runtime dir"
    );
    assert_no_preflight_temp_files(&paths);

    let result = commit_composed_config(&paths, &prepared.text, &cfg);
    assert!(result.issue.is_none(), "{:?}", result.issue);
    assert!(!result.hot_reloaded, "no live core is running");
    let effective_bytes = fs::read(&paths.effective_config).unwrap();
    let last_good_bytes = fs::read(&paths.last_good_config).unwrap();
    assert_eq!(effective_bytes, prepared.text.as_bytes());
    assert_eq!(last_good_bytes, prepared.text.as_bytes());

    // A failed candidate must not modify effective config or last-good, and
    // preflight attribution must stay on the candidate profile.
    let bad_candidate = DAILY_FIXTURE.replace("type: tuic", "type: bogus");
    assert_ne!(bad_candidate, DAILY_FIXTURE);
    let started = Instant::now();
    let failed_result = prepare_profile_text_result(&paths, &exe, &bad_candidate, &cfg);
    assert!(
        started.elapsed() < PREFLIGHT_TIMEOUT,
        "failed candidate preflight must not hang"
    );
    let issue = failed_result.expect_err("invalid candidate must be rejected by preflight");
    assert_eq!(issue.file, "subscription-candidate.yaml");
    assert!(issue.summary.contains("mihomo -t:"), "{}", issue.summary);
    assert!(
        issue.detail.to_ascii_lowercase().contains("unsupport")
            || issue.detail.to_ascii_lowercase().contains("bogus"),
        "{}",
        issue.detail
    );
    assert!(issue.detail.chars().count() <= 900);
    assert_eq!(
        fs::read(&paths.effective_config).unwrap(),
        effective_bytes,
        "failed candidate must preserve previous effective config bytes"
    );
    assert_eq!(
        fs::read(&paths.last_good_config).unwrap(),
        last_good_bytes,
        "failed candidate must preserve last-good config bytes"
    );
    assert_no_preflight_temp_files(&paths);

    let yaml_error = crate::subscription::clean_local_import("proxies: [").unwrap_err();
    assert!(yaml_error.contains("YAML"), "{yaml_error}");
}

#[test]
fn real_core_offline_geosite_fixture_is_embedded_and_seeded_without_network() {
    let root = unique_test_dir("realcore-offline-geosite");
    let _root_guard = TempRootGuard { root: root.clone() };
    let paths = RuntimePaths::new(root.join("runtime"));
    paths.ensure_dirs().expect("runtime dirs");
    seed_offline_geosite(&paths);
    assert_eq!(MINIMAL_GEOSITE_DAT.len(), 65);
    assert_eq!(
        fs::read(paths.preflight_data.join("GeoSite.dat")).expect("seeded geosite"),
        MINIMAL_GEOSITE_DAT
    );
    if real_core_skip("real_core_offline_geosite_fixture_is_embedded_and_seeded_without_network") {
        return;
    }
    let _lock = REAL_CORE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let exe = copy_mihomo_to_temp(&root);
    fs::write(&paths.override_json, "{\n}\n").expect("default override");
    let cfg = real_core_cfg();
    let started = Instant::now();
    let prepared = prepare_profile_text_result(&paths, &exe, DAILY_FIXTURE, &cfg)
        .expect("seeded offline geosite must pass real mihomo preflight");
    assert!(
        started.elapsed() < Duration::from_secs(8),
        "offline preflight must not wait on jsDelivr: {:?}",
        started.elapsed()
    );
    assert_eq!(
        fs::read(paths.run.join("GeoSite.dat")).expect("shared offline geosite"),
        MINIMAL_GEOSITE_DAT
    );
    assert!(prepared.text.contains("\"geosite\""));
}
