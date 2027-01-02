#[cfg(test)]
use super::*;

#[test]
fn core_go_runtime_env_defaults_and_respects_explicit_overrides() {
    fn pairs<V: AsRef<std::ffi::OsStr>>(
        env: Vec<(&'static str, V)>,
    ) -> Vec<(&'static str, String)> {
        env.into_iter()
            .map(|(key, value)| (key, value.as_ref().to_string_lossy().into_owned()))
            .collect()
    }
    assert!(pairs(core_go_runtime_env(|_| None)).is_empty());
    // Blank host values are treated as unset and never get defaults injected.
    assert!(
        pairs(core_go_runtime_env(|key| Some(OsString::from(
            if key == "GOGC" { "   " } else { "" }
        ))))
        .is_empty()
    );
    assert_eq!(
        pairs(core_go_runtime_env(|key| {
            (key == "GOGC").then(|| OsString::from("200"))
        })),
        vec![("GOGC", "200".to_string())]
    );
    assert_eq!(
        pairs(core_go_runtime_env(|key| {
            (key == "GOMEMLIMIT").then(|| OsString::from("256MiB"))
        })),
        vec![("GOMEMLIMIT", "256MiB".to_string())]
    );
    // Explicit values, including `off`, are passed through untouched.
    assert_eq!(
        pairs(core_go_runtime_env(|key| Some(OsString::from(
            if key == "GOGC" { "off" } else { "256MiB" }
        )))),
        vec![
            ("GOGC", "off".to_string()),
            ("GOMEMLIMIT", "256MiB".to_string())
        ]
    );
}

#[test]
fn merge_patch_merges_objects_deletes_null_and_replaces_scalars() {
    let mut target =
        json!({"dns": {"enable": true, "listen": "0.0.0.0:53"}, "rules": ["MATCH,DIRECT"]});
    merge_patch(
        &mut target,
        &json!({"dns": {"enable": false}, "rules": ["MATCH,Proxy"], "sniffer": {"enable": true}}),
    );
    assert_eq!(target["dns"]["enable"], false);
    assert_eq!(target["dns"]["listen"], "0.0.0.0:53");
    assert_eq!(target["rules"], json!(["MATCH,Proxy"]));
    assert_eq!(target["sniffer"]["enable"], true);
    merge_patch(&mut target, &json!({"sniffer": null}));
    assert!(target.get("sniffer").is_none());
}

#[test]
fn connection_handle_is_opaque_and_stable() {
    let raw = "b3c36443-c925-423f-adf4-30eb2833f115";
    let handle = connection_handle(raw);
    assert!(handle.starts_with("conn_"));
    assert_eq!(handle.len(), 5 + 16);
    assert!(!handle.contains(raw));
    assert_eq!(handle, connection_handle(raw));
    assert_ne!(handle, connection_handle("another-id"));
}

#[test]
fn adopted_tun_core_skips_redundant_hot_reload() {
    assert!(!hot_reload_allowed(false, true, true));
    assert!(hot_reload_allowed(true, true, true));
    assert!(!hot_reload_allowed(true, false, true));
    assert!(!hot_reload_allowed(true, true, false));
}

#[test]
fn saved_mode_defaults_to_rule_and_accepts_known_modes() {
    assert_eq!(saved_mode_or_rule(None), "rule");
    assert_eq!(saved_mode_or_rule(Some("")), "rule");
    assert_eq!(saved_mode_or_rule(Some("bogus")), "rule");
    assert_eq!(saved_mode_or_rule(Some("global")), "global");
    assert_eq!(saved_mode_or_rule(Some("GLOBAL\n")), "global");
    assert_eq!(saved_mode_or_rule(Some("direct")), "direct");
}

#[test]
fn classify_op_gates_dry_run_separately_from_apply() {
    assert_eq!(classify_op("node_list", &json!({})), OpAccess::Read);
    assert_eq!(
        classify_op("config_patch", &json!({"dry_run": true})),
        OpAccess::Preflight
    );
    assert_eq!(
        classify_op("config_patch", &json!({"dry_run": false})),
        OpAccess::Write
    );
    assert_eq!(classify_op("config_patch", &json!({})), OpAccess::Write);
    assert_eq!(
        classify_op("diagnostics_export", &json!({})),
        OpAccess::Export
    );
    assert!(maintenance_op("switch_slot"));
    assert!(maintenance_op("snapshot"));
    assert!(!maintenance_op("set_mode"));
}

#[test]
fn delay_names_skip_metadata_rows_and_deduplicate() {
    let names = sanitize_delay_names(vec![
        "node-a".to_string(),
        "\u{5269}\u{4f59}\u{6d41}\u{91cf}\u{ff1a}120GB".to_string(),
        "Expire: 2027-01-01".to_string(),
        "node-a".to_string(),
        "node-b".to_string(),
    ]);
    assert_eq!(names, vec!["node-a".to_string(), "node-b".to_string()]);
}

#[test]
fn light_snapshot_omits_heavy_sections_and_tray_status_stays_minimal() {
    let home = std::env::temp_dir().join(format!(
        "weir-light-snapshot-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let sup = build_stress_supervisor(&home, 45000, 54000);
    let light = sup.snapshot_value_for_params(&json!({
        "include_proxies": false,
        "include_connections": false
    }));
    assert_eq!(light["data"]["proxies"], json!([]));
    assert_eq!(light["data"]["connections"], json!([]));
    assert_eq!(light["data"]["proxies_included"], json!(false));
    assert_eq!(light["data"]["connections_included"], json!(false));
    assert_eq!(light["core_running"], json!(true));
    assert!(light["data"].get("delay_test").is_some());

    let proxies_only = sup.snapshot_value_for_params(&json!({
        "include_proxies": true,
        "include_connections": false
    }));
    assert_eq!(proxies_only["data"]["proxies_included"], json!(true));
    assert_eq!(proxies_only["data"]["connections_included"], json!(false));

    let tray = serde_json::to_value(sup.tray_status()).expect("tray status json");
    assert!(tray.get("data").is_none(), "tray status must stay minimal");
    assert_eq!(tray["core_running"], json!(true));
    assert_eq!(tray["healthy"], json!(true));
    assert_eq!(tray["tun_enabled"], json!(false));
    assert_eq!(tray["system_proxy_owned"], json!(false));
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn cached_file_hash_skips_read_when_metadata_matches() {
    let stamp = Some(FileStamp {
        len: 128,
        modified: None,
    });
    let (hash, next) = cached_file_hash(stamp, stamp, Some(7), || {
        panic!("unchanged metadata must not read the file")
    });
    assert_eq!(hash, Some(7));
    assert_eq!(next, stamp);
}

#[test]
fn cached_file_hash_reads_when_metadata_changes() {
    let old = Some(FileStamp {
        len: 64,
        modified: None,
    });
    let new = Some(FileStamp {
        len: 65,
        modified: None,
    });
    let mut reads = 0u32;
    let (hash, next) = cached_file_hash(new, old, Some(7), || {
        reads += 1;
        Some(8)
    });
    assert_eq!(reads, 1);
    assert_eq!(hash, Some(8));
    assert_eq!(next, new);
}

#[test]
fn delay_test_300_nodes_never_blocks_control_rpcs() {
    const PROBE_MS: u64 = 60;
    // The old blocking bug stalled control RPCs for 12-25 seconds. Keep the
    // average tight for read-only calls and judge set_mode by its median so a
    // shared-CI fsync spike cannot fail the pipeline; the 1 s peak still rejects
    // any real control-plane stall.
    const MAX_RPC_AVG_MS: f64 = 150.0;
    const MAX_SET_MODE_MEDIAN_MS: f64 = 500.0;
    const MAX_RPC_PEAK_MS: f64 = 1_000.0;
    let (api_port, stats, stop_api, api_thread) = spawn_fake_mihomo_api(PROBE_MS);
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind control listener");
    listener
        .set_nonblocking(true)
        .expect("nonblocking listener");
    let control_port = listener.local_addr().expect("control addr").port();
    let home = std::env::temp_dir().join(format!(
        "weir-delay-stress-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let sup = build_stress_supervisor(&home, api_port, control_port);
    let sup_thread = std::thread::Builder::new()
        .name("stress-supervisor".into())
        .spawn(move || sup.run(listener))
        .expect("spawn supervisor");

    let mut seq = 1u64;
    let mut call = |op: &str, params: Value, timeout_ms: u64| -> (f64, RpcResponse) {
        let t = Instant::now();
        let response = rpc_call(
            control_port,
            "stress-token",
            seq,
            op,
            params,
            Duration::from_millis(timeout_ms),
        )
        .unwrap_or_else(|err| panic!("rpc {op} failed: {err}"));
        seq += 1;
        (t.elapsed().as_secs_f64() * 1000.0, response)
    };

    let names: Vec<String> = (0..300).map(|ix| format!("node-{ix:03}")).collect();
    let started = Instant::now();
    let (accept_ms, accepted) = call(
        "test_delays",
        json!({ "names": names, "url": "http://127.0.0.1/generate_204" }),
        4_000,
    );
    assert!(accepted.ok, "test_delays rejected: {:?}", accepted.error);
    assert_eq!(accepted.data["accepted"], json!(true));
    assert_eq!(accepted.data["total"], json!(300));
    let generation = accepted
        .data
        .get("generation")
        .and_then(Value::as_u64)
        .expect("generation");
    assert!(
        accept_ms <= MAX_RPC_PEAK_MS,
        "test_delays acceptance blocked for {accept_ms:.2} ms"
    );

    let mut snapshot_ms = Vec::new();
    let mut select_ms = Vec::new();
    let mut mode_ms = Vec::new();
    let mut saw_running_snapshot = false;
    for round in 0..6 {
        let (ms, snap) = call("snapshot", json!({}), 2_000);
        assert!(snap.ok);
        snapshot_ms.push(ms);
        let delay = &snap.data["data"]["delay_test"];
        if delay["generation"].as_u64() == Some(generation)
            && delay["running"].as_bool() == Some(true)
        {
            saw_running_snapshot = true;
        }
        let (ms, selected) = call(
            "select_proxy",
            json!({ "group": "PROXY", "name": format!("node-{:03}", round * 7 + 1) }),
            4_000,
        );
        assert!(selected.ok, "select_proxy failed: {:?}", selected.error);
        select_ms.push(ms);
        let mode = if round % 2 == 0 { "direct" } else { "rule" };
        let (ms, switched) = call("set_mode", json!({ "mode": mode }), 4_000);
        assert!(switched.ok, "set_mode failed: {:?}", switched.error);
        mode_ms.push(ms);
        std::thread::sleep(Duration::from_millis(15));
    }
    assert!(
        saw_running_snapshot,
        "control RPCs did not overlap the running batch"
    );

    let mut status_ms = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(12);
    let final_status = loop {
        let (ms, status) = call("test_delays_status", json!({}), 2_000);
        assert!(status.ok, "status failed: {:?}", status.error);
        status_ms.push(ms);
        let same_generation = status.data["generation"].as_u64() == Some(generation);
        if same_generation && status.data["running"].as_bool() == Some(false) {
            break status.data;
        }
        assert!(
            Instant::now() < deadline,
            "300-node batch did not finish in time"
        );
        std::thread::sleep(Duration::from_millis(40));
    };
    let elapsed = started.elapsed();
    assert_eq!(final_status["total"], json!(300));
    assert_eq!(final_status["done"], json!(300));
    assert_eq!(final_status["cancelled"], json!(false));
    let results = final_status["results"].as_object().expect("results map");
    assert_eq!(results.len(), 300);
    assert_eq!(results["node-000"], json!(42));
    assert_eq!(results["node-299"], json!(42));
    let batch_seq = final_status["batch_seq"].as_u64().unwrap_or(0);
    assert!(
        (1..40).contains(&batch_seq),
        "expected coalesced batches, got batch_seq={batch_seq}"
    );
    assert!(
        final_status["revision"].as_u64().unwrap_or(0) >= 1,
        "completed batch must bump revision"
    );
    assert_eq!(stats.delays.load(Ordering::Relaxed), 300);
    let peak = stats.max_in_flight.load(Ordering::Acquire);
    assert!(
        (2..=delay_test::DELAY_TEST_CONCURRENCY).contains(&peak),
        "bounded probe concurrency violated: peak={peak}"
    );
    for (label, values) in [
        ("snapshot", &snapshot_ms),
        ("select_proxy", &select_ms),
        ("set_mode", &mode_ms),
        ("status", &status_ms),
    ] {
        let max = values.iter().cloned().fold(0.0_f64, f64::max);
        let avg = values.iter().sum::<f64>() / values.len() as f64;
        let mut sorted = values.clone();
        sorted.sort_by(|a, b| a.total_cmp(b));
        let median = if sorted.len() % 2 == 0 && !sorted.is_empty() {
            (sorted[sorted.len() / 2 - 1] + sorted[sorted.len() / 2]) / 2.0
        } else {
            sorted.get(sorted.len() / 2).copied().unwrap_or(0.0)
        };
        println!(
            "[delay-stress] {label}: calls={} avg_ms={avg:.2} median_ms={median:.2} max_ms={max:.2}",
            values.len()
        );
        if label == "set_mode" {
            assert!(
                median <= MAX_SET_MODE_MEDIAN_MS,
                "{label} RPC median latency too high during batch: median {median:.2} ms"
            );
        } else {
            assert!(
                avg <= MAX_RPC_AVG_MS,
                "{label} RPC average latency too high during batch: avg {avg:.2} ms"
            );
        }
        assert!(
            max <= MAX_RPC_PEAK_MS,
            "{label} RPC blocked during batch: max {max:.2} ms"
        );
    }
    println!(
        "[delay-stress] 300 nodes done in {} ms, accept_ms={accept_ms:.2}, peak_probe_concurrency={peak}, batch_seq={batch_seq}",
        elapsed.as_millis()
    );

    let (_, after) = call("snapshot", json!({}), 2_000);
    assert!(after.ok);
    assert_eq!(after.data["data"]["delay_test"]["running"], json!(false));
    assert_eq!(after.data["data"]["delay_test"]["done"], json!(300));

    let (_, shutdown) = call("shutdown", json!({}), 2_000);
    assert!(shutdown.ok);
    sup_thread.join().expect("join supervisor");
    stop_api.store(true, Ordering::Release);
    api_thread.join().expect("join fake api");
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn control_credentials_separate_ui_and_cli_sources() {
    let (api_port, _stats, stop_api, api_thread) = spawn_fake_mihomo_api(1);
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind control listener");
    listener
        .set_nonblocking(true)
        .expect("nonblocking listener");
    let control_port = listener.local_addr().expect("control addr").port();
    let home = std::env::temp_dir().join(format!(
        "weir-token-isolation-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let sup = build_stress_supervisor(&home, api_port, control_port);
    let sup_thread = std::thread::Builder::new()
        .name("token-isolation-supervisor".into())
        .spawn(move || sup.run(listener))
        .expect("spawn supervisor");

    let cli_as_ui = rpc_call_from(
        control_port,
        "stress-cli-token",
        1,
        "snapshot",
        json!({}),
        Duration::from_secs(2),
        "ui",
    )
    .expect("rpc");
    assert!(!cli_as_ui.ok);
    assert_eq!(
        cli_as_ui.error.as_ref().map(|e| e.code.as_str()),
        Some("UNAUTHORIZED")
    );

    let ui_as_cli = rpc_call_from(
        control_port,
        "stress-token",
        2,
        "snapshot",
        json!({}),
        Duration::from_secs(2),
        "cli",
    )
    .expect("rpc");
    assert!(!ui_as_cli.ok);
    assert_eq!(
        ui_as_cli.error.as_ref().map(|e| e.code.as_str()),
        Some("UNAUTHORIZED")
    );

    let internal = rpc_call_from(
        control_port,
        "stress-cli-token",
        3,
        "snapshot",
        json!({}),
        Duration::from_secs(2),
        "internal",
    )
    .expect("rpc");
    assert!(internal.ok);

    let ui_ok = rpc_call_from(
        control_port,
        "stress-token",
        4,
        "snapshot",
        json!({}),
        Duration::from_secs(2),
        "ui",
    )
    .expect("rpc");
    assert!(ui_ok.ok);

    let shutdown = rpc_call_from(
        control_port,
        "stress-token",
        5,
        "shutdown",
        json!({}),
        Duration::from_secs(2),
        "ui",
    )
    .expect("rpc");
    assert!(shutdown.ok);
    sup_thread.join().expect("join supervisor");
    stop_api.store(true, Ordering::Release);
    api_thread.join().expect("join fake api");
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn control_request_delayed_after_accept_is_not_bad_request() {
    use std::io::{BufReader, Write};

    let (api_port, _stats, stop_api, api_thread) = spawn_fake_mihomo_api(1);
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind control listener");
    listener
        .set_nonblocking(true)
        .expect("nonblocking listener");
    let control_port = listener.local_addr().expect("control addr").port();
    let home = std::env::temp_dir().join(format!(
        "weir-token-delay-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let sup = build_stress_supervisor(&home, api_port, control_port);
    let sup_thread = std::thread::Builder::new()
        .name("delayed-request-supervisor".into())
        .spawn(move || sup.run(listener))
        .expect("spawn supervisor");

    // Connect first and delay the request bytes so the supervisor accepts the
    // socket before anything is readable; this exposes inherited non-blocking
    // sockets on Windows.
    let mut stream = TcpStream::connect(("127.0.0.1", control_port)).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("read timeout");
    std::thread::sleep(Duration::from_millis(80));
    let request = RpcRequest {
        v: CONTRACT_VERSION,
        id: 1,
        auth: "stress-cli-token".to_string(),
        op: "snapshot".to_string(),
        params: json!({}),
        source: "ui".to_string(),
    };
    let mut line = serde_json::to_string(&request).expect("serialize request");
    line.push('\n');
    stream.write_all(line.as_bytes()).expect("write request");
    stream.flush().expect("flush request");
    let mut reader = BufReader::new(stream);
    let response_line =
        weir_contract::read_bounded_rpc_line(&mut reader, weir_contract::MAX_RPC_RESPONSE_BYTES)
            .expect("read bounded response");
    assert!(
        response_line.len() <= weir_contract::MAX_RPC_RESPONSE_BYTES,
        "response line must stay within the RPC bound"
    );
    assert!(
        response_line.ends_with('\n'),
        "response line must be newline-terminated"
    );
    assert!(
        response_line.trim_start().starts_with('{'),
        "response payload must be a JSON object"
    );
    let response: RpcResponse = serde_json::from_str(&response_line).expect("parse response");
    assert!(!response.ok);
    assert_eq!(
        response.error.as_ref().map(|e| e.code.as_str()),
        Some("UNAUTHORIZED")
    );

    let shutdown = rpc_call_from(
        control_port,
        "stress-token",
        2,
        "shutdown",
        json!({}),
        Duration::from_secs(2),
        "ui",
    )
    .expect("shutdown rpc");
    assert!(shutdown.ok);
    sup_thread.join().expect("join supervisor");
    stop_api.store(true, Ordering::Release);
    api_thread.join().expect("join fake api");
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn oversized_mihomo_log_is_rotated_or_bounded() {
    let home = unique_test_home("log-bound");
    let path = home.join("mihomo.log");
    fs::create_dir_all(&home).unwrap();
    std::fs::write(&path, vec![b'a'; 2048]).unwrap();
    bound_log_file(&path, 512, 3);
    let base_len = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
    assert!(base_len <= 512, "base log must stay bounded");
    assert!(home.join("mihomo.log.1").exists());
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn mixed_port_selection_prefers_stable_default_and_steps_on_conflict() {
    let all_free = |_port: u16, _api: u16| true;
    let fallback = |_api: u16| Ok(60000);
    let first = select_mixed_port_with(None, 60001, all_free, fallback).expect("default port");
    assert_eq!(first.port, 17890);
    assert!(!first.fallback);
    assert_eq!(first.conflict, None);
    let second = select_mixed_port_with(None, 60001, all_free, fallback).expect("stable reuse");
    assert_eq!(second, first);

    let occupied_default = |port: u16, _api: u16| port != 17890;
    let stepped =
        select_mixed_port_with(None, 60001, occupied_default, fallback).expect("step port");
    assert_eq!(stepped.port, 17891);
    assert!(stepped.fallback);
    assert_eq!(stepped.conflict, None);
}

#[test]
fn fixed_mixed_port_binds_when_free_and_reports_conflict_on_occupation() {
    let all_free = |_port: u16, _api: u16| true;
    let fallback = |_api: u16| Ok(60000);
    let fixed =
        select_mixed_port_with(Some(54134), 60001, all_free, fallback).expect("fixed free port");
    assert_eq!(fixed.port, 54134);
    assert_eq!(fixed.preferred, Some(54134));
    assert!(!fixed.fallback);
    assert_eq!(fixed.conflict, None);

    let blocked = |port: u16, _api: u16| port != 54134 && port != 17890;
    let conflict =
        select_mixed_port_with(Some(54134), 60001, blocked, fallback).expect("conflict fallback");
    assert_eq!(conflict.port, 17891);
    assert_eq!(conflict.preferred, Some(54134));
    assert!(conflict.fallback);
    assert_eq!(conflict.conflict, Some(54134));
}

#[test]
fn bootstrap_selection_reuses_free_fixed_port_and_reports_occupied_conflict() {
    let home = unique_test_home("fixed-port-selection");
    let paths = RuntimePaths::new(&home);
    paths.ensure_dirs().unwrap();
    // The port must be released before selection probes it; another
    // process binding it in between is a small, bounded race.
    let probe = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let free_port = probe.local_addr().unwrap().port();
    drop(probe);
    fs::write(
        home.join("settings.json"),
        format!(r#"{{"preferred_mixed_port":{free_port}}}"#),
    )
    .unwrap();
    let (runtime, selection) =
        load_or_create_runtime_with_selection(&paths).expect("fixed selection");
    assert_eq!(runtime.mixed_port, free_port);
    assert_eq!(selection.port, free_port);
    assert_eq!(selection.preferred, Some(free_port));
    assert!(!selection.fallback);
    assert_eq!(selection.conflict, None);

    let occupied = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let occupied_port = occupied.local_addr().unwrap().port();
    fs::write(
        home.join("settings.json"),
        format!(r#"{{"preferred_mixed_port":{occupied_port}}}"#),
    )
    .unwrap();
    let (fallback_runtime, fallback_selection) =
        load_or_create_runtime_with_selection(&paths).expect("fallback selection");
    assert_ne!(fallback_runtime.mixed_port, occupied_port);
    assert_eq!(fallback_selection.preferred, Some(occupied_port));
    assert!(fallback_selection.fallback);
    assert_eq!(fallback_selection.conflict, Some(occupied_port));
    drop(occupied);
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn static_snapshot_keeps_nodes_when_core_is_paused_or_missing() {
    let home = unique_test_home("static-nodes");
    let mut sup = build_stress_supervisor(&home, 1, 1);
    sup.core_running = false;
    sup.healthy = false;
    fs::write(
        &sup.paths.effective_config,
        serde_json::to_vec(&json!({
            "proxies": [
                {"name": "Tokyo-01", "type": "trojan", "server": "a.example.test", "port": 443},
                {"name": "Osaka-02", "type": "ss", "server": "b.example.test", "port": 443}
            ],
            "proxy-groups": [
                {"name": "节点选择", "type": "Selector", "proxies": ["Tokyo-01", "Osaka-02"]}
            ]
        }))
        .unwrap(),
    )
    .unwrap();
    let snapshot = sup.snapshot();
    assert!(!snapshot.core_running);
    assert_eq!(snapshot.data.groups.len(), 1);
    assert_eq!(snapshot.data.groups[0].name, "节点选择");
    assert_eq!(snapshot.data.groups[0].now, "Tokyo-01");
    assert_eq!(snapshot.data.groups[0].nodes.len(), 2);
    assert!(snapshot.data.groups[0].nodes[0].active);
    assert_eq!(snapshot.data.groups[0].nodes[0].region, "JP");
    assert!(snapshot.data.nodes_revision > 0);
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn first_import_schedules_standby_core_but_manual_pause_is_respected() {
    let home = unique_test_home("standby-first-import");
    let mut sup = build_stress_supervisor(&home, 1, 1);
    sup.core_running = false;
    sup.healthy = false;
    let yaml = "proxies:\n  - { name: Tokyo-01, type: trojan, server: a.example.test, port: 443, password: p }\n";
    let cleaned = crate::subscription::clean_local_import(yaml).expect("clean local import");
    let composed = json!({
        "mixed-port": sup.runtime.mixed_port,
        "proxies": [{"name": "Tokyo-01", "type": "trojan", "server": "a.example.test", "port": 443}],
        "proxy-groups": [{"name": "Proxy", "type": "Selector", "proxies": ["Tokyo-01"]}]
    })
    .to_string();
    sup.finish_profile_job(
        ProfileJob::LocalImport {
            name: "first".to_string(),
            raw_yaml: yaml.to_string(),
            cleaned: cleaned.clone(),
        },
        Ok(PreparedConfig {
            text: composed.clone(),
            mixed_port: None,
        }),
    );
    assert!(sup.standby_core_pending_at.is_some());
    assert!(!sup.core_running);
    assert!(!sup.tun_enabled);
    let snapshot = sup.snapshot();
    assert!(!snapshot.system_proxy.owned_by_weir);
    assert!(!snapshot.tun.enabled);
    assert!(!snapshot.data.proxies.is_empty());
    assert_eq!(snapshot.subscriptions.notice_seq, 1);
    assert!(snapshot.subscriptions.last_notice.contains("1"));

    let second_home = unique_test_home("standby-paused");
    let mut paused = build_stress_supervisor(&second_home, 1, 1);
    paused.core_running = false;
    paused.healthy = false;
    paused.core_paused = true;
    paused.finish_profile_job(
        ProfileJob::LocalImport {
            name: "paused".to_string(),
            raw_yaml: yaml.to_string(),
            cleaned,
        },
        Ok(PreparedConfig {
            text: composed,
            mixed_port: None,
        }),
    );
    assert!(paused.standby_core_pending_at.is_none());
    assert!(!paused.core_running);
    paused.standby_core_pending_at = Some(Instant::now() - Duration::from_secs(1));
    paused.maybe_start_pending_standby_core();
    assert!(
        !paused.core_running,
        "manual pause must not auto-start core"
    );
    let _ = fs::remove_dir_all(&home);
    let _ = fs::remove_dir_all(&second_home);
}

#[test]
fn cached_mixed_port_ignores_disk_until_reload_and_refreshes_on_apply() {
    let home = std::env::temp_dir().join(format!(
        "weir-port-cache-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let mut sup = build_stress_supervisor(&home, 1, 1);
    sup.core_running = false;
    sup.healthy = false;
    sup.runtime.mixed_port = 12001;
    sup.effective_mixed_port = 12001;

    // A different valid override on disk must not be read by snapshot().
    fs::write(
        &sup.paths.override_json,
        r#"{"schema_version":1,"overrides":{"mixed-port":17999}}"#,
    )
    .unwrap();
    assert_eq!(sup.snapshot().mixed_port, 12001);

    // Even malformed bytes cannot affect snapshot(): that would require I/O.
    fs::write(&sup.paths.override_json, "{not valid json").unwrap();
    assert_eq!(sup.snapshot().mixed_port, 12001);

    // Completing a validated reload publishes the parsed override value.
    sup.finish_config_job(
        ConfigJobKind::Watch,
        Ok(PreparedConfig {
            text: "{\"mixed-port\":17999}".to_string(),
            mixed_port: Some(17999),
        }),
    );
    assert_eq!(sup.snapshot().mixed_port, 17999);

    // A rejected candidate keeps the last healthy cached port.
    sup.finish_config_job(
        ConfigJobKind::Watch,
        Err(ConfigIssueSnapshot {
            file: "override.json".to_string(),
            line: 1,
            column: 1,
            summary: "rejected".to_string(),
            detail: "invalid".to_string(),
        }),
    );
    assert_eq!(sup.snapshot().mixed_port, 17999);
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn subscription_proxy_tracks_healthy_core_and_effective_mixed_port() {
    let home = std::env::temp_dir().join(format!(
        "weir-sub-proxy-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let mut sup = build_stress_supervisor(&home, 1, 1);
    sup.effective_mixed_port = 18765;
    assert_eq!(
        sup.subscription_proxy().as_deref(),
        Some("http://127.0.0.1:18765")
    );
    sup.healthy = false;
    assert!(sup.subscription_proxy().is_none());
    sup.healthy = true;
    sup.core_running = false;
    assert!(sup.subscription_proxy().is_none());
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn watchdog_marks_core_unhealthy_and_schedules_bounded_restart() {
    let home = std::env::temp_dir().join(format!(
        "weir-watchdog-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let mut sup = build_stress_supervisor(&home, 1, 1);
    let mut child = Command::new("cmd")
        .args(["/C", "exit", "0"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn dummy child");
    let deadline = Instant::now() + Duration::from_secs(5);
    while child.try_wait().expect("poll dummy child").is_none() {
        assert!(
            Instant::now() < deadline,
            "dummy child did not exit in time"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    sup.child = Some(child);
    sup.core_running = true;
    sup.healthy = true;
    sup.check_core_watchdog();
    assert!(!sup.core_running);
    assert!(!sup.healthy);
    assert_eq!(sup.core_restart_attempts, 1);
    assert!(sup.next_core_restart_at.is_some());
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn resume_check_keeps_healthy_core_untouched_and_schedules_bounded_recovery_when_lost() {
    assert_eq!(
        classify_resume_health(true, true, false, false),
        ResumeHealth::Healthy
    );
    assert_eq!(
        classify_resume_health(false, true, false, false),
        ResumeHealth::CoreUnreachable
    );
    assert_eq!(
        classify_resume_health(true, false, false, false),
        ResumeHealth::MixedPortUnreachable
    );
    assert_eq!(
        classify_resume_health(true, true, true, false),
        ResumeHealth::TunRouteDown
    );

    let home = unique_test_home("resume-self-heal");
    let mut sup = build_stress_supervisor(&home, 1, 1);
    sup.core_running = true;
    sup.healthy = true;
    sup.tun_enabled = false;
    sup.next_core_restart_at = None;
    sup.core_restart_attempts = 0;
    let healthy = sup.apply_resume_health(ResumeHealth::Healthy);
    assert_eq!(healthy["status"], "healthy");
    assert_eq!(healthy["action"], "none");
    assert!(sup.core_running && sup.healthy);
    assert!(sup.next_core_restart_at.is_none());
    assert_eq!(sup.core_restart_attempts, 0);
    assert!(
        weir_contract::trajectory::snapshot()
            .iter()
            .any(|event| event.detail.contains("resume_check: healthy")),
        "healthy resume probe must record resume_check: healthy trajectory"
    );

    let lost = sup.apply_resume_health(ResumeHealth::CoreUnreachable);
    assert_eq!(lost["status"], "recovering");
    assert_eq!(lost["action"], "core_restart_scheduled");
    assert!(!sup.core_running);
    assert!(!sup.healthy);
    assert!(sup.next_core_restart_at.is_some());
    assert_eq!(sup.core_restart_attempts, 0);

    let duplicate = sup.apply_resume_health(ResumeHealth::MixedPortUnreachable);
    assert_eq!(duplicate["action"], "already_scheduled");
    assert_eq!(
        sup.core_restart_attempts, 0,
        "duplicate resume signals must not queue unbounded restarts"
    );
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn external_tun_conflict_gate_follows_coexist_preference_from_settings() {
    let adapters = vec!["Meta".to_string()];
    let home = unique_test_home("coexist-setting");
    fs::create_dir_all(&home).unwrap();
    let default_ignore = Supervisor::ignore_external_tun_conflict_setting(&home);
    assert!(!default_ignore);
    let blocked = Supervisor::external_tun_conflict_gate(&adapters, default_ignore)
        .expect_err("external adapter must block when preference is off");
    assert_eq!(blocked.code, "EXTERNAL_TUN_ACTIVE");
    fs::write(
        home.join("settings.json"),
        br#"{"ignore_external_tun_conflict":true}"#,
    )
    .unwrap();
    let enabled_ignore = Supervisor::ignore_external_tun_conflict_setting(&home);
    assert!(enabled_ignore);
    assert!(Supervisor::external_tun_conflict_gate(&adapters, enabled_ignore).is_ok());
    assert!(Supervisor::external_tun_conflict_gate(&[], false).is_ok());
    fs::write(home.join("settings.json"), b"{not valid json").unwrap();
    assert!(!Supervisor::ignore_external_tun_conflict_setting(&home));
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn stale_runtime_ports_are_replaced_when_occupied_after_reboot() {
    let home = unique_test_home("runtime-stale-ports");
    let paths = RuntimePaths::new(&home);
    paths.ensure_dirs().unwrap();
    let occupied_mixed = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let occupied_api = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let old_mixed = occupied_mixed.local_addr().unwrap().port();
    let old_api = occupied_api.local_addr().unwrap().port();
    let stale = RuntimeConfig {
        mixed_port: old_mixed,
        api_port: old_api,
        secret: "a".repeat(64),
    };
    fs::write(&paths.runtime_file, serde_json::to_vec(&stale).unwrap()).unwrap();
    let fresh = load_or_create_runtime(&paths).expect("runtime recovery");
    assert_ne!(fresh.mixed_port, old_mixed);
    assert_ne!(fresh.api_port, old_api);
    assert_ne!(fresh.mixed_port, fresh.api_port);
    assert!(runtime_ports_free(fresh.mixed_port, fresh.api_port));
    let persisted: RuntimeConfig =
        serde_json::from_slice(&fs::read(&paths.runtime_file).unwrap()).unwrap();
    assert_eq!(persisted.mixed_port, fresh.mixed_port);
    assert_eq!(persisted.api_port, fresh.api_port);
    drop(occupied_mixed);
    drop(occupied_api);
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn empty_subscription_table_does_not_restore_a_stale_last_good_backup() {
    let home = unique_test_home("stale-last-good-gate");
    let paths = RuntimePaths::new(&home);
    paths.ensure_dirs().unwrap();
    let yaml = "proxies:\n  - { name: stale, type: trojan, server: a.example.test, port: 443, password: p }\n";
    fs::write(paths.run.join("last-good-subscription.yaml"), yaml).unwrap();
    assert!(!paths.profile_yaml.exists());

    let subscriptions = SubscriptionManager::new(&paths);
    assert!(subscriptions.active_id().is_empty());
    assert!(subscriptions.snapshot().entries.is_empty());
    assert!(
        recover_active_profile(&paths, &subscriptions).is_none(),
        "an empty subscription table must not resurrect last-good data"
    );
    assert!(!paths.profile_yaml.exists());
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn last_good_backup_still_restores_when_subscription_state_exists() {
    let home = unique_test_home("last-good-gate-active");
    let paths = RuntimePaths::new(&home);
    paths.ensure_dirs().unwrap();
    let yaml = "proxies:\n  - { name: active, type: trojan, server: a.example.test, port: 443, password: p }\n";
    fs::write(
        home.join("subscriptions.json"),
        br#"{"version":1,"active_id":"sub_a","entries":[{"id":"sub_a","name":"A","url":"https://sub.example.test/a"}]}"#,
    )
    .unwrap();
    fs::write(paths.run.join("last-good-subscription.yaml"), yaml).unwrap();

    let subscriptions = SubscriptionManager::new(&paths);
    assert_eq!(subscriptions.active_id(), "sub_a");
    assert!(recover_active_profile(&paths, &subscriptions).is_some());
    assert_eq!(fs::read_to_string(&paths.profile_yaml).unwrap(), yaml);
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn deleting_the_only_subscription_keeps_onboarding_after_supervisor_restart() {
    let home = unique_test_home("delete-last-ghost-profile");
    let paths = RuntimePaths::new(&home);
    paths.ensure_dirs().unwrap();
    let mut subscriptions = SubscriptionManager::new(&paths);
    let raw = "proxies:\n  - { name: only, type: trojan, server: a.example.test, port: 443, password: p }\n";
    let cleaned = subscriptions.prepare_local("only", raw).unwrap();
    subscriptions.commit_local("only", raw, &cleaned).unwrap();
    let id = subscriptions.active_id().to_string();
    fs::write(&paths.profile_yaml, cleaned.yaml.as_bytes()).unwrap();

    assert_eq!(subscriptions.delete(&id).unwrap().as_deref(), Some(""));
    assert!(!paths.profile_yaml.exists());
    assert!(!paths.run.join("last-good-subscription.yaml").exists());

    let restarted_subscriptions = SubscriptionManager::new(&paths);
    assert!(recover_active_profile(&paths, &restarted_subscriptions).is_none());
    let restarted = build_stress_supervisor(&home, 1, 1);
    let snapshot = restarted.snapshot();
    assert!(!snapshot.subscriptions.has_profile);
    assert!(snapshot.subscriptions.entries.is_empty());
    assert!(
        !snapshot.subscriptions.has_profile && snapshot.subscriptions.entries.is_empty(),
        "onboarding condition must hold after restart"
    );
    assert!(!paths.profile_yaml.exists());
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn profile_recovery_restores_from_saved_subscription_when_profile_is_corrupt() {
    let home = unique_test_home("profile-recovery");
    let paths = RuntimePaths::new(&home);
    paths.ensure_dirs().unwrap();
    let saved_dir = home.join("subscriptions");
    fs::create_dir_all(&saved_dir).unwrap();
    let yaml = "proxies:\n  - { name: ok, type: trojan, server: a.example.test, port: 443, password: p }\n";
    fs::write(saved_dir.join("sub_a.yaml"), yaml).unwrap();
    fs::write(
        home.join("subscriptions.json"),
        br#"{"version":1,"active_id":"sub_a","entries":[{"id":"sub_a","name":"A","url":"https://sub.example.test/a"}]}"#,
    )
    .unwrap();
    fs::write(&paths.profile_yaml, b"{truncated").unwrap();
    let subscriptions = SubscriptionManager::new(&paths);
    assert_eq!(subscriptions.active_id(), "sub_a");
    assert!(recover_active_profile(&paths, &subscriptions).is_some());
    assert_eq!(fs::read_to_string(&paths.profile_yaml).unwrap(), yaml);
    assert_eq!(
        fs::read(home.join("profile.yaml.corrupt")).unwrap(),
        b"{truncated"
    );
    assert!(recover_active_profile(&paths, &subscriptions).is_none());
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn cold_start_keeps_intact_profile_after_stale_control_runtime_and_metadata_damage() {
    let home = unique_test_home("cold-start-recovery");
    let paths = RuntimePaths::new(&home);
    paths.ensure_dirs().unwrap();
    let yaml = "proxies:\n  - { name: ok, type: trojan, server: a.example.test, port: 443, password: p }\n";
    fs::write(&paths.profile_yaml, yaml).unwrap();
    fs::write(
        home.join("settings.json"),
        br#"{"dark":true,"onboarding_skipped":true}"#,
    )
    .unwrap();
    let saved_dir = home.join("subscriptions");
    fs::create_dir_all(&saved_dir).unwrap();
    fs::write(saved_dir.join("sub_a.yaml"), yaml).unwrap();
    fs::write(home.join("subscriptions.json"), b"{truncated").unwrap();
    fs::write(&paths.manifest, b"{truncated").unwrap();
    let stale_control = ControlInfo {
        contract: CONTRACT_VERSION,
        port: 47811,
        token: "b".repeat(64),
        pid: std::process::id(),
        exe_path: r"C:\Old\Weir\bin\weir.exe".to_string(),
    };
    fs::write(
        &paths.control_file,
        serde_json::to_vec(&stale_control).unwrap(),
    )
    .unwrap();
    assert!(cleanup_stale_control_file(&paths.control_file));
    assert!(!paths.control_file.exists());

    let occupied_mixed = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let occupied_api = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let old_mixed = occupied_mixed.local_addr().unwrap().port();
    let old_api = occupied_api.local_addr().unwrap().port();
    fs::write(
        &paths.runtime_file,
        serde_json::json!({
            "mixed_port": old_mixed,
            "api_port": old_api,
            "secret": "c".repeat(64),
        })
        .to_string(),
    )
    .unwrap();
    let runtime = load_or_create_runtime(&paths).expect("fresh runtime ports");
    assert_ne!(runtime.mixed_port, old_mixed);
    assert_ne!(runtime.api_port, old_api);
    let manifest = load_or_bootstrap_manifest(&paths).expect("rebuilt manifest");
    assert_eq!(manifest.contract, CONTRACT_VERSION);
    assert_eq!(
        fs::read(home.join("manifest.json.corrupt")).unwrap(),
        b"{truncated"
    );
    let subscriptions = SubscriptionManager::new(&paths);
    let snapshot = subscriptions.snapshot();
    assert!(snapshot.has_profile);
    assert_eq!(subscriptions.active_id(), "sub_a");
    assert_eq!(snapshot.entries.len(), 1);
    assert!(snapshot.entries[0].has_saved);
    assert!(recover_active_profile(&paths, &subscriptions).is_none());
    assert_eq!(fs::read_to_string(&paths.profile_yaml).unwrap(), yaml);
    let settings: Value =
        serde_json::from_slice(&fs::read(home.join("settings.json")).unwrap()).unwrap();
    assert_eq!(settings["dark"], true);
    assert_eq!(settings["onboarding_skipped"], true);
    drop(occupied_mixed);
    drop(occupied_api);
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn desired_control_port_defaults_to_ephemeral_and_honors_override() {
    assert_eq!(desired_control_port(None), 0);
    assert_eq!(desired_control_port(Some("")), 0);
    assert_eq!(desired_control_port(Some("   ")), 0);
    assert_eq!(desired_control_port(Some("0")), 0);
    assert_eq!(desired_control_port(Some("not-a-port")), 0);
    assert_eq!(desired_control_port(Some(" 54321 ")), 54321);
}

#[test]
fn control_listener_binds_ephemeral_loopback_port_and_persists_owner_metadata() {
    let (listener, port) = bind_control_listener(desired_control_port(None)).expect("bind");
    assert_ne!(port, 0);
    let addr = listener.local_addr().expect("listener addr");
    assert!(addr.ip().is_loopback());
    drop(listener);

    let home = unique_test_home("control-meta");
    let paths = RuntimePaths::new(&home);
    paths.ensure_dirs().unwrap();
    let info = ControlInfo {
        contract: CONTRACT_VERSION,
        port,
        token: "a".repeat(64),
        pid: std::process::id(),
        exe_path: r"C:\Apps\Weir\bin\weir.exe".to_string(),
    };
    write_private_control_info(&paths.control_file, &info).unwrap();
    let parsed = weir_contract::read_control_info(&paths.control_file).expect("control reads");
    assert_eq!(parsed.port, port);
    assert_eq!(parsed.pid, std::process::id());
    assert_eq!(parsed.exe_path, info.exe_path);
    assert!(info.has_owner_metadata());
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn stale_control_file_is_cleaned_before_start_and_owned_file_removal_is_safe() {
    let home = unique_test_home("control-stale");
    let paths = RuntimePaths::new(&home);
    paths.ensure_dirs().unwrap();

    fs::write(&paths.control_file, b"not json").unwrap();
    assert!(cleanup_stale_control_file(&paths.control_file));
    assert!(!paths.control_file.exists());

    fs::write(
        &paths.control_file,
        br#"{"contract":1,"port":47811,"token":"legacy"}"#,
    )
    .unwrap();
    assert!(cleanup_stale_control_file(&paths.control_file));
    assert!(!paths.control_file.exists());

    let dead = ControlInfo {
        contract: CONTRACT_VERSION,
        port: 50000,
        token: "b".repeat(64),
        pid: u32::MAX,
        exe_path: r"C:\Apps\Weir\bin\weir.exe".to_string(),
    };
    write_private_control_info(&paths.control_file, &dead).unwrap();
    assert!(cleanup_stale_control_file(&paths.control_file));
    assert!(!paths.control_file.exists());

    assert!(control_record_is_stale(&dead, None));
    let live = ControlInfo {
        pid: 42,
        ..dead.clone()
    };
    assert!(!control_record_is_stale(
        &live,
        Some(r"c:/apps/weir/bin/WEIR.EXE")
    ));
    assert!(control_record_is_stale(&live, Some(r"C:\Other\weir.exe")));
    assert!(control_record_is_stale(
        &ControlInfo {
            port: 0,
            ..live.clone()
        },
        Some(r"C:\Apps\Weir\bin\weir.exe")
    ));

    let owned = ControlInfo {
        contract: CONTRACT_VERSION,
        port: 50001,
        token: "c".repeat(64),
        pid: std::process::id(),
        exe_path: r"C:\Apps\Weir\bin\weir.exe".to_string(),
    };
    write_private_control_info(&paths.control_file, &owned).unwrap();
    assert!(!remove_control_file_if_owned(
        &paths.control_file,
        std::process::id(),
        "wrong-token"
    ));
    assert!(paths.control_file.exists());
    assert!(remove_control_file_if_owned(
        &paths.control_file,
        std::process::id(),
        &owned.token
    ));
    assert!(!paths.control_file.exists());
    let _ = fs::remove_dir_all(&home);
}

#[cfg(target_os = "windows")]
#[test]
fn live_supervisor_control_record_is_not_treated_as_stale() {
    let home = unique_test_home("control-live");
    let paths = RuntimePaths::new(&home);
    paths.ensure_dirs().unwrap();
    let image = weir_contract::instance::process_image_path(std::process::id())
        .expect("current process image");
    let info = ControlInfo {
        contract: CONTRACT_VERSION,
        port: 50002,
        token: "d".repeat(64),
        pid: std::process::id(),
        exe_path: image,
    };
    write_private_control_info(&paths.control_file, &info).unwrap();
    assert!(!cleanup_stale_control_file(&paths.control_file));
    assert!(paths.control_file.exists());
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn apply_inflight_blocks_concurrent_profile_and_config_mutations() {
    let home = unique_test_home("apply-inflight");
    let mut sup = build_stress_supervisor(&home, 1, 1);
    assert!(!sup.apply_inflight());
    let request = |id: u64, op: &str, params: Value| RpcRequest {
        v: CONTRACT_VERSION,
        id,
        auth: "stress-token".to_string(),
        op: op.to_string(),
        params,
        source: "ui".to_string(),
    };

    sup.profile_apply_inflight = true;
    assert!(sup.apply_inflight());
    let blocked = [
        ("local_nodes_import", json!({ "text": "proxies: []" })),
        ("subscription_import_yaml", json!({ "yaml": "proxies: []" })),
        ("subscription_select", json!({ "id": "sub-1" })),
        ("revalidate_config", json!({})),
        ("config_patch", json!({ "partial": {} })),
        ("app_whitelist_set", json!({ "enabled": false, "apps": [] })),
        ("set_tun_enabled", json!({ "enabled": true })),
        ("set_core_enabled", json!({ "enabled": false })),
        ("switch_slot", json!({ "slot": "slot-a" })),
    ];
    for (index, (op, params)) in blocked.into_iter().enumerate() {
        let response = sup.execute_request(request(index as u64 + 1, op, params));
        assert!(
            !response.ok,
            "{op} must be rejected while an apply is inflight"
        );
        assert_eq!(
            response.error.as_ref().map(|error| error.code.as_str()),
            Some("SUBSCRIPTION_BUSY"),
            "{op}"
        );
    }

    sup.profile_apply_inflight = false;
    sup.config_apply_inflight = true;
    assert!(sup.apply_inflight());
    let response = sup.execute_request(request(50, "revalidate_config", json!({})));
    assert_eq!(
        response.error.as_ref().map(|error| error.code.as_str()),
        Some("SUBSCRIPTION_BUSY")
    );
    sup.spawn_active_config_worker(ConfigJobKind::Watch);
    assert!(sup.config_apply_inflight);
    sup.config_apply_inflight = false;
    assert!(!sup.apply_inflight());
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn update_tun_service_is_rejected_for_cli_and_mcp_but_allowed_for_ui() {
    let home = unique_test_home("tun-ui-only");
    let sup = build_stress_supervisor(&home, 1, 1);
    for op in [
        "install_tun_service",
        "uninstall_tun_service",
        "update_tun_service",
    ] {
        for source in ["cli", "mcp"] {
            let req = RpcRequest {
                v: CONTRACT_VERSION,
                id: 1,
                auth: "stress-cli-token".to_string(),
                op: op.to_string(),
                params: json!({}),
                source: source.to_string(),
            };
            let access = classify_op(&req.op, &req.params);
            let denied = sup
                .authorize(&req, access)
                .unwrap_or_else(|| panic!("{op} from {source} must be rejected"));
            assert!(!denied.ok);
            let error = denied.error.expect("error");
            assert_eq!(error.code, "UNAUTHORIZED");
            assert!(error.message.contains("UI-only"), "{}", error.message);
        }
    }
    let ui = RpcRequest {
        v: CONTRACT_VERSION,
        id: 2,
        auth: "stress-token".to_string(),
        op: "update_tun_service".to_string(),
        params: json!({}),
        source: "ui".to_string(),
    };
    let access = classify_op(&ui.op, &ui.params);
    assert!(
        sup.authorize(&ui, access).is_none(),
        "UI caller must pass the permission gate"
    );
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn node_detail_is_rejected_for_cli_and_mcp_but_allowed_for_ui() {
    let home = unique_test_home("node-detail-ui-only");
    let sup = build_stress_supervisor(&home, 1, 1);
    for source in ["cli", "mcp"] {
        let req = RpcRequest {
            v: CONTRACT_VERSION,
            id: 1,
            auth: "stress-cli-token".to_string(),
            op: "node_detail".to_string(),
            params: json!({"name": "node"}),
            source: source.to_string(),
        };
        let access = classify_op(&req.op, &req.params);
        let denied = sup
            .authorize(&req, access)
            .unwrap_or_else(|| panic!("node_detail from {source} must be rejected"));
        assert!(!denied.ok);
        let error = denied.error.expect("error");
        assert_eq!(error.code, "UNAUTHORIZED");
        assert!(error.message.contains("UI-only"), "{}", error.message);
    }
    let ui = RpcRequest {
        v: CONTRACT_VERSION,
        id: 2,
        auth: "stress-token".to_string(),
        op: "node_detail".to_string(),
        params: json!({"name": "node"}),
        source: "ui".to_string(),
    };
    let access = classify_op(&ui.op, &ui.params);
    assert!(
        sup.authorize(&ui, access).is_none(),
        "UI caller must pass the permission gate"
    );
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn startup_phase_timing_is_nonnegative_and_structured() {
    let timing = StartupPhaseTiming::from_millis(12, 34, 56).with_first_snapshot(7, 99);
    assert_eq!(timing.config_load_ms, 12);
    assert_eq!(timing.core_spawn_ms, 34);
    assert_eq!(timing.core_ready_ms, 56);
    assert_eq!(timing.first_snapshot_ms, 7);
    assert_eq!(timing.total_ready_ms, 99);
    assert_eq!(duration_ms(Duration::from_micros(999)), 0);
    assert_eq!(duration_ms(Duration::from_millis(15)), 15);
    let defaults = StartupPhaseTiming::default();
    assert_eq!(defaults.total_ready_ms, 0);
    assert!(defaults.total_ready_ms < u64::MAX);
    let summary = timing.summary();
    for key in [
        "config_load_ms=",
        "core_spawn_ms=",
        "core_ready_ms=",
        "first_snapshot_ms=",
        "total_ready_ms=",
    ] {
        assert!(summary.contains(key), "missing {key} in {summary}");
    }
}
