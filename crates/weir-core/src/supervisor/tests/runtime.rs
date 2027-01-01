#[cfg(test)]
use super::*;

#[test]
fn broken_local_yaml_import_is_rejected_without_touching_active_state() {
    let home = unique_test_home("local-yaml-broken");
    let mut sup = build_stress_supervisor(&home, 1, 1);
    let paths = sup.paths.clone();
    let active_profile = "proxies:\n  - { name: safe, type: trojan, server: safe.example.test, port: 443, password: p }\n";
    let active_effective = "{\"mixed-port\":53670,\"rules\":[\"MATCH,DIRECT\"]}";
    fs::write(&paths.profile_yaml, active_profile).unwrap();
    fs::write(&paths.effective_config, active_effective).unwrap();
    let before_profile = fs::read(&paths.profile_yaml).unwrap();
    let before_effective = fs::read(&paths.effective_config).unwrap();
    let response = sup.execute_request(RpcRequest {
        v: CONTRACT_VERSION,
        id: 1,
        auth: "stress-token".to_string(),
        op: "subscription_import_yaml".to_string(),
        params: json!({
            "name": "broken",
            "yaml": "proxies:\n  - { name: [broken"
        }),
        source: "ui".to_string(),
    });
    assert!(!response.ok);
    assert_eq!(
        response.error.as_ref().map(|error| error.code.as_str()),
        Some("CONFIG_REJECTED")
    );
    let message = response
        .error
        .map(|error| error.message)
        .unwrap_or_default();
    assert!(!message.is_empty());
    assert!(!message.contains("override.json"), "{message}");
    assert_eq!(fs::read(&paths.profile_yaml).unwrap(), before_profile);
    assert_eq!(fs::read(&paths.effective_config).unwrap(), before_effective);
    let snapshot = sup.snapshot();
    assert!(snapshot.core_running && snapshot.healthy);
    assert_eq!(snapshot.config.seq, 1);
    assert!(snapshot.subscriptions.last_notice_error);
    assert!(!snapshot.subscriptions.last_notice.contains("override.json"));
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn profile_hot_reload_failure_attributes_profile_and_restores_previous_files() {
    let home = unique_test_home("profile-reload-failed");
    let mut sup = build_stress_supervisor(&home, 1, 1);
    let paths = sup.paths.clone();
    let previous_profile = b"proxies:\n  - { name: safe, type: trojan, server: safe.example.test, port: 443, password: p }\n";
    let previous_effective = b"{\"mixed-port\":53670,\"rules\":[\"MATCH,DIRECT\"]}";
    let previous_last_good =
        b"{\"mixed-port\":53670,\"rules\":[\"MATCH,DIRECT\"],\"last_good\":true}";
    fs::write(&paths.profile_yaml, previous_profile).unwrap();
    fs::write(&paths.effective_config, previous_effective).unwrap();
    fs::write(&paths.last_good_config, previous_last_good).unwrap();
    let candidate_raw = "proxies:\n  - { name: candidate, type: trojan, server: candidate.example.test, port: 443, password: p }\n";
    let cleaned = crate::subscription::clean_local_import(candidate_raw).expect("clean candidate");
    let prepared = PreparedConfig {
        text: "{\"mixed-port\":53670,\"rules\":[\"MATCH,DIRECT\"]}".to_string(),
        mixed_port: None,
    };
    sup.finish_profile_job(
        ProfileJob::LocalImport {
            name: "candidate".to_string(),
            raw_yaml: candidate_raw.to_string(),
            cleaned,
        },
        Ok(prepared),
    );
    let issue = sup.config.error.clone().expect("hot reload issue");
    assert_eq!(issue.file, "profile.yaml");
    assert_ne!(issue.file, "override.json");
    assert!(
        issue
            .summary
            .contains(weir_text!("热载失败", "Hot reload failed")),
        "{}",
        issue.summary
    );
    assert!(issue.detail.contains("PUT /configs"), "{}", issue.detail);
    assert!(!issue.detail.contains("stress-secret"));
    assert_eq!(fs::read(&paths.profile_yaml).unwrap(), previous_profile);
    assert_eq!(
        fs::read(&paths.effective_config).unwrap(),
        previous_effective
    );
    assert_eq!(
        fs::read(&paths.last_good_config).unwrap(),
        previous_last_good
    );
    assert!(sup.core_running && sup.healthy);
    let snapshot = sup.snapshot();
    assert_eq!(
        snapshot
            .config
            .error
            .as_ref()
            .map(|issue| issue.file.as_str()),
        Some("profile.yaml")
    );
    assert!(snapshot.subscriptions.last_notice_error);
    assert!(!snapshot.subscriptions.last_notice.contains("override.json"));
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn live_override_reload_succeeds_without_interrupting_running_core() {
    let (api_port, _stats, stop_api, api_thread) = spawn_fake_mihomo_api(0);
    let home = unique_test_home("override-reload-live");
    let mut sup = build_stress_supervisor(&home, api_port, 1);
    let paths = sup.paths.clone();
    let composed =
        "{\"mixed-port\":53670,\"rules\":[\"DOMAIN-SUFFIX,corp.test,DIRECT\",\"MATCH,DIRECT\"]}";
    let prepared = PreparedConfig {
        text: composed.to_string(),
        mixed_port: None,
    };
    sup.finish_config_job(ConfigJobKind::Watch, Ok(prepared));
    assert!(sup.core_running && sup.healthy);
    assert!(sup.config.verified);
    assert!(sup.config.error.is_none());
    assert_eq!(sup.config.reload_count, 1);
    assert_eq!(sup.config.seq, 2);
    assert_eq!(
        fs::read_to_string(&paths.effective_config).unwrap(),
        composed
    );
    assert_eq!(
        fs::read_to_string(&paths.last_good_config).unwrap(),
        composed
    );
    stop_api.store(true, Ordering::Release);
    api_thread.join().expect("join fake api");
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn override_backup_write_failure_returns_error_for_patch_abort() {
    let home = unique_test_home("override-backup-fail");
    let paths = RuntimePaths::new(&home);
    paths.ensure_dirs().unwrap();
    let backup = crate::override_store::backup_path(&paths);
    fs::create_dir_all(&backup).unwrap();
    assert!(
        write_override_backup_file(&backup, "{}").is_err(),
        "a backup write failure must abort config_patch before replacing override.json"
    );
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn legacy_random_port_63990_migrates_to_default_17890_on_bootstrap() {
    let home = unique_test_home("legacy-port-migration");
    let paths = RuntimePaths::new(&home);
    paths.ensure_dirs().unwrap();
    let api_probe = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let api_port = api_probe.local_addr().unwrap().port();
    drop(api_probe);
    let legacy = RuntimeConfig {
        mixed_port: 63990,
        api_port,
        secret: "a".repeat(64),
    };
    fs::write(&paths.runtime_file, serde_json::to_vec(&legacy).unwrap()).unwrap();
    let (runtime, selection) =
        load_or_create_runtime_with_selection(&paths).expect("runtime migration");
    assert_eq!(runtime.mixed_port, 17890);
    assert_eq!(selection.port, 17890);
    assert_eq!(selection.preferred, None);
    assert!(!selection.fallback);
    assert_eq!(selection.conflict, None);
    assert_eq!(
        selection.legacy_port,
        Some(63990),
        "legacy mixed_port must stay available for owned sysproxy receipt matching"
    );
    let persisted: RuntimeConfig =
        serde_json::from_slice(&fs::read(&paths.runtime_file).unwrap()).unwrap();
    assert_eq!(persisted.mixed_port, 17890);
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn tun_active_profile_apply_rolls_back_when_staging_fails() {
    let (api_port, stats, stop_api, api_thread) = spawn_fake_mihomo_api(0);
    let home = unique_test_home("tun-profile-stage-failure");
    let mut sup = build_stress_supervisor(&home, api_port, 1);
    sup.tun_enabled = true;
    sup.tun_active_owner = true;
    let previous_profile = b"proxies:\n  - { name: safe, type: trojan, server: safe.example.test, port: 443, password: p }\n";
    let previous_effective = b"{\"mixed-port\":53670,\"rules\":[\"MATCH,DIRECT\"]}";
    let previous_last_good =
        b"{\"mixed-port\":53670,\"rules\":[\"MATCH,DIRECT\"],\"last_good\":true}";
    fs::write(&sup.paths.profile_yaml, previous_profile).unwrap();
    fs::write(&sup.paths.effective_config, previous_effective).unwrap();
    fs::write(&sup.paths.last_good_config, previous_last_good).unwrap();
    sup.tun_runtime_hook = Some(Box::new(|_path, _yaml, _port| {
        Err("simulated TUN staged reload failure".to_string())
    }));
    let raw = "proxies:\n  - { name: Tokyo-01, type: trojan, server: a.example.test, port: 443, password: p }\n";
    let cleaned = crate::subscription::clean_local_import(raw).expect("clean candidate");
    let composed = json!({
        "mixed-port": sup.runtime.mixed_port,
        "proxies": [{"name": "Tokyo-01", "type": "trojan", "server": "a.example.test", "port": 443}],
        "proxy-groups": [{"name": "Proxy", "type": "Selector", "proxies": ["Tokyo-01"]}]
    })
    .to_string();
    sup.finish_profile_job(
        ProfileJob::LocalImport {
            name: "reimport".to_string(),
            raw_yaml: raw.to_string(),
            cleaned,
        },
        Ok(PreparedConfig {
            text: composed,
            mixed_port: None,
        }),
    );
    assert_eq!(stats.config_puts.load(Ordering::SeqCst), 0);
    assert!(
        !sup.config.verified,
        "TUN staging failure must clear verified instead of reporting success"
    );
    let issue = sup
        .config
        .error
        .as_ref()
        .expect("TUN failure must write an error");
    assert!(
        issue
            .summary
            .contains("simulated TUN staged reload failure"),
        "{}",
        issue.summary
    );
    assert_eq!(fs::read(&sup.paths.profile_yaml).unwrap(), previous_profile);
    assert_eq!(
        fs::read(&sup.paths.effective_config).unwrap(),
        previous_effective
    );
    assert_eq!(
        fs::read(&sup.paths.last_good_config).unwrap(),
        previous_last_good
    );
    assert!(
        sup.snapshot().subscriptions.last_notice_error,
        "TUN staging rollback must surface a failure receipt"
    );
    stop_api.store(true, Ordering::Release);
    api_thread.join().expect("join fake api");
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn set_mode_recomposes_effective_and_last_good_mode() {
    let (api_port, _stats, stop_api, api_thread) = spawn_fake_mihomo_api(0);
    let home = unique_test_home("set-mode-persist");
    let mut sup = build_stress_supervisor(&home, api_port, 1);
    let effective = json!({
        "mixed-port": sup.runtime.mixed_port,
        "mode": "rule",
        "rules": ["MATCH,DIRECT"]
    })
    .to_string();
    fs::write(&sup.paths.effective_config, &effective).unwrap();
    fs::write(&sup.paths.last_good_config, &effective).unwrap();
    let response = sup.execute_request(RpcRequest {
        v: CONTRACT_VERSION,
        id: 1,
        auth: "stress-token".to_string(),
        op: "set_mode".to_string(),
        params: json!({ "mode": "direct" }),
        source: "ui".to_string(),
    });
    assert!(response.ok, "{:?}", response.error);
    assert_eq!(sup.mode, "direct");
    for path in [&sup.paths.effective_config, &sup.paths.last_good_config] {
        let value: Value = serde_json::from_slice(&fs::read(path).unwrap()).expect("JSON config");
        assert_eq!(value["mode"], json!("direct"), "{path:?}");
    }
    assert_eq!(
        fs::read_to_string(sup.paths.run.join(MODE_STATE_FILE)).unwrap(),
        "direct"
    );
    stop_api.store(true, Ordering::Release);
    api_thread.join().expect("join fake api");
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn tun_port_change_submits_new_mixed_port_to_service_runtime() {
    let home = unique_test_home("tun-port-change");
    let mut sup = build_stress_supervisor(&home, 61001, 1);
    sup.tun_enabled = true;
    sup.tun_active_owner = true;
    sup.effective_mixed_port = 27890;
    sup.runtime.mixed_port = 27890;
    let effective = "{\"mixed-port\":27890,\"rules\":[\"MATCH,DIRECT\"]}\n";
    fs::write(&sup.paths.effective_config, effective).unwrap();
    let captured: Arc<std::sync::Mutex<Vec<(String, u16)>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let captured_for_hook = Arc::clone(&captured);
    sup.tun_runtime_hook = Some(Box::new(move |_path, yaml, port| {
        captured_for_hook
            .lock()
            .expect("capture lock")
            .push((yaml.to_string(), port));
        Ok(())
    }));
    sup.apply_tun_runtime_after_port_change()
        .expect("TUN runtime port apply");
    let seen = captured.lock().expect("capture lock");
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].1, 27890);
    assert!(seen[0].0.contains("\"mixed-port\":27890"));
    assert!(sup.tun_last_error.is_empty());
    assert_eq!(
        sup.snapshot().supervisor_version,
        weir_contract::build_info::DISPLAY_VERSION
    );
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn tun_port_change_failure_surfaces_error_and_keeps_last_error() {
    let home = unique_test_home("tun-port-failure");
    let mut sup = build_stress_supervisor(&home, 61002, 1);
    sup.tun_enabled = true;
    sup.tun_active_owner = true;
    sup.effective_mixed_port = 27891;
    fs::write(
        &sup.paths.effective_config,
        "{\"mixed-port\":27891,\"rules\":[\"MATCH,DIRECT\"]}\n",
    )
    .unwrap();
    sup.tun_runtime_hook = Some(Box::new(|_path, _yaml, _port| {
        Err("simulated TUN staged reload failure".to_string())
    }));
    let err = sup
        .apply_tun_runtime_after_port_change()
        .expect_err("TUN reload failure");
    assert_eq!(err.code, "TUN_STAGE_FAILED");
    assert_eq!(sup.tun_last_error, "simulated TUN staged reload failure");
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn tun_active_pipeline_config_disables_client_hot_reload() {
    let home = unique_test_home("tun-pipeline-core-running");
    let mut sup = build_stress_supervisor(&home, 61003, 1);
    assert!(sup.pipeline_config(true).core_running);
    sup.tun_enabled = true;
    sup.tun_active_owner = true;
    assert!(
        !sup.pipeline_config(true).core_running,
        "TUN-hosted core must never receive a client-path config PUT"
    );
    sup.tun_active_owner = false;
    assert!(sup.pipeline_config(true).core_running);
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn tun_active_profile_apply_stages_service_config_without_client_put() {
    let (api_port, stats, stop_api, api_thread) = spawn_fake_mihomo_api(0);
    let home = unique_test_home("tun-profile-stage-only");
    let mut sup = build_stress_supervisor(&home, api_port, 1);
    sup.tun_enabled = true;
    sup.tun_active_owner = true;
    let staged = Arc::new(std::sync::Mutex::new(Vec::<(
        std::path::PathBuf,
        String,
        u16,
    )>::new()));
    let staged_hook = Arc::clone(&staged);
    sup.tun_runtime_hook = Some(Box::new(move |path, yaml, port| {
        staged_hook
            .lock()
            .expect("stage lock")
            .push((path.to_path_buf(), yaml.to_string(), port));
        Ok(())
    }));
    let raw = "proxies:\n  - { name: Tokyo-01, type: trojan, server: a.example.test, port: 443, password: p }\n";
    let cleaned = crate::subscription::clean_local_import(raw).expect("clean candidate");
    let composed = json!({
        "mixed-port": sup.runtime.mixed_port,
        "proxies": [{"name": "Tokyo-01", "type": "trojan", "server": "a.example.test", "port": 443}],
        "proxy-groups": [{"name": "Proxy", "type": "Selector", "proxies": ["Tokyo-01"]}]
    })
    .to_string();
    sup.finish_profile_job(
        ProfileJob::LocalImport {
            name: "reimport".to_string(),
            raw_yaml: raw.to_string(),
            cleaned,
        },
        Ok(PreparedConfig {
            text: composed.clone(),
            mixed_port: None,
        }),
    );
    assert_eq!(
        stats.config_puts.load(Ordering::SeqCst),
        0,
        "TUN-active profile apply must not PUT the client config path"
    );
    let staged = staged.lock().expect("stage lock");
    assert_eq!(staged.len(), 1, "TUN runtime must be staged exactly once");
    assert_eq!(staged[0].0, sup.paths.effective_config);
    assert!(staged[0].1.contains("Tokyo-01"));
    assert_eq!(staged[0].2, sup.effective_mixed_port);
    drop(staged);
    assert_eq!(
        fs::read_to_string(&sup.paths.effective_config).unwrap(),
        composed
    );
    assert!(sup.config.verified);
    assert!(sup.config.error.is_none());
    assert!(sup.snapshot().subscriptions.has_profile);
    assert!(sup.tun_last_error.is_empty());
    stop_api.store(true, Ordering::Release);
    api_thread.join().expect("join fake api");
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn tun_delete_last_profile_disables_tun_and_reimport_succeeds() {
    let (api_port, stats, stop_api, api_thread) = spawn_fake_mihomo_api(0);
    let home = unique_test_home("tun-delete-reimport");
    let mut sup = build_stress_supervisor(&home, api_port, 1);
    let raw = "proxies:\n  - { name: Only-01, type: trojan, server: a.example.test, port: 443, password: p }\n";
    let cleaned = sup
        .subscriptions
        .prepare_local("only", raw)
        .expect("prepare local");
    sup.subscriptions
        .commit_local("only", raw, &cleaned)
        .expect("commit local");
    fs::write(&sup.paths.profile_yaml, cleaned.yaml.as_bytes()).unwrap();
    let id = sup.subscriptions.snapshot().entries[0].id.clone();
    sup.tun_enabled = true;
    sup.tun_active_owner = true;
    sup.tun_core_pid = Some(4242);
    let disable_calls = Arc::new(AtomicUsize::new(0));
    let disable_count = Arc::clone(&disable_calls);
    sup.tun_disable_hook = Some(Box::new(move || {
        disable_count.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }));
    let stage_calls = Arc::new(AtomicUsize::new(0));
    let stage_count = Arc::clone(&stage_calls);
    sup.tun_runtime_hook = Some(Box::new(move |_path, _yaml, _port| {
        stage_count.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }));

    let response = sup.execute_request(RpcRequest {
        v: CONTRACT_VERSION,
        id: 1,
        auth: "stress-token".to_string(),
        op: "subscription_delete".to_string(),
        params: json!({ "id": id }),
        source: "ui".to_string(),
    });
    assert!(response.ok, "{:?}", response.error);
    assert_eq!(disable_calls.load(Ordering::SeqCst), 1);
    assert_eq!(stage_calls.load(Ordering::SeqCst), 0);
    assert!(!sup.tun_enabled);
    assert!(!sup.tun_active_owner);
    assert!(sup.tun_core_pid.is_none());
    assert!(!sup.paths.profile_yaml.exists());
    let snapshot = sup.snapshot();
    assert!(snapshot.subscriptions.entries.is_empty());
    assert!(!snapshot.subscriptions.has_profile);
    assert!(!snapshot.tun.enabled);

    let raw_again = "proxies:\n  - { name: Again-01, type: trojan, server: b.example.test, port: 443, password: p }\n";
    let cleaned_again = crate::subscription::clean_local_import(raw_again).expect("clean again");
    let composed_again = json!({
        "mixed-port": sup.runtime.mixed_port,
        "proxies": [{"name": "Again-01", "type": "trojan", "server": "b.example.test", "port": 443}],
        "proxy-groups": [{"name": "Proxy", "type": "Selector", "proxies": ["Again-01"]}]
    })
    .to_string();
    sup.finish_profile_job(
        ProfileJob::LocalImport {
            name: "again".to_string(),
            raw_yaml: raw_again.to_string(),
            cleaned: cleaned_again,
        },
        Ok(PreparedConfig {
            text: composed_again.clone(),
            mixed_port: None,
        }),
    );
    assert_eq!(
        stats.config_puts.load(Ordering::SeqCst),
        1,
        "reimport must hot reload the normal core after TUN is disabled"
    );
    assert_eq!(stage_calls.load(Ordering::SeqCst), 0);
    assert_eq!(disable_calls.load(Ordering::SeqCst), 1);
    assert!(!sup.tun_enabled);
    assert!(sup.paths.profile_yaml.exists());
    assert_eq!(
        fs::read_to_string(&sup.paths.effective_config).unwrap(),
        composed_again
    );
    let snapshot = sup.snapshot();
    assert_eq!(snapshot.subscriptions.entries.len(), 1);
    assert!(snapshot.subscriptions.has_profile);
    assert!(sup.config.verified);
    stop_api.store(true, Ordering::Release);
    api_thread.join().expect("join fake api");
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn after_delete_config_job_disables_tun_without_staging_empty_config() {
    let (api_port, stats, stop_api, api_thread) = spawn_fake_mihomo_api(0);
    let home = unique_test_home("after-delete-tun-disabled");
    let mut sup = build_stress_supervisor(&home, api_port, 1);
    sup.tun_enabled = true;
    sup.tun_active_owner = true;
    sup.tun_core_pid = Some(777);
    let disable_calls = Arc::new(AtomicUsize::new(0));
    let disable_count = Arc::clone(&disable_calls);
    sup.tun_disable_hook = Some(Box::new(move || {
        disable_count.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }));
    let stage_calls = Arc::new(AtomicUsize::new(0));
    let stage_count = Arc::clone(&stage_calls);
    sup.tun_runtime_hook = Some(Box::new(move |_path, _yaml, _port| {
        stage_count.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }));
    sup.finish_config_job(
        ConfigJobKind::AfterDelete,
        Ok(PreparedConfig {
            text: "{\"mixed-port\":53670,\"rules\":[\"MATCH,DIRECT\"]}".to_string(),
            mixed_port: None,
        }),
    );
    assert_eq!(disable_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        stats.config_puts.load(Ordering::SeqCst),
        0,
        "no profile delete may push an empty config to a live TUN core"
    );
    assert_eq!(stage_calls.load(Ordering::SeqCst), 0);
    assert!(!sup.tun_enabled);
    assert!(!sup.tun_active_owner);
    assert!(sup.tun_core_pid.is_none());
    assert!(sup.config.verified);
    assert!(sup.config.error.is_none());
    stop_api.store(true, Ordering::Release);
    api_thread.join().expect("join fake api");
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn ordinary_delete_last_profile_and_reimport_use_client_hot_reload() {
    let (api_port, stats, stop_api, api_thread) = spawn_fake_mihomo_api(0);
    let home = unique_test_home("ordinary-delete-reimport");
    let mut sup = build_stress_supervisor(&home, api_port, 1);
    assert!(!sup.tun_enabled);
    let raw = "proxies:\n  - { name: Normal-01, type: trojan, server: a.example.test, port: 443, password: p }\n";
    let cleaned = sup
        .subscriptions
        .prepare_local("normal", raw)
        .expect("prepare local");
    sup.subscriptions
        .commit_local("normal", raw, &cleaned)
        .expect("commit local");
    fs::write(&sup.paths.profile_yaml, cleaned.yaml.as_bytes()).unwrap();
    let id = sup.subscriptions.snapshot().entries[0].id.clone();
    let deleted = sup.subscriptions.delete(&id).expect("delete last profile");
    assert_eq!(deleted.as_deref(), Some(""));
    assert!(sup.paths.active_profile().is_none());
    sup.finish_config_job(
        ConfigJobKind::AfterDelete,
        Ok(PreparedConfig {
            text: "{\"mixed-port\":53670,\"rules\":[\"MATCH,DIRECT\"]}".to_string(),
            mixed_port: None,
        }),
    );
    assert_eq!(stats.config_puts.load(Ordering::SeqCst), 1);
    assert!(sup.config.verified);
    assert!(!sup.snapshot().subscriptions.has_profile);

    let raw_again = "proxies:\n  - { name: Normal-02, type: trojan, server: b.example.test, port: 443, password: p }\n";
    let cleaned_again = crate::subscription::clean_local_import(raw_again).expect("clean again");
    let composed_again = json!({
        "mixed-port": sup.runtime.mixed_port,
        "proxies": [{"name": "Normal-02", "type": "trojan", "server": "b.example.test", "port": 443}],
        "proxy-groups": [{"name": "Proxy", "type": "Selector", "proxies": ["Normal-02"]}]
    })
    .to_string();
    sup.finish_profile_job(
        ProfileJob::LocalImport {
            name: "normal-again".to_string(),
            raw_yaml: raw_again.to_string(),
            cleaned: cleaned_again,
        },
        Ok(PreparedConfig {
            text: composed_again.clone(),
            mixed_port: None,
        }),
    );
    assert_eq!(stats.config_puts.load(Ordering::SeqCst), 2);
    assert!(sup.config.verified);
    assert!(!sup.tun_enabled);
    assert!(sup.paths.profile_yaml.exists());
    let snapshot = sup.snapshot();
    assert_eq!(snapshot.subscriptions.entries.len(), 1);
    assert!(snapshot.subscriptions.has_profile);
    stop_api.store(true, Ordering::Release);
    api_thread.join().expect("join fake api");
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn service_not_installed_guard_is_actionable_blocks_pipe_probe() {
    let home = unique_test_home("tun-not-installed-guard");
    let mut sup = build_stress_supervisor(&home, 1, 1);
    let scm = tun::ScmState::default();
    let alignment = tun::evaluate_alignment(
        false,
        false,
        None,
        None,
        None,
        tun::BUNDLED_TUN_SERVICE_VERSION,
    );
    let err = sup
        .guard_tun_service_for_enable(scm, &alignment)
        .expect_err("missing service must be rejected before any pipe probe");
    assert_eq!(err.code, "TUN_SERVICE_NOT_INSTALLED");
    assert!(
        err.message.contains(weir_text!("安装", "install")),
        "{}",
        err.message
    );
    assert!(
        err.message.contains("设置") || err.message.contains("Settings"),
        "{}",
        err.message
    );
    assert!(!sup.tun_enabled);
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn stale_tun_service_hash_mismatch_blocks_enable_and_startup_adoption() {
    let current = tun::ServiceProtocolInfo {
        build_version: tun::BUNDLED_TUN_SERVICE_VERSION.to_string(),
        epoch: tun::PROTOCOL_EPOCH,
        revision: tun::MIN_SERVICE_REVISION,
        min_client_revision: 2,
        binary_sha256: "same".to_string(),
        seed_and_remote_provider: true,
    };
    let stale = tun::evaluate_alignment(
        true,
        true,
        Some(&current),
        Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
        Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
        tun::BUNDLED_TUN_SERVICE_VERSION,
    );
    assert!(stale.upgrade_required, "{}", stale.detail);
    assert!(stale.detail.contains("differs"), "{}", stale.detail);
    assert!(!tun_core_adoption_allowed(&stale));
    let error = tun_service_upgrade_error(&stale).expect("stale service must be rejected");
    assert_eq!(error.code, "TUN_SERVICE_UNAVAILABLE");
    assert_eq!(error.message, tun::service_upgrade_required_message());
    assert!(
        error.message.contains("更新服务") || error.message.contains("Update service"),
        "{}",
        error.message
    );

    let home = unique_test_home("tun-hash-mismatch");
    let mut sup = build_stress_supervisor(&home, 1, 1);
    sup.core_running = true;
    sup.healthy = true;
    sup.tun_enabled = false;
    let scm = tun::ScmState {
        installed: true,
        running: true,
        pid: None,
    };
    let err = sup
        .guard_tun_service_for_enable(scm, &stale)
        .expect_err("stale installed service must not start");
    assert_eq!(err.code, "TUN_SERVICE_UNAVAILABLE");
    assert!(sup.tun_service_upgrade_required);
    assert!(sup.tun_service_alignment.contains("differs"));
    assert!(!sup.tun_enabled, "rejected enable must not mark TUN active");

    let aligned = tun::evaluate_alignment(
        true,
        true,
        Some(&current),
        Some("same"),
        Some("same"),
        tun::BUNDLED_TUN_SERVICE_VERSION,
    );
    assert!(!aligned.upgrade_required, "{}", aligned.detail);
    assert!(tun_core_adoption_allowed(&aligned));
    assert!(tun_service_upgrade_error(&aligned).is_none());
    sup.guard_tun_service_for_enable(scm, &aligned)
        .expect("aligned service passes enable guard");
    assert!(!sup.tun_service_upgrade_required);
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn legacy_tun_service_without_capability_blocks_enable_with_bilingual_guidance() {
    let home = unique_test_home("tun-legacy-capability");
    let mut sup = build_stress_supervisor(&home, 1, 1);
    sup.core_running = true;
    sup.healthy = true;
    sup.tun_enabled = false;
    let scm = tun::ScmState {
        installed: true,
        running: true,
        pid: None,
    };
    let legacy = tun::ServiceProtocolInfo {
        build_version: tun::BUNDLED_TUN_SERVICE_VERSION.to_string(),
        epoch: tun::PROTOCOL_EPOCH,
        revision: 6,
        min_client_revision: 2,
        binary_sha256: String::new(),
        seed_and_remote_provider: false,
    };
    let stale = tun::evaluate_alignment(
        true,
        true,
        Some(&legacy),
        None,
        Some("bundled-sha"),
        tun::BUNDLED_TUN_SERVICE_VERSION,
    );
    assert!(stale.upgrade_required, "{}", stale.detail);
    let err = sup
        .guard_tun_service_for_enable(scm, &stale)
        .expect_err("legacy service must block enable without disk hash access");
    assert_eq!(err.code, "TUN_SERVICE_UNAVAILABLE");
    assert_eq!(err.message, tun::service_upgrade_required_message());
    assert!(sup.tun_service_upgrade_required);
    assert!(!sup.tun_enabled, "rejected enable must not mark TUN active");

    let current = tun::ServiceProtocolInfo {
        build_version: tun::BUNDLED_TUN_SERVICE_VERSION.to_string(),
        epoch: tun::PROTOCOL_EPOCH,
        revision: 6,
        min_client_revision: 2,
        binary_sha256: "bundled-sha".to_string(),
        seed_and_remote_provider: true,
    };
    let aligned = tun::evaluate_alignment(
        true,
        true,
        Some(&current),
        None,
        Some("bundled-sha"),
        tun::BUNDLED_TUN_SERVICE_VERSION,
    );
    assert!(!aligned.upgrade_required, "{}", aligned.detail);
    sup.guard_tun_service_for_enable(scm, &aligned)
        .expect("capable service must pass enable guard");
    assert!(!sup.tun_service_upgrade_required);

    let legacy_error = tun::service_upgrade_required_error();
    sup.mark_tun_sync_failure(&legacy_error);
    assert!(sup.tun_service_upgrade_required);
    assert_eq!(sup.tun_last_error, tun::service_upgrade_required_message());
    assert!(
        !sup.tun_last_error.contains("copied asset")
            && !sup.tun_last_error.contains("remote provider")
    );
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn tun_service_update_pre_disable_and_finish_cleanup_converge_state() {
    let home = unique_test_home("tun-update-state");
    let mut sup = build_stress_supervisor(&home, 1, 1);
    sup.tun_enabled = true;
    sup.tun_active_owner = true;
    sup.tun_core_pid = Some(4242);
    fs::write(
        tun::session_path(&sup.paths),
        br#"{"generation":7,"token":"test-token"}"#,
    )
    .unwrap();
    let disable_calls = Arc::new(AtomicUsize::new(0));
    let disable_calls_hook = Arc::clone(&disable_calls);
    sup.tun_disable_hook = Some(Box::new(move || {
        disable_calls_hook.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }));
    let revision = sup.revision;
    sup.prepare_tun_service_update()
        .expect("pre-disable succeeds before update");
    assert_eq!(disable_calls.load(Ordering::SeqCst), 1);
    assert!(!sup.tun_enabled);
    assert!(!sup.tun_active_owner);
    assert_eq!(sup.tun_core_pid, None);
    assert!(!tun::session_path(&sup.paths).exists());
    assert!(sup.revision > revision);

    sup.tun_enabled = true;
    sup.tun_active_owner = true;
    sup.tun_core_pid = Some(5151);
    sup.tun_disable_hook = Some(Box::new(|| {
        Err(TunError::new("TUN_STOP_FAILED", "simulated stop failure"))
    }));
    let err = sup
        .prepare_tun_service_update()
        .expect_err("failed stop must abort update pre-disable");
    assert_eq!(err.code, "TUN_STOP_FAILED");
    assert!(sup.tun_enabled);
    assert!(sup.tun_active_owner);
    assert_eq!(sup.tun_core_pid, Some(5151));

    fs::write(
        tun::session_path(&sup.paths),
        br#"{"generation":8,"token":"stale-token"}"#,
    )
    .unwrap();
    sup.clear_tun_runtime_state();
    assert!(!sup.tun_enabled);
    assert!(!sup.tun_active_owner);
    assert_eq!(sup.tun_core_pid, None);
    assert!(!tun::session_path(&sup.paths).exists());

    let stale = tun::ServiceAlignment {
        upgrade_required: true,
        epoch: tun::PROTOCOL_EPOCH,
        installed_version: tun::BUNDLED_TUN_SERVICE_VERSION.to_string(),
        detail: "installed service binary differs from bundled bin/weir-tun-service.exe"
            .to_string(),
    };
    sup.tun_installed = true;
    sup.apply_tun_alignment(&stale);
    assert!(sup.tun_service_upgrade_required);
    assert_eq!(sup.tun_service_alignment, stale.detail);
    let aligned = tun::ServiceAlignment {
        upgrade_required: false,
        epoch: tun::PROTOCOL_EPOCH,
        installed_version: tun::BUNDLED_TUN_SERVICE_VERSION.to_string(),
        detail: "service matches bundled release".to_string(),
    };
    sup.apply_tun_alignment(&aligned);
    assert!(!sup.tun_service_upgrade_required);
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn audit_subject_redacts_subscription_edit_url_and_schedule_metadata() {
    let subject = audit_subject(
        "subscription_edit",
        &json!({
            "id": "sub",
            "remark": "primary",
            "url": "https://sub.example.test/api?token=must-not-leak"
        }),
    );
    assert_eq!(subject, "[redacted-url]");
    assert!(!subject.contains("must-not-leak"));
    assert_eq!(
        audit_subject(
            "subscription_set_auto",
            &json!({"id": "sub", "auto_interval_hours": 12})
        ),
        "subscription-schedule"
    );
}

#[test]
fn resume_check_and_due_subscription_refresh_converge_without_deadlock_and_keep_last_good() {
    use std::io::{Read, Write};

    let home = unique_test_home("resume-sub-refresh-race");
    let paths = RuntimePaths::new(&home);
    paths.ensure_dirs().expect("runtime dirs");
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind slow 500 server");
    let port = listener.local_addr().expect("slow server addr").port();
    let server = std::thread::spawn(move || {
        let Ok((mut stream, _)) = listener.accept() else {
            return;
        };
        let mut buf = [0u8; 1024];
        let _ = stream.read(&mut buf);
        std::thread::sleep(Duration::from_millis(250));
        let _ = stream.write_all(
            b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
    });

    let schedules = [
        (
            "sub12",
            12u16,
            "proxies:\n  - { name: n12, type: trojan, server: a.example.test, port: 443, password: p }\n",
        ),
        (
            "sub24",
            24u16,
            "proxies:\n  - { name: n24, type: trojan, server: b.example.test, port: 443, password: p }\n",
        ),
        (
            "sub72",
            72u16,
            "proxies:\n  - { name: n72, type: trojan, server: c.example.test, port: 443, password: p }\n",
        ),
    ];
    let entries: Vec<Value> = schedules
        .iter()
        .map(|(id, hours, _)| {
            json!({
                "id": id,
                "name": id,
                "url": format!("http://127.0.0.1:{port}/{id}.yaml"),
                "auto_update": true,
                "auto_interval_hours": hours,
                "last_success_unix": 0
            })
        })
        .collect();
    fs::create_dir_all(home.join("subscriptions")).expect("create subscription store dir");
    for (id, _, yaml) in schedules {
        fs::write(crate::subscription::saved_path(&home, id), yaml).expect("seed last-good");
    }
    fs::write(
        home.join("subscriptions.json"),
        serde_json::to_vec(&json!({
            "version": 1,
            "active_id": "sub12",
            "entries": entries
        }))
        .expect("encode store"),
    )
    .expect("write store");
    let profile_last_good = b"resume-last-good-profile";
    fs::write(&paths.profile_yaml, profile_last_good).expect("seed active profile");

    let mut sup = build_stress_supervisor(&home, 1, 1);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    let plan = sup.subscriptions.due_schedule_plan(now);
    assert_eq!(
        plan.iter().map(|(id, _)| id.as_str()).collect::<Vec<_>>(),
        vec!["sub12", "sub24", "sub72"]
    );
    assert_eq!(
        plan.iter().map(|(_, hours)| *hours).collect::<Vec<_>>(),
        vec![12, 24, 72]
    );

    sup.maybe_auto_refresh_subscription();
    assert!(
        sup.subscriptions.is_busy(),
        "scheduled refresh should be in flight while resume_check runs"
    );
    let resume = sup.reconcile_after_resume();
    assert_eq!(resume["status"], "recovering");
    assert_eq!(resume["action"], "core_restart_scheduled");
    assert!(sup.next_core_restart_at.is_some());

    let deadline = Instant::now() + Duration::from_secs(5);
    while sup.subscriptions.has_pending() {
        sup.harvest_subscription();
        if sup.subscriptions.has_pending() {
            assert!(
                Instant::now() < deadline,
                "resume_check and scheduled refresh must converge without deadlock"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    assert!(server.join().is_ok(), "local 500 server should finish");
    assert_eq!(
        fs::read(&paths.profile_yaml).expect("read active profile"),
        profile_last_good,
        "failed scheduled refresh must not overwrite the active last-good profile"
    );
    assert_eq!(
        fs::read(crate::subscription::saved_path(&home, "sub12")).expect("read saved subscription"),
        schedules[0].2.as_bytes(),
        "failed scheduled refresh must keep the saved last-good YAML"
    );
    let snapshot = sup.subscriptions.snapshot();
    assert_eq!(snapshot.active_id, "sub12");
    assert!(!snapshot.busy);
    assert!(
        snapshot.entries[0].last_error.contains("last-good")
            || snapshot.entries[0]
                .last_error
                .contains(weir_text!("上一份可用配置", "last-good")),
        "failure notice must mention last-good retention: {}",
        snapshot.entries[0].last_error
    );
    let stored: Value = serde_json::from_slice(
        &fs::read(home.join("subscriptions.json")).expect("read persisted store"),
    )
    .expect("parse persisted store");
    assert_eq!(stored["entries"][0]["auto_failures"], 1);
    assert!(
        stored["entries"][0]["last_auto_attempt_unix"]
            .as_u64()
            .unwrap_or(0)
            > 0
    );
    let _ = fs::remove_dir_all(&home);
}
