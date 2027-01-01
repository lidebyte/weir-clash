#[cfg(test)]
use super::*;

#[test]
fn stable_to_preview_switch_marks_switch_and_same_channel_stays_blocked() {
    let lang = weir_contract::build_info::LANG_CODE;
    let (pair, public_key) = test_keypair();
    let feed = MockFeed::start(|_| HashMap::new());
    let preview_ui = b"preview-ui-0.3.1-preview.2".to_vec();
    let older_preview_ui = b"preview-ui-0.3.1-preview.1".to_vec();
    let decoy_stable_ui = b"stable-ui-9.9.9".to_vec();
    publish_release(
        &feed,
        &pair,
        lang,
        "nightly",
        "0.3.1-preview.2",
        &preview_ui,
    );
    publish_release(
        &feed,
        &pair,
        lang,
        "nightly",
        "0.3.1-preview.1",
        &older_preview_ui,
    );
    publish_release(&feed, &pair, lang, "stable", "9.9.9", &decoy_stable_ui);
    let original = b"stable-ui-0.3.1".to_vec();

    // Explicit switch from a stable 0.3.1 build to preview 0.3.1-preview.2,
    // which is numerically lower than the running stable core.
    publish_release(
        &feed,
        &pair,
        lang,
        "nightly",
        "0.3.1-preview.2",
        &preview_ui,
    );
    let home = fresh_home("switch-stable-notify");
    let exe = seed_exe(&home, &original);
    let engine = engine_for(
        &feed,
        lang,
        &home,
        &exe,
        &public_key,
        "0.3.1",
        Some(UpdateTrack::Stable),
    );
    feed.clear_requests();
    assert_eq!(
        engine.check(UpdateTrack::Nightly, UpdateMode::Notify, None),
        CheckOutcome::Available {
            version: "0.3.1-preview.2".into(),
            channel_switch: true,
        }
    );
    assert_not_installed(&home, &exe, &original);
    let status = read_status_json(&home);
    assert_eq!(status["track"], "nightly");
    assert_eq!(status["status"], "available_switch");
    assert_eq!(status["detail"], "0.3.1-preview.2");
    let requests = feed.requests();
    assert!(
        requests
            .iter()
            .any(|path| path == &format!("/nightly/update-manifest-{lang}.json")),
        "switch must fetch the nightly manifest: {requests:?}"
    );
    assert!(
        requests
            .iter()
            .all(|path| !path.starts_with("/stable/") && !path.starts_with("/assets/stable/")),
        "switch to preview must never touch the stable feed: {requests:?}"
    );
    let _ = fs::remove_dir_all(&home);

    // Explicit switch to a numerically newer preview version installs in Auto.
    publish_release(
        &feed,
        &pair,
        lang,
        "nightly",
        "0.3.1-preview.1",
        &older_preview_ui,
    );
    let home = fresh_home("switch-stable-auto");
    let exe = seed_exe(&home, &original);
    let engine = engine_for(
        &feed,
        lang,
        &home,
        &exe,
        &public_key,
        "0.3.0",
        Some(UpdateTrack::Stable),
    );
    let outcome = engine.check_with_installer(
        UpdateTrack::Nightly,
        UpdateMode::Auto,
        None,
        simulated_replace(&exe),
    );
    assert_eq!(
        outcome,
        CheckOutcome::Ready {
            version: "0.3.1-preview.1".into(),
            channel_switch: true,
        }
    );
    assert_eq!(
        fs::read(&exe).expect("installed preview exe"),
        older_preview_ui
    );
    assert_eq!(
        fs::read(
            home.join("updater")
                .join("rollback")
                .join("0.3.0")
                .join("Weir.exe")
        )
        .expect("rollback package exe"),
        original
    );
    let guard = crate::boot_guard::load_state(&home);
    assert_eq!(guard.pending_version.as_deref(), Some("0.3.1-preview.1"));
    assert_eq!(guard.current_version, "0.3.0");
    let status = read_status_json(&home);
    assert_eq!(status["track"], "nightly");
    assert_eq!(status["status"], "ready_switch");
    assert_eq!(status["detail"], "0.3.1-preview.1");
    let _ = fs::remove_dir_all(&home);

    // Without a channel mismatch the same preview target stays blocked.
    publish_release(
        &feed,
        &pair,
        lang,
        "nightly",
        "0.3.1-preview.2",
        &preview_ui,
    );
    for current_track in [Some(UpdateTrack::Nightly), None] {
        for auto in [false, true] {
            let home = fresh_home("switch-stable-no-mismatch");
            let exe = seed_exe(&home, &original);
            let engine = engine_for(
                &feed,
                lang,
                &home,
                &exe,
                &public_key,
                "0.3.1",
                current_track,
            );
            let outcome = if auto {
                engine.check_with_installer(
                    UpdateTrack::Nightly,
                    UpdateMode::Auto,
                    None,
                    simulated_replace(&exe),
                )
            } else {
                engine.check(UpdateTrack::Nightly, UpdateMode::Notify, None)
            };
            assert_eq!(
                outcome,
                CheckOutcome::UpToDate {
                    latest: "0.3.1-preview.2".into(),
                },
                "same or unknown channel must not adopt preview over stable (auto={auto})"
            );
            assert_not_installed(&home, &exe, &original);
            let status = read_status_json(&home);
            assert_eq!(status["track"], "nightly");
            assert_eq!(status["status"], "up_to_date");
            let _ = fs::remove_dir_all(&home);
        }
    }
}

#[test]
fn preview_to_stable_switch_allows_lower_stable_and_keeps_all_validation_gates() {
    let lang = weir_contract::build_info::LANG_CODE;
    let other_lang = if lang == "zh" { "en" } else { "zh" };
    let (pair, public_key) = test_keypair();
    let feed = MockFeed::start(|_| HashMap::new());
    let stable_ui = b"stable-ui-0.3.1-fixture".to_vec();
    let (stable_path, stable_manifest) =
        publish_release(&feed, &pair, lang, "stable", "0.3.1", &stable_ui);
    let original = b"preview-ui-0.4.0-preview.1".to_vec();

    let home = fresh_home("switch-preview-notify");
    let exe = seed_exe(&home, &original);
    let engine = engine_for(
        &feed,
        lang,
        &home,
        &exe,
        &public_key,
        "0.4.0-preview.1",
        Some(UpdateTrack::Nightly),
    );
    feed.clear_requests();
    assert_eq!(
        engine.check(UpdateTrack::Stable, UpdateMode::Notify, None),
        CheckOutcome::Available {
            version: "0.3.1".into(),
            channel_switch: true,
        }
    );
    assert_not_installed(&home, &exe, &original);
    let status = read_status_json(&home);
    assert_eq!(status["track"], "stable");
    assert_eq!(status["status"], "available_switch");
    assert_eq!(status["detail"], "0.3.1");
    let requests = feed.requests();
    assert!(
        requests.iter().any(|path| path == &stable_path),
        "switch must fetch the stable manifest: {requests:?}"
    );
    assert!(
        requests
            .iter()
            .all(|path| !path.starts_with("/nightly/") && !path.starts_with("/assets/nightly/")),
        "switch to stable must never touch the nightly feed: {requests:?}"
    );
    let _ = fs::remove_dir_all(&home);

    // preview 0.3.1-preview.2 -> stable 0.3.1: Auto installs and records
    // the target track and switch status.
    let home = fresh_home("switch-preview-auto");
    let exe = seed_exe(&home, &original);
    let engine = engine_for(
        &feed,
        lang,
        &home,
        &exe,
        &public_key,
        "0.3.1-preview.2",
        Some(UpdateTrack::Nightly),
    );
    let outcome = engine.check_with_installer(
        UpdateTrack::Stable,
        UpdateMode::Auto,
        None,
        simulated_replace(&exe),
    );
    assert_eq!(
        outcome,
        CheckOutcome::Ready {
            version: "0.3.1".into(),
            channel_switch: true,
        }
    );
    assert_eq!(fs::read(&exe).expect("installed stable exe"), stable_ui);
    assert_eq!(
        fs::read(
            home.join("updater")
                .join("rollback")
                .join("0.3.1-preview.2")
                .join("Weir.exe")
        )
        .expect("rollback package exe"),
        original
    );
    let guard = crate::boot_guard::load_state(&home);
    assert_eq!(guard.pending_version.as_deref(), Some("0.3.1"));
    assert_eq!(guard.current_version, "0.3.1-preview.2");
    let status = read_status_json(&home);
    assert_eq!(status["track"], "stable");
    assert_eq!(status["status"], "ready_switch");
    assert_eq!(status["detail"], "0.3.1");
    let _ = fs::remove_dir_all(&home);

    // Equal version strings stay up to date even across channels.
    for auto in [false, true] {
        let home = fresh_home("switch-preview-equal");
        let exe = seed_exe(&home, &original);
        let engine = engine_for(
            &feed,
            lang,
            &home,
            &exe,
            &public_key,
            "0.3.1",
            Some(UpdateTrack::Nightly),
        );
        let outcome = if auto {
            engine.check_with_installer(
                UpdateTrack::Stable,
                UpdateMode::Auto,
                None,
                simulated_replace(&exe),
            )
        } else {
            engine.check(UpdateTrack::Stable, UpdateMode::Notify, None)
        };
        assert_eq!(
            outcome,
            CheckOutcome::UpToDate {
                latest: "0.3.1".into(),
            }
        );
        assert_not_installed(&home, &exe, &original);
        let status = read_status_json(&home);
        assert_eq!(status["track"], "stable");
        assert_eq!(status["status"], "up_to_date");
        let _ = fs::remove_dir_all(&home);
    }

    // An unknown running channel keeps the strict same-channel gate.
    let home = fresh_home("switch-preview-unknown");
    let exe = seed_exe(&home, &original);
    let engine = engine_for(
        &feed,
        lang,
        &home,
        &exe,
        &public_key,
        "0.4.0-preview.1",
        None,
    );
    assert_eq!(
        engine.check(UpdateTrack::Stable, UpdateMode::Notify, None),
        CheckOutcome::UpToDate {
            latest: "0.3.1".into(),
        }
    );
    assert_not_installed(&home, &exe, &original);
    let _ = fs::remove_dir_all(&home);

    // A tampered manifest signature must still reject the switch.
    let home = fresh_home("switch-preview-tampered-sig");
    let exe = seed_exe(&home, &original);
    let mut tampered = stable_manifest;
    tampered.push(b' ');
    feed.set_route(
        &format!("{stable_path}.minisig"),
        sign_bytes(&pair, &tampered).into_bytes(),
    );
    let engine = engine_for(
        &feed,
        lang,
        &home,
        &exe,
        &public_key,
        "0.4.0-preview.1",
        Some(UpdateTrack::Nightly),
    );
    match engine.check_with_installer(
        UpdateTrack::Stable,
        UpdateMode::Auto,
        None,
        simulated_replace(&exe),
    ) {
        CheckOutcome::Error(err) => {
            assert_eq!(err.kind, CheckErrorKind::SignatureRejected, "{err:?}");
            assert!(err.detail.contains("signature"), "{err:?}");
        }
        other => panic!("tampered switch manifest must be rejected: {other:?}"),
    }
    assert_not_installed(&home, &exe, &original);
    assert!(!engine.etag_path(UpdateTrack::Stable).exists());
    assert_eq!(read_status_json(&home)["status"], "signature_rejected");
    let _ = fs::remove_dir_all(&home);

    let rejection_cases: Vec<(&str, Vec<u8>, CheckErrorKind, &str)> = vec![
        (
            "min_contract",
            manifest_with_fields(
                "0.3.1",
                lang,
                UPDATE_MANIFEST_SCHEMA,
                UPDATE_CONTRACT_VERSION + 1,
                Some("stable"),
            ),
            CheckErrorKind::SourceRejected,
            "contract",
        ),
        (
            "language",
            manifest_with_fields(
                "0.3.1",
                other_lang,
                UPDATE_MANIFEST_SCHEMA,
                UPDATE_CONTRACT_VERSION,
                Some("stable"),
            ),
            CheckErrorKind::SourceRejected,
            "language mismatch",
        ),
    ];
    for (name, manifest, expected_kind, expected_detail) in rejection_cases {
        publish_fields_manifest(&feed, &pair, &stable_path, manifest);
        let home = fresh_home(&format!("switch-preview-reject-{name}"));
        let exe = seed_exe(&home, &original);
        let engine = engine_for(
            &feed,
            lang,
            &home,
            &exe,
            &public_key,
            "0.4.0-preview.1",
            Some(UpdateTrack::Nightly),
        );
        match engine.check_with_installer(
            UpdateTrack::Stable,
            UpdateMode::Auto,
            None,
            simulated_replace(&exe),
        ) {
            CheckOutcome::Error(err) => {
                assert_eq!(err.kind, expected_kind, "case {name}: {err:?}");
                assert!(err.detail.contains(expected_detail), "case {name}: {err:?}");
            }
            other => panic!("case {name} must be rejected: {other:?}"),
        }
        assert_not_installed(&home, &exe, &original);
        assert!(
            !engine.etag_path(UpdateTrack::Stable).exists(),
            "case {name} must not persist an ETag"
        );
        let _ = fs::remove_dir_all(&home);
    }

    publish_fields_manifest(
        &feed,
        &pair,
        &stable_path,
        manifest_with_fields(
            "0.3.1",
            lang,
            UPDATE_MANIFEST_SCHEMA,
            UPDATE_CONTRACT_VERSION,
            Some("nightly"),
        ),
    );
    let home = fresh_home("switch-preview-missing-stable");
    let exe = seed_exe(&home, &original);
    let engine = engine_for(
        &feed,
        lang,
        &home,
        &exe,
        &public_key,
        "0.4.0-preview.1",
        Some(UpdateTrack::Nightly),
    );
    assert_eq!(
        engine.check(UpdateTrack::Stable, UpdateMode::Notify, None),
        CheckOutcome::NoRelease,
        "a signed manifest without the requested channel must be an explicit no-release state"
    );
    assert_not_installed(&home, &exe, &original);
    assert!(!engine.etag_path(UpdateTrack::Stable).exists());
    let _ = fs::remove_dir_all(&home);

    let home = fresh_home("switch-preview-missing-feed");
    let exe = seed_exe(&home, &original);
    let missing_feed = UpdateEngine {
        home: home.clone(),
        feed_url: String::new(),
        feed_dev: None,
        feed_stable: Some(feed.url("/missing/update-manifest.json")),
        feed_nightly: None,
        current_version: "0.4.0-preview.1".into(),
        current_track: Some(UpdateTrack::Nightly),
        public_key: public_key.clone(),
        exe: exe.clone(),
    };
    assert_eq!(
        missing_feed.check(UpdateTrack::Stable, UpdateMode::Notify, None),
        CheckOutcome::NoRelease,
        "an unpublished feed must be an explicit no-release state"
    );
    let _ = fs::remove_dir_all(&home);

    // A blacklisted target version stays blocked even for an explicit switch.
    publish_release(&feed, &pair, lang, "stable", "0.3.1", &stable_ui);
    let home = fresh_home("switch-preview-blacklisted");
    let exe = seed_exe(&home, &original);
    let mut guard = crate::boot_guard::load_state(&home);
    guard.blacklist.push("0.3.1".into());
    crate::boot_guard::save_state(&home, &guard).expect("seed blacklist");
    let engine = engine_for(
        &feed,
        lang,
        &home,
        &exe,
        &public_key,
        "0.4.0-preview.1",
        Some(UpdateTrack::Nightly),
    );
    let outcome = engine.check_with_installer(
        UpdateTrack::Stable,
        UpdateMode::Auto,
        None,
        simulated_replace(&exe),
    );
    assert_eq!(
        outcome,
        CheckOutcome::UpToDate {
            latest: "0.3.1".into(),
        }
    );
    assert_not_installed(&home, &exe, &original);
    let status = read_status_json(&home);
    assert_eq!(status["track"], "stable");
    assert_eq!(status["status"], "blacklisted");
    assert_eq!(status["detail"], "0.3.1");
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn channel_switch_bypasses_stale_etag_while_same_channel_keeps_304() {
    let lang = weir_contract::build_info::LANG_CODE;
    let (pair, public_key) = test_keypair();
    let feed = MockFeed::start(|_| HashMap::new());
    let stable_ui = b"stable-ui-0.3.1-etag".to_vec();
    let preview_ui = b"preview-ui-0.3.1-preview.2-etag".to_vec();
    publish_release(&feed, &pair, lang, "stable", "0.3.1", &stable_ui);
    publish_release(
        &feed,
        &pair,
        lang,
        "nightly",
        "0.3.1-preview.2",
        &preview_ui,
    );
    let stable_manifest = feed
        .routes
        .lock()
        .unwrap()
        .get(&format!("/stable/update-manifest-{lang}.json"))
        .cloned()
        .expect("stable manifest route");
    let nightly_manifest = feed
        .routes
        .lock()
        .unwrap()
        .get(&format!("/nightly/update-manifest-{lang}.json"))
        .cloned()
        .expect("nightly manifest route");
    let stable_etag = mock_etag(&stable_manifest);
    let nightly_etag = mock_etag(&nightly_manifest);

    // Same-channel stable check persists the stable validator.
    let home = fresh_home("etag-switch-stable");
    let original = b"stable-ui-0.3.1".to_vec();
    let exe = seed_exe(&home, &original);
    let stable_engine = engine_for(
        &feed,
        lang,
        &home,
        &exe,
        &public_key,
        "0.3.1",
        Some(UpdateTrack::Stable),
    );
    feed.clear_requests();
    assert_eq!(
        stable_engine.check(UpdateTrack::Stable, UpdateMode::Notify, None),
        CheckOutcome::UpToDate {
            latest: "0.3.1".into(),
        }
    );
    assert_eq!(
        fs::read_to_string(stable_engine.etag_path(UpdateTrack::Stable))
            .expect("stable ETag persisted"),
        stable_etag
    );

    // A repeated same-channel check replays the ETag and keeps 304 behavior.
    feed.clear_requests();
    assert_eq!(
        stable_engine.check(UpdateTrack::Stable, UpdateMode::Notify, None),
        CheckOutcome::NotModified
    );
    assert_eq!(feed.if_none_match_headers(), vec![stable_etag.clone()]);
    assert_eq!(read_status_json(&home)["status"], "not_modified");

    // Even with a matching stored nightly validator, an explicit stable ->
    // preview switch must not send it: 304 would otherwise hide the switch.
    fs::create_dir_all(home.join("updater")).expect("create updater dir");
    fs::write(stable_engine.etag_path(UpdateTrack::Nightly), &nightly_etag)
        .expect("seed stale nightly ETag");
    feed.clear_requests();
    assert_eq!(
        stable_engine.check(UpdateTrack::Nightly, UpdateMode::Notify, None),
        CheckOutcome::Available {
            version: "0.3.1-preview.2".into(),
            channel_switch: true,
        }
    );
    let headers = feed.if_none_match_headers();
    assert!(
        headers.iter().all(|value| value.is_empty()),
        "channel switch must not replay stored validators: {headers:?}"
    );
    let status = read_status_json(&home);
    assert_eq!(status["track"], "nightly");
    assert_eq!(status["status"], "available_switch");

    // The switch check still persists the new ETag after full validation.
    fs::remove_file(stable_engine.etag_path(UpdateTrack::Nightly)).expect("remove seeded ETag");
    feed.clear_requests();
    assert_eq!(
        stable_engine.check(UpdateTrack::Nightly, UpdateMode::Notify, None),
        CheckOutcome::Available {
            version: "0.3.1-preview.2".into(),
            channel_switch: true,
        }
    );
    assert_eq!(
        fs::read_to_string(stable_engine.etag_path(UpdateTrack::Nightly))
            .expect("nightly ETag persisted after switch"),
        nightly_etag
    );
    let _ = fs::remove_dir_all(&home);

    // A stored stable validator must not mask an explicit preview -> stable switch.
    let home = fresh_home("etag-switch-preview");
    let preview_exe = b"preview-ui-0.4.0-preview.1".to_vec();
    let exe = seed_exe(&home, &preview_exe);
    let preview_engine = engine_for(
        &feed,
        lang,
        &home,
        &exe,
        &public_key,
        "0.4.0-preview.1",
        Some(UpdateTrack::Nightly),
    );
    fs::create_dir_all(home.join("updater")).expect("create updater dir");
    fs::write(preview_engine.etag_path(UpdateTrack::Stable), &stable_etag)
        .expect("seed stale stable ETag");
    feed.clear_requests();
    assert_eq!(
        preview_engine.check(UpdateTrack::Stable, UpdateMode::Notify, None),
        CheckOutcome::Available {
            version: "0.3.1".into(),
            channel_switch: true,
        }
    );
    let headers = feed.if_none_match_headers();
    assert!(
        headers.iter().all(|value| value.is_empty()),
        "preview -> stable switch must not replay stored validators: {headers:?}"
    );
    assert_eq!(
        fs::read_to_string(preview_engine.etag_path(UpdateTrack::Stable))
            .expect("stable ETag persisted after switch"),
        stable_etag
    );

    // Once the stable build runs, same-channel checks reuse the persisted
    // validator and return 304 again.
    let installed_stable = engine_for(
        &feed,
        lang,
        &home,
        &exe,
        &public_key,
        "0.3.1",
        Some(UpdateTrack::Stable),
    );
    feed.clear_requests();
    assert_eq!(
        installed_stable.check(UpdateTrack::Stable, UpdateMode::Notify, None),
        CheckOutcome::NotModified
    );
    assert_eq!(feed.if_none_match_headers(), vec![stable_etag.clone()]);
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn rollback_blocks_next_auto_check_by_blacklist_even_with_stale_etag() {
    let lang = weir_contract::build_info::LANG_CODE;
    let (pair, public_key) = test_keypair();
    let feed = MockFeed::start(|_| HashMap::new());
    let original = b"stable-ui-0.3.0-original".to_vec();
    let bad_ui = b"stable-ui-0.3.1-bad".to_vec();
    publish_release(&feed, &pair, lang, "stable", "0.3.1", &bad_ui);

    let home = fresh_home("rollback-blacklist");
    let exe = seed_exe(&home, &original);
    let engine = engine_for(
        &feed,
        lang,
        &home,
        &exe,
        &public_key,
        "0.3.0",
        Some(UpdateTrack::Stable),
    );
    let outcome = engine.check_with_installer(
        UpdateTrack::Stable,
        UpdateMode::Auto,
        None,
        simulated_replace(&exe),
    );
    assert_eq!(
        outcome,
        CheckOutcome::Ready {
            version: "0.3.1".into(),
            channel_switch: false,
        }
    );
    assert_eq!(fs::read(&exe).expect("installed bad exe"), bad_ui);
    assert_eq!(
        fs::read(
            home.join("updater")
                .join("rollback")
                .join("0.3.0")
                .join("Weir.exe")
        )
        .expect("rollback package exe"),
        original
    );
    assert!(engine.etag_path(UpdateTrack::Stable).exists());

    let first = crate::boot_guard::startup_check_with_replacer(&home, &exe, "0.3.1", |_| {
        Err("replacement must not run".to_string())
    });
    assert_eq!(
        first,
        crate::boot_guard::StartupOutcome::PendingAttempt { attempt: 0 }
    );
    let second = crate::boot_guard::startup_check_with_replacer(&home, &exe, "0.3.1", |_| {
        Err("replacement must not run".to_string())
    });
    assert_eq!(
        second,
        crate::boot_guard::StartupOutcome::PendingAttempt { attempt: 1 }
    );
    let rolled_back = crate::boot_guard::startup_check_with_replacer(
        &home,
        &exe,
        "0.3.1",
        restore_exe_replace(&exe),
    );
    assert!(
        matches!(
            rolled_back,
            crate::boot_guard::StartupOutcome::RolledBack(_)
        ),
        "third launch must roll back the bad version: {rolled_back:?}"
    );
    assert_eq!(fs::read(&exe).expect("restored exe"), original);
    assert!(
        !engine.etag_path(UpdateTrack::Stable).exists(),
        "rollback must remove cached validators"
    );
    let guard = crate::boot_guard::load_state(&home);
    assert!(guard.blacklist.iter().any(|entry| entry == "0.3.1"));
    assert!(guard.pending_version.is_none());

    feed.clear_requests();
    let blocked = engine.check_with_installer(
        UpdateTrack::Stable,
        UpdateMode::Auto,
        None,
        simulated_replace(&exe),
    );
    assert_eq!(
        blocked,
        CheckOutcome::UpToDate {
            latest: "0.3.1".into(),
        }
    );
    assert_eq!(read_status_json(&home)["status"], "blacklisted");
    assert!(
        feed.requests()
            .iter()
            .all(|path| !path.starts_with("/assets/")),
        "blacklisted version must not be downloaded again: {:?}",
        feed.requests()
    );
    assert_eq!(fs::read(&exe).expect("exe stays restored"), original);

    let manifest = feed
        .routes
        .lock()
        .unwrap()
        .get(&format!("/stable/update-manifest-{lang}.json"))
        .cloned()
        .expect("stable manifest route");
    let stale_etag = mock_etag(&manifest);
    fs::create_dir_all(home.join("updater")).expect("create updater dir");
    fs::write(engine.etag_path(UpdateTrack::Stable), &stale_etag).expect("seed stale ETag");
    feed.clear_requests();
    let blocked_with_etag = engine.check_with_installer(
        UpdateTrack::Stable,
        UpdateMode::Auto,
        None,
        simulated_replace(&exe),
    );
    assert_eq!(
        blocked_with_etag,
        CheckOutcome::UpToDate {
            latest: "0.3.1".into(),
        },
        "a stale validator returning 304 must not mask the blacklist"
    );
    let headers = feed.if_none_match_headers();
    assert!(
        headers.iter().all(|value| value.is_empty()),
        "blacklisted updates must not replay cached validators: {headers:?}"
    );
    assert_eq!(read_status_json(&home)["status"], "blacklisted");
    assert!(
        feed.requests()
            .iter()
            .all(|path| !path.starts_with("/assets/")),
        "stale ETag variant must not download assets: {:?}",
        feed.requests()
    );
    assert_eq!(fs::read(&exe).expect("exe stays restored"), original);
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn failed_replace_clears_pending_update_fields() {
    let lang = weir_contract::build_info::LANG_CODE;
    let (pair, public_key) = test_keypair();
    let feed = MockFeed::start(|_| HashMap::new());
    let original = b"stable-ui-0.3.0-original".to_vec();
    let candidate_ui = b"stable-ui-0.3.1-candidate".to_vec();
    publish_release(&feed, &pair, lang, "stable", "0.3.1", &candidate_ui);

    let home = fresh_home("replace-failure");
    let exe = seed_exe(&home, &original);
    let engine = engine_for(
        &feed,
        lang,
        &home,
        &exe,
        &public_key,
        "0.3.0",
        Some(UpdateTrack::Stable),
    );
    let outcome =
        engine.check_with_installer(UpdateTrack::Stable, UpdateMode::Auto, None, |_staged| {
            Err("simulated replace failure".to_string())
        });
    assert!(matches!(outcome, CheckOutcome::Error(_)));
    assert_eq!(fs::read(&exe).expect("exe remains"), original);
    let guard = crate::boot_guard::load_state(&home);
    assert!(guard.pending_version.is_none());
    assert!(guard.pending_lang.is_empty());
    assert!(guard.pending_from_version.is_empty());
    assert!(guard.pending_prev_sha256.is_empty());
    assert!(guard.pending_rollback_dir.is_empty());
    assert!(guard.pending_package_sha256.is_empty());
    assert!(guard.pending_rollback_sha256.is_empty());
    assert!(!guard.pending_active);
    assert_eq!(guard.startup_crashes, 0);
    let status = read_status_json(&home);
    assert_eq!(status["track"], "stable");
    assert_eq!(status["status"], "error");
    let leftovers: Vec<String> = fs::read_dir(&home)
        .expect("read temp home")
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.file_name().to_string_lossy().to_string())
        .filter(|name| name.ends_with(".download") || name.starts_with("restore-"))
        .collect();
    assert!(
        leftovers.is_empty(),
        "failed replace must not leave staged downloads: {leftovers:?}"
    );
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn cancelled_download_preserves_existing_ready_and_removes_partial_file() {
    let lang = weir_contract::build_info::LANG_CODE;
    let (pair, public_key) = test_keypair();
    let feed = MockFeed::start(|_| HashMap::new());
    let original = b"stable-ui-0.3.0-original".to_vec();
    let candidate_ui = b"stable-ui-0.3.2-candidate".to_vec();
    publish_release(&feed, &pair, lang, "stable", "0.3.2", &candidate_ui);

    let home = fresh_home("cancelled-download");
    let exe = seed_exe(&home, &original);
    let ready_zip = valid_package_bytes(b"ready-ui", b"ready-core", &[]);
    let ready_sha = sha256_hex(&ready_zip);
    stage_package_with_notes(&home, "0.3.1", lang, &ready_zip, &ready_sha, &[])
        .expect("stage existing Ready package");
    let engine = engine_for(
        &feed,
        lang,
        &home,
        &exe,
        &public_key,
        "0.3.0",
        Some(UpdateTrack::Stable),
    );
    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_from_progress = Arc::clone(&cancel);
    let outcome = engine.download_update_for_version_controlled(
        UpdateTrack::Stable,
        None,
        "0.3.2",
        &|progress| {
            if let StageProgress::Downloading { downloaded, .. } = progress
                && downloaded > 0
            {
                cancel_from_progress.store(true, Ordering::SeqCst);
            }
        },
        &cancel,
    );
    match outcome {
        CheckOutcome::Error(err) => {
            assert!(
                err.detail.contains("cancelled"),
                "unexpected cancellation outcome: {}",
                err.detail
            );
        }
        other => panic!("expected cancelled error, got {other:?}"),
    }
    assert_eq!(
        load_staged_update(&home)
            .expect("existing Ready must survive cancelled download")
            .version,
        "0.3.1"
    );
    let residues: Vec<String> = fs::read_dir(home.join("updater"))
        .expect("updater dir")
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.file_name().to_string_lossy().to_string())
        .filter(|name| name.ends_with(".part") || name.ends_with(".tmp"))
        .collect();
    assert!(
        residues.is_empty(),
        "cancelled download must not leave partial files: {residues:?}"
    );
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn part_file_handle_removes_partial_payload_when_closed() {
    let dir = fresh_home("part-file-drop");
    let path = dir.join("package-cancelled.part");
    {
        let mut part = PartFile::create(&path).expect("create part handle");
        part.write(b"partial-bytes").expect("write part");
        part.flush().expect("flush part");
        assert_eq!(part.len(), 13);
        assert!(path.exists(), "part file exists while handle is open");
    }
    assert!(
        !path.exists(),
        "part file must disappear when its handle closes or the process exits"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn verify_staged_assets_enforces_detached_signatures_and_rejects_tampering() {
    let (home, pair, public_key, ui, core, package, staged) =
        stage_signed_fixture("detached-signatures");
    let package_signature = sign_bytes(&pair, &package);
    let release = signed_release_fixture(&pair, &ui, &core, &package, Some(&package_signature));
    verify_staged_assets(&home, &staged, &release, &public_key)
        .expect("valid detached signatures must verify");

    let (other_pair, _) = test_keypair();
    let wrong_signature = sign_bytes(&other_pair, &package);
    let bad_signature_release =
        signed_release_fixture(&pair, &ui, &core, &package, Some(&wrong_signature));
    let err = verify_staged_assets(&home, &staged, &bad_signature_release, &public_key)
        .expect_err("wrong detached package signature must be rejected");
    let lower = err.to_ascii_lowercase();
    assert!(
        lower.contains("signature") || lower.contains("minisign"),
        "{err}"
    );

    let missing_key_release =
        signed_release_fixture(&pair, &ui, &core, &package, Some(&package_signature));
    assert!(
        verify_staged_assets(&home, &staged, &missing_key_release, "").is_err(),
        "missing public key must hard-reject signed assets"
    );

    let stage_dir = crate::handoff::stage_dir_for(&home, "0.3.7").expect("stage dir");
    let zip_path = stage_dir.join("package.zip");
    let mut bytes = fs::read(&zip_path).expect("read staged package");
    let last = bytes.len() - 1;
    bytes[last] ^= 0xff;
    fs::write(&zip_path, &bytes).expect("tamper staged package");
    let err = verify_staged_assets(&home, &staged, &release, &public_key)
        .expect_err("tampered package bytes must be rejected");
    let lower = err.to_ascii_lowercase();
    assert!(
        lower.contains("sha256") || lower.contains("size") || lower.contains("signature"),
        "{err}"
    );
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn staged_cache_verification_failure_clears_staging_and_rejects() {
    let lang = weir_contract::build_info::LANG_CODE;
    let (pair, public_key) = test_keypair();
    let (other_pair, _) = test_keypair();
    let feed = MockFeed::start(|_| HashMap::new());
    let ui = b"cache-hit-ui-fixture".to_vec();
    let core = b"cache-hit-core-fixture".to_vec();
    let package = valid_package_bytes(&ui, &core, &[]);
    let package_sha = sha256_hex(&package);
    let home = fresh_home("cache-hit-verify-failure");
    let exe = seed_exe(&home, b"old-ui-fixture");
    crate::handoff::stage_package_with_notes(&home, "0.3.7", lang, &package, &package_sha, &[])
        .expect("prestage existing package");
    let wrong_package_signature = sign_bytes(&other_pair, &package);
    let release =
        signed_release_fixture(&pair, &ui, &core, &package, Some(&wrong_package_signature));
    let manifest = serde_json::to_vec(&json!({
        "schema": UPDATE_MANIFEST_SCHEMA,
        "min_contract": UPDATE_CONTRACT_VERSION,
        "core_recommended": "v1.19.35",
        "channels": { "stable": release },
    }))
    .expect("serialize manifest");
    let manifest_path = format!("/stable/update-manifest-{lang}.json");
    feed.set_route(&manifest_path, manifest.clone());
    feed.set_route(
        &format!("{manifest_path}.minisig"),
        sign_bytes(&pair, &manifest).into_bytes(),
    );
    let engine = engine_for(
        &feed,
        lang,
        &home,
        &exe,
        &public_key,
        "0.3.0",
        Some(UpdateTrack::Stable),
    );
    let outcome = engine.check_with_installer(
        UpdateTrack::Stable,
        UpdateMode::Auto,
        None,
        simulated_replace(&exe),
    );
    match outcome {
        CheckOutcome::Error(err) => {
            assert_eq!(err.kind, CheckErrorKind::SignatureRejected, "{err:?}");
            let lower = err.detail.to_ascii_lowercase();
            assert!(
                lower.contains("signature") || lower.contains("minisign"),
                "{err:?}"
            );
        }
        other => panic!("tampered detached signature must fail: {other:?}"),
    }
    assert!(
        load_staged_update(&home).is_err(),
        "verification failure must clear the staged package instead of leaving it ready"
    );
    assert!(!home.join("updater").join("staged.json").exists());
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn verify_staged_assets_keeps_legacy_schema2_unsigned_package_compatible() {
    let (home, pair, public_key, ui, core, package, staged) =
        stage_signed_fixture("legacy-unsigned-package");
    let release = signed_release_fixture(&pair, &ui, &core, &package, None);
    let manifest: UpdateManifest = serde_json::from_value(json!({
        "schema": 2,
        "min_contract": 2,
        "core_recommended": "v1.19.35",
        "release_notes": [],
        "channels": { "dev": release },
    }))
    .expect("schema=2 manifest without package signature must parse");
    let parsed_release = manifest
        .release_for(UpdateTrack::Dev)
        .expect("dev release")
        .clone();
    assert!(
        parsed_release
            .package
            .as_ref()
            .expect("package")
            .signature
            .is_none(),
        "legacy manifest package must keep a missing signature as None"
    );
    verify_staged_assets(&home, &staged, &parsed_release, &public_key)
        .expect("legacy unsigned package relying on signed manifest digest must pass");

    let (other_pair, _) = test_keypair();
    let mut bad_asset_release = parsed_release.clone();
    bad_asset_release.ui.signature = sign_bytes(&other_pair, &ui);
    let err = verify_staged_assets(&home, &staged, &bad_asset_release, &public_key)
        .expect_err("tampered asset signature must be rejected by verify_bytes");
    assert!(
        err.to_ascii_lowercase().contains("signature")
            || err.to_ascii_lowercase().contains("minisign"),
        "{err}"
    );
    let _ = fs::remove_dir_all(&home);
}
