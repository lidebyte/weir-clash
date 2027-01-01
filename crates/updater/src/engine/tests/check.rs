#[cfg(test)]
use super::*;

#[test]
fn update_manifest_schema_requires_language_match() {
    use crate::model::{TrackRelease, UpdateAsset};
    let asset = UpdateAsset {
        url: "https://example.test/ui.exe".into(),
        sha256: "00".into(),
        size: 1,
        signature: "sig".into(),
    };
    let release = |lang: &str| TrackRelease {
        version: "0.2.1".into(),
        published_at: String::new(),
        notes: String::new(),
        lang: lang.into(),
        ui: asset.clone(),
        core: None,
        package: None,
    };
    assert!(language_gate(&release(weir_contract::build_info::LANG_CODE)).is_ok());
    let other = if weir_contract::build_info::LANG_CODE == "zh" {
        "en"
    } else {
        "zh"
    };
    assert!(language_gate(&release(other)).is_err());
    assert!(language_gate(&release("")).is_err());
}

#[test]
fn feed_prefers_runtime_override_then_channel_default() {
    let mut e = engine();
    assert_eq!(
        e.feed_for(UpdateTrack::Stable),
        Some("https://example.test/stable.json")
    );
    assert_eq!(
        e.feed_for(UpdateTrack::Nightly),
        Some("https://example.test/nightly.json")
    );
    e.feed_url = "https://example.test/local.json".into();
    assert_eq!(
        e.feed_for(UpdateTrack::Stable),
        Some("https://example.test/local.json")
    );
    assert_eq!(
        e.feed_for(UpdateTrack::Nightly),
        Some("https://example.test/local.json")
    );
    e.feed_url.clear();
    e.feed_nightly = None;
    assert_eq!(e.feed_for(UpdateTrack::Nightly), None);
}

#[test]
fn stable_and_preview_feeds_never_cross() {
    let e = engine();
    let stable = e.feed_for(UpdateTrack::Stable).expect("stable feed");
    let preview = e.feed_for(UpdateTrack::Nightly).expect("preview feed");
    assert_ne!(stable, preview);
    assert!(stable.contains("stable.json"));
    assert!(preview.contains("nightly.json"));
    // A stable-track client without a stable feed must not silently fall
    // back to the preview feed (and the reverse).
    let mut only_preview = engine();
    only_preview.feed_stable = None;
    assert_eq!(only_preview.feed_for(UpdateTrack::Stable), None);
    let mut only_stable = engine();
    only_stable.feed_nightly = None;
    assert_eq!(only_stable.feed_for(UpdateTrack::Nightly), None);
}

#[test]
fn manifest_signature_url_is_adjacent_to_feed() {
    assert_eq!(
        sibling_signature_url("https://example.test/releases/update-manifest-zh.json"),
        "https://example.test/releases/update-manifest-zh.json.minisig"
    );
    assert_eq!(
        sibling_signature_url("https://example.test/feed?channel=stable"),
        "https://example.test/feed.minisig?channel=stable"
    );
}

#[test]
fn redirect_policy_allows_same_origin_and_trusted_github_asset_hops() {
    let base = "https://example.test/releases/update-manifest.json";
    assert_eq!(
        resolve_trusted_redirect(base, "https://example.test/releases/other.json").unwrap(),
        "https://example.test/releases/other.json"
    );
    assert_eq!(
        resolve_trusted_redirect(base, "/releases/other.json").unwrap(),
        "https://example.test/releases/other.json"
    );
    assert!(resolve_trusted_redirect(base, "http://example.test/x").is_err());
    assert!(resolve_trusted_redirect(base, "https://evil.test/x").is_err());
    assert!(resolve_trusted_redirect(base, "//evil.test/x").is_err());
    assert!(resolve_trusted_redirect(base, "relative/path").is_err());

    let github =
        "https://github.com/weir9943/weir-clash/releases/download/nightly/update-manifest-zh.json";
    let asset = "https://release-assets.githubusercontent.com/github-production-release-asset/1504070468/blob?sp=r&sig=x";
    assert_eq!(
        resolve_trusted_redirect(github, asset).unwrap(),
        asset.to_string()
    );
    assert!(
        resolve_trusted_redirect(
            github,
            "https://objects.githubusercontent.com/github-production-release-asset/x"
        )
        .is_ok()
    );
    assert!(
        resolve_trusted_redirect(
            "https://github.com.evil.test/releases/download/nightly/x.json",
            asset
        )
        .is_err()
    );
    assert!(
        resolve_trusted_redirect(
            "https://release-assets.githubusercontent.com/x",
            "https://evil.test/x"
        )
        .is_err()
    );
}

#[test]
fn redirect_policy_rejects_userinfo_ports_and_malformed_authorities() {
    let base = "https://example.test/releases/update-manifest.json";
    let github =
        "https://github.com/weir9943/weir-clash/releases/download/nightly/update-manifest-zh.json";

    for location in [
        "https://release-assets.githubusercontent.com:443@evil.test/x",
        "https://release-assets.githubusercontent.com@evil.test/x",
        "https://github.com@evil.test/x",
        "https://user@release-assets.githubusercontent.com/x",
        "https://evil.test@release-assets.githubusercontent.com/x",
    ] {
        assert!(
            resolve_trusted_redirect(github, location).is_err(),
            "userinfo redirect must be rejected: {location}"
        );
    }
    assert!(resolve_trusted_redirect(base, "https://example.test@evil.test/x").is_err());
    assert!(resolve_trusted_redirect(base, "https://evil.test@example.test/x").is_err());

    for location in [
        "https://release-assets.githubusercontent.com:notaport/x",
        "https://release-assets.githubusercontent.com:/x",
        "https://release-assets.githubusercontent.com:99999/x",
        "https://release-assets.githubusercontent.com:0/x",
        "https://github.com:8443/x",
        "https://github.com./x",
        "https://.github.com/x",
        "https://-github.com/x",
        "https://github.com:443:444/x",
        "https:///x",
        "https://[::1]/x",
        "https://github.com\\@release-assets.githubusercontent.com/x",
        "/\\evil.test/x",
    ] {
        assert!(
            resolve_trusted_redirect(github, location).is_err(),
            "malformed or cross-origin redirect must be rejected: {location}"
        );
    }

    assert!(
        resolve_trusted_redirect(
            github,
            "https://release-assets.githubusercontent.com:443/github-production-release-asset/x"
        )
        .is_ok(),
        "default-port GitHub asset hop stays allowed"
    );
    assert!(
        resolve_trusted_redirect(
            github,
            "https://github.com/weir9943/weir-clash/releases/download/v0.2.0/Weir-zh.exe"
        )
        .is_ok(),
        "same-origin GitHub release redirect stays allowed"
    );
    let asset = "https://release-assets.githubusercontent.com/github-production-release-asset/1504070468/blob?sp=r&sig=x";
    assert_eq!(
        resolve_trusted_redirect(github, asset).unwrap(),
        asset.to_string()
    );
}

#[test]
fn etag_is_persisted_only_after_full_manifest_validation() {
    let lang = weir_contract::build_info::LANG_CODE;
    let other_lang = if lang == "zh" { "en" } else { "zh" };
    let (pair, public_key) = test_keypair();
    let track = UpdateTrack::Nightly;
    let manifest_path = format!("/nightly/update-manifest-{lang}.json");
    let sig_path = format!("{manifest_path}.minisig");
    let feed = MockFeed::start(|_base| HashMap::new());
    let feed_url = feed.url(&manifest_path);

    let invalid_cases: Vec<(&str, Vec<u8>, bool)> = vec![
        (
            "schema",
            manifest_with_fields(
                "0.3.0-preview.2",
                lang,
                UPDATE_MANIFEST_SCHEMA + 1,
                UPDATE_CONTRACT_VERSION,
                Some("nightly"),
            ),
            true,
        ),
        (
            "min_contract",
            manifest_with_fields(
                "0.3.0-preview.2",
                lang,
                UPDATE_MANIFEST_SCHEMA,
                UPDATE_CONTRACT_VERSION + 1,
                Some("nightly"),
            ),
            true,
        ),
        (
            "track",
            manifest_with_fields(
                "0.3.0-preview.2",
                lang,
                UPDATE_MANIFEST_SCHEMA,
                UPDATE_CONTRACT_VERSION,
                Some("stable"),
            ),
            true,
        ),
        (
            "language",
            manifest_with_fields(
                "0.3.0-preview.2",
                other_lang,
                UPDATE_MANIFEST_SCHEMA,
                UPDATE_CONTRACT_VERSION,
                Some("nightly"),
            ),
            true,
        ),
        (
            "structure",
            br#"{"schema":1,"min_contract":1,"core_recommended":"v1.19.35","channels":{"nightly":{"version":"0.3.0-preview.2"}}}"#.to_vec(),
            true,
        ),
        (
            "signature",
            manifest_with_fields(
                "0.3.0-preview.2",
                lang,
                UPDATE_MANIFEST_SCHEMA,
                UPDATE_CONTRACT_VERSION,
                Some("nightly"),
            ),
            false,
        ),
    ];
    for (name, manifest, sign_matches) in invalid_cases {
        let home = fresh_home(&format!("etag-{name}"));
        let engine = UpdateEngine {
            home: home.clone(),
            feed_url: String::new(),
            feed_dev: None,
            feed_stable: None,
            feed_nightly: Some(feed_url.clone()),
            current_version: "0.3.0-preview.1".into(),
            current_track: Some(UpdateTrack::Nightly),
            public_key: public_key.clone(),
            exe: PathBuf::from("Weir.exe"),
        };
        feed.set_route(&manifest_path, manifest.clone());
        let signed = if sign_matches {
            manifest.clone()
        } else {
            let mut different = manifest.clone();
            different.push(b' ');
            different
        };
        feed.set_route(&sig_path, sign_bytes(&pair, &signed).into_bytes());
        feed.clear_requests();
        let outcome = engine.check(track, UpdateMode::Notify, None);
        if name == "track" {
            assert_eq!(
                outcome,
                CheckOutcome::NoRelease,
                "a manifest without the requested channel must report NO_RELEASE"
            );
        } else {
            assert!(
                matches!(outcome, CheckOutcome::Error(_)),
                "case {name} must be rejected: {outcome:?}"
            );
        }
        assert!(
            !engine.etag_path(track).exists(),
            "case {name} must not persist an ETag"
        );
        let _ = fs::remove_dir_all(&home);
    }

    let home = fresh_home("etag-valid");
    let engine = UpdateEngine {
        home: home.clone(),
        feed_url: String::new(),
        feed_dev: None,
        feed_stable: None,
        feed_nightly: Some(feed_url),
        current_version: "0.3.0-preview.1".into(),
        current_track: Some(UpdateTrack::Nightly),
        public_key,
        exe: PathBuf::from("Weir.exe"),
    };
    let valid = manifest_with_fields(
        "0.3.0-preview.2",
        lang,
        UPDATE_MANIFEST_SCHEMA,
        UPDATE_CONTRACT_VERSION,
        Some("nightly"),
    );
    let valid_etag = format!("\"{}\"", &sha256_hex(&valid)[..24]);
    feed.set_route(&manifest_path, valid.clone());
    feed.set_route(&sig_path, sign_bytes(&pair, &valid).into_bytes());
    feed.clear_requests();
    assert_eq!(
        engine.check(track, UpdateMode::Notify, None),
        CheckOutcome::Available {
            version: "0.3.0-preview.2".into(),
            channel_switch: false,
        }
    );
    assert!(
        feed.if_none_match_headers()
            .iter()
            .all(|value| value.is_empty()),
        "rejected responses must not leave a stale validator: {:?}",
        feed.if_none_match_headers()
    );
    assert_eq!(
        fs::read_to_string(engine.etag_path(track)).expect("valid manifest persists an ETag"),
        valid_etag
    );
    feed.clear_requests();
    assert_eq!(
        engine.check(track, UpdateMode::Notify, None),
        CheckOutcome::Available {
            version: "0.3.0-preview.2".into(),
            channel_switch: false,
        },
        "a 304 with a newer validated cached manifest must keep the update available"
    );
    assert_eq!(feed.if_none_match_headers(), vec![valid_etag.clone()]);
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn manual_check_never_sends_if_none_match_and_refreshes_full_manifest() {
    let lang = weir_contract::build_info::LANG_CODE;
    let (pair, public_key) = test_keypair();
    let feed = MockFeed::start(|_| HashMap::new());
    let newer_ui = b"stable-ui-0.3.1-manual-refresh".to_vec();
    let original = b"stable-ui-0.3.0-manual-refresh".to_vec();
    let (_manifest_path, manifest) =
        publish_release(&feed, &pair, lang, "stable", "0.3.1", &newer_ui);
    let etag = mock_etag(&manifest);

    let home = fresh_home("manual-bypass-etag");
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
    feed.clear_requests();
    assert_eq!(
        engine.check(UpdateTrack::Stable, UpdateMode::Notify, None),
        CheckOutcome::Available {
            version: "0.3.1".into(),
            channel_switch: false,
        }
    );
    assert_eq!(
        fs::read_to_string(engine.etag_path(UpdateTrack::Stable)).expect("validator persisted"),
        etag
    );

    feed.clear_requests();
    assert_eq!(
        engine.check_manual(UpdateTrack::Stable, UpdateMode::Notify, None),
        CheckOutcome::Available {
            version: "0.3.1".into(),
            channel_switch: false,
        },
        "manual check must refetch and re-verify the full signed manifest"
    );
    let headers = feed.if_none_match_headers();
    assert!(
        headers.iter().all(|value| value.is_empty()),
        "manual check must not send If-None-Match: {headers:?}"
    );
    assert!(
        feed.requests()
            .iter()
            .any(|path| path.ends_with(".minisig")),
        "manual check must fetch the manifest signature: {:?}",
        feed.requests()
    );
    assert_eq!(read_status_json(&home)["status"], "available");
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn not_modified_with_cached_newer_manifest_keeps_update_available() {
    let lang = weir_contract::build_info::LANG_CODE;
    let (pair, public_key) = test_keypair();
    let feed = MockFeed::start(|_| HashMap::new());
    let newer_ui = b"stable-ui-0.3.1-cached-304".to_vec();
    let original = b"stable-ui-0.3.0-cached-304".to_vec();
    let (_manifest_path, manifest) =
        publish_release(&feed, &pair, lang, "stable", "0.3.1", &newer_ui);
    let etag = mock_etag(&manifest);

    let home = fresh_home("cached-304-available");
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
    feed.clear_requests();
    assert_eq!(
        engine.check(UpdateTrack::Stable, UpdateMode::Notify, None),
        CheckOutcome::Available {
            version: "0.3.1".into(),
            channel_switch: false,
        }
    );
    assert_eq!(
        fs::read_to_string(engine.etag_path(UpdateTrack::Stable)).expect("validator persisted"),
        etag
    );

    feed.clear_requests();
    assert_eq!(
        engine.check(UpdateTrack::Stable, UpdateMode::Notify, None),
        CheckOutcome::Available {
            version: "0.3.1".into(),
            channel_switch: false,
        },
        "304 must re-compare the cached signed manifest and keep UpdateAvailable"
    );
    let headers = feed.if_none_match_headers();
    assert!(
        headers.iter().any(|value| value == &etag),
        "background check should replay the persisted ETag: {headers:?}"
    );
    assert_eq!(read_status_json(&home)["status"], "available");
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn preview_manifest_discovers_higher_version_and_stable_feed_never_pulls_preview() {
    let lang = weir_contract::build_info::LANG_CODE;
    let (pair, public_key) = test_keypair();
    let preview_ui = b"preview-ui-binary-fixture-0.3.0-preview.2".to_vec();
    let stable_ui = b"stable-ui-binary-fixture-0.2.0".to_vec();
    let core = b"core-binary-fixture".to_vec();
    let preview_ui_sig = sign_bytes(&pair, &preview_ui);
    let stable_ui_sig = sign_bytes(&pair, &stable_ui);
    let core_sig = sign_bytes(&pair, &core);
    let feed = MockFeed::start(|base| {
        let mut routes = HashMap::new();
        let preview_ui_url = format!("{base}/assets/preview-ui.exe");
        let stable_ui_url = format!("{base}/assets/stable-ui.exe");
        let core_url = format!("{base}/assets/mihomo.exe");
        let package_url = format!("{base}/assets/package.zip");
        let nightly = manifest_bytes(
            "nightly",
            "0.3.0-preview.2",
            lang,
            &preview_ui_url,
            &preview_ui,
            &preview_ui_sig,
            &core_url,
            &core,
            &core_sig,
            &package_url,
        );
        let nightly_sig = sign_bytes(&pair, &nightly);
        let nightly_path = format!("/nightly/update-manifest-{lang}.json");
        routes.insert(nightly_path.clone(), nightly);
        routes.insert(format!("{nightly_path}.minisig"), nightly_sig.into_bytes());

        let stable = manifest_bytes(
            "stable",
            "0.2.0",
            lang,
            &stable_ui_url,
            &stable_ui,
            &stable_ui_sig,
            &core_url,
            &core,
            &core_sig,
            &package_url,
        );
        let stable_sig = sign_bytes(&pair, &stable);
        let stable_path = format!("/stable/update-manifest-{lang}.json");
        routes.insert(stable_path.clone(), stable);
        routes.insert(format!("{stable_path}.minisig"), stable_sig.into_bytes());
        routes.insert("/assets/preview-ui.exe".into(), preview_ui.clone());
        routes.insert("/assets/stable-ui.exe".into(), stable_ui.clone());
        routes.insert("/assets/mihomo.exe".into(), core.clone());
        routes
    });
    let nightly_feed = feed.url(&format!("/nightly/update-manifest-{lang}.json"));
    let stable_feed = feed.url(&format!("/stable/update-manifest-{lang}.json"));

    let home = fresh_home("preview-available");
    let engine = UpdateEngine {
        home: home.clone(),
        feed_url: String::new(),
        feed_dev: None,
        feed_stable: Some(stable_feed.clone()),
        feed_nightly: Some(nightly_feed.clone()),
        current_version: "0.3.0-preview.1".into(),
        current_track: Some(UpdateTrack::Nightly),
        public_key: public_key.clone(),
        exe: PathBuf::from("Weir.exe"),
    };
    feed.clear_requests();
    let outcome = engine.check(UpdateTrack::Nightly, UpdateMode::Notify, None);
    assert_eq!(
        outcome,
        CheckOutcome::Available {
            version: "0.3.0-preview.2".into(),
            channel_switch: false,
        }
    );
    let requests = feed.requests();
    assert!(
        requests
            .iter()
            .any(|path| path == &format!("/nightly/update-manifest-{lang}.json")),
        "preview channel must request the nightly manifest: {requests:?}"
    );
    assert!(
        requests.iter().any(|path| path.ends_with(".minisig")),
        "manifest signature must be fetched: {requests:?}"
    );
    assert!(
        requests.iter().all(|path| !path.starts_with("/stable/")),
        "preview check must never touch the stable feed: {requests:?}"
    );

    let home = fresh_home("preview-latest");
    let latest_engine = UpdateEngine {
        home: home.clone(),
        feed_url: String::new(),
        feed_dev: None,
        feed_stable: Some(stable_feed.clone()),
        feed_nightly: Some(nightly_feed.clone()),
        current_version: "0.3.0-preview.2".into(),
        current_track: Some(UpdateTrack::Nightly),
        public_key: public_key.clone(),
        exe: PathBuf::from("Weir.exe"),
    };
    assert_eq!(
        latest_engine.check(UpdateTrack::Nightly, UpdateMode::Notify, None),
        CheckOutcome::UpToDate {
            latest: "0.3.0-preview.2".into()
        }
    );

    let home = fresh_home("stable-isolated");
    let stable_engine = UpdateEngine {
        home: home.clone(),
        feed_url: String::new(),
        feed_dev: None,
        feed_stable: Some(stable_feed),
        feed_nightly: Some(nightly_feed),
        current_version: "0.2.0".into(),
        current_track: Some(UpdateTrack::Stable),
        public_key,
        exe: PathBuf::from("Weir.exe"),
    };
    feed.clear_requests();
    let stable_outcome = stable_engine.check(UpdateTrack::Stable, UpdateMode::Notify, None);
    assert_eq!(
        stable_outcome,
        CheckOutcome::UpToDate {
            latest: "0.2.0".into()
        }
    );
    let requests = feed.requests();
    assert!(
        requests.iter().all(|path| path.starts_with("/stable/")),
        "stable channel must never fetch preview manifests: {requests:?}"
    );
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn official_preview_2_manifest_signature_and_schema_verify() {
    const REAL_PREVIEW_2_MANIFEST_ZH: &str = r#"{
  "schema": 1,
  "min_contract": 1,
  "core_recommended": "v1.19.35",
  "channels": {
    "nightly": {
      "version": "0.3.0-preview.2",
      "published_at": "2026-12-22T08:08:39Z",
      "notes": "Weir 0.3.0-preview.2 (preview, zh)",
      "lang": "zh",
      "ui": {
        "url": "https://github.com/weir9943/weir-clash/releases/download/v0.3.0-preview.2/Weir-zh.exe",
        "sha256": "c72f8fb2287c2f70f67f4222413bb57c850bf9fb390e8d8d1452f28b37e20805",
        "size": 31676928,
        "signature": "untrusted comment: weir release asset\nRUT/9Pu9UTbUP9LtYOxg9huMOCXPkQPe25FSkiVuj2zy6sL03BhG8JQSS4kw3B74DZsmo5Rg1dFCgNBVsogid7ssZlZmJtn1+AU=\ntrusted comment: timestamp:1797926919\n9ytO+VZyyRKfjKo2SoBWmP/GSwLv9BWSTYX1DORNbrAbUJwPpS7rU5I8tuaufc70lHFvHr+7s4+UD4Tgq5FyAA==\n"
      },
      "core": {
        "url": "https://github.com/weir9943/weir-clash/releases/download/v0.3.0-preview.2/mihomo.exe",
        "sha256": "c9fd94ddd922bbf0151d046f3b3db4f4be02da9f8bfc32cf288acde0cd507f27",
        "size": 61241856,
        "signature": "untrusted comment: weir release asset\nRUT/9Pu9UTbUPyRImWR178+MGXJUGKSfVjqugYMqZN2BXU1txrO5thfLaJTqzVEADAiFzODZFSMvlO3v7vnuPAwhWR/+MLJmEQE=\ntrusted comment: timestamp:1797926919\nwJ/M2Pt1hCbkgaSL51kce4CrFGbtF/dg4JUHmAccgyedSj9YXFnHpzwoMpZzZbV+gws0KYV5T/3ljIJIAx5LBA==\n"
      }
    }
  }
}"#;
    const REAL_PREVIEW_2_SIG_ZH: &str = "untrusted comment: weir release asset\nRUT/9Pu9UTbUPz43XIOZWXdCiiO16IyLJcBYyx9d+I4MAcaK007NJ38hwmohixEXG+0kLLvNw23hubSNuJL0tR9466V3fHuW6A4=\ntrusted comment: timestamp:1797926919\nS58aNzw6RhbgfmIUD9TWIEWjhv6Tsh6WYJ5S7mOw/1FcxTHS2FxchI0yoI5nhLEA+xP/g41Cfe291FhmgALcDg==\n";
    const RELEASE_PUBKEY: &str = "untrusted comment: minisign public key\nRWT/9Pu9UTbUPxLbkzTA+S8M+I5qKbriAHEmsIaBTa4giD1thgdWhsR9";

    // The Windows release runner writes json.dumps output with CRLF, and
    // that exact byte stream is what Minisign signs.
    let official_manifest = REAL_PREVIEW_2_MANIFEST_ZH.replace('\n', "\r\n");
    verify_manifest_bytes(
        official_manifest.as_bytes(),
        REAL_PREVIEW_2_SIG_ZH,
        RELEASE_PUBKEY,
    )
    .expect("official preview.2 manifest signature must verify");
    let manifest: UpdateManifest =
        serde_json::from_str(&official_manifest).expect("parse official manifest");
    assert_eq!(manifest.schema, 1);
    assert_eq!(manifest.min_contract, 1);
    assert_eq!(manifest.core_recommended, "v1.19.35");
    let release = manifest
        .release_for(UpdateTrack::Nightly)
        .expect("nightly channel");
    assert_eq!(release.version, "0.3.0-preview.2");
    assert_eq!(release.lang, "zh");
    assert!(
        release
            .ui
            .url
            .ends_with("/releases/download/v0.3.0-preview.2/Weir-zh.exe")
    );
    assert!(manifest.release_for(UpdateTrack::Stable).is_none());
    assert!(version_is_newer("0.3.0-preview.2", "0.3.0-preview.1"));
    assert!(!version_is_newer("0.3.0-preview.2", "0.3.0-preview.2"));
    assert!(version_is_newer("0.3.0", "0.3.0-preview.2"));
}

#[test]
fn native_tls_connector_initializes_for_https_updates() {
    let connector = tls_connector().expect("native TLS backend must initialize");
    let agent = build_agent(true, None, connector);
    let _ = agent;
}

#[test]
fn redirect_policy_accepts_real_github_release_asset_location_format() {
    let github =
        "https://github.com/weir9943/weir-clash/releases/download/nightly/update-manifest-zh.json";
    let release_asset = concat!(
        "https://release-assets.githubusercontent.com/github-production-release-asset/",
        "1504070468/2c4471a2-5e82-4f16-bc52-0a27cc962d41?",
        "sp=r&sv=2024-11-04&sr=b&spr=https&se=2026-12-22T21%3A30%3A00Z&",
        "rscd=attachment%3B+filename%3Dupdate-manifest-zh.json&",
        "rsct=application%2Foctet-stream&skoid=00000000-0000-0000-0000-000000000001&",
        "sktid=00000000-0000-0000-0000-000000000002&skt=2026-12-22T20%3A30%3A00Z&",
        "ske=2026-12-22T21%3A30%3A00Z&sks=b&skv=2024-11-04&",
        "sig=AbCdEf0123456789%2Bxyz%2Fabc%3D&",
        "jwt=eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjE3OTc5ODQ2MDB9.signature-part&",
        "response-content-disposition=attachment%3B+filename%3Dupdate-manifest-zh.json&",
        "response-content-type=application%2Foctet-stream"
    );
    assert_eq!(
        resolve_trusted_redirect(github, release_asset).unwrap(),
        release_asset
    );
    let objects = "https://objects.githubusercontent.com/github-production-release-asset/1504070468/2c4471a2-5e82-4f16-bc52-0a27cc962d41?sp=r&sig=signed-token";
    assert_eq!(resolve_trusted_redirect(github, objects).unwrap(), objects);
    let first = resolve_trusted_redirect(github, release_asset).unwrap();
    let second = concat!(
        "https://release-assets.githubusercontent.com/github-production-release-asset/",
        "1504070468/2c4471a2-5e82-4f16-bc52-0a27cc962d41?sp=r&sig=second-hop"
    );
    assert_eq!(
        resolve_trusted_redirect(&first, second).unwrap(),
        second,
        "same-origin second hop after the GitHub asset redirect must stay allowed"
    );
    for rejected in [
        "https://release-assets.githubusercontent.com.evil.test/x?token=a",
        "https://objects.githubusercontent.com@evil.test/x",
        "http://release-assets.githubusercontent.com/x",
        "//release-assets.githubusercontent.com/x",
    ] {
        assert!(
            resolve_trusted_redirect(github, rejected).is_err(),
            "must reject untrusted redirect: {rejected}"
        );
    }
}

#[test]
fn transport_and_validation_errors_map_to_stable_categories() {
    let timeout = HttpError::transport("Network Error: timed out reading response", true);
    assert_eq!(
        timeout.into_check_error().kind,
        CheckErrorKind::NetworkTimeout
    );
    let proxy_refused = HttpError::transport(
        "proxy request failed: Connection Failed: actively refused; direct request failed: dns failure",
        true,
    );
    assert_eq!(
        proxy_refused.into_check_error().kind,
        CheckErrorKind::ProxyUnavailable
    );
    let source = HttpError::Source("HTTP 404".to_string());
    assert_eq!(
        source.into_check_error().kind,
        CheckErrorKind::SourceRejected
    );
    assert_eq!(
        classify_error_detail("minisign manifest signature rejected: bad key"),
        CheckErrorKind::SignatureRejected
    );
    assert_eq!(
        classify_error_detail("release language mismatch: package is `zh`"),
        CheckErrorKind::SourceRejected
    );
    assert_eq!(
        classify_error_detail("feed returned HTTP 502"),
        CheckErrorKind::SourceRejected
    );
    assert_eq!(
        classify_error_detail("unexpected local failure"),
        CheckErrorKind::Other
    );
    assert_eq!(CheckErrorKind::NetworkTimeout.code(), "network_timeout");
    assert_eq!(CheckErrorKind::ProxyUnavailable.code(), "proxy_unavailable");
    assert_eq!(CheckErrorKind::SourceRejected.code(), "source_rejected");
    assert_eq!(
        CheckErrorKind::SignatureRejected.code(),
        "signature_rejected"
    );
    assert_eq!(CheckErrorKind::Other.code(), "other");
}

#[test]
fn current_track_marks_only_known_mismatches_as_switches() {
    let unknown = engine();
    assert!(!unknown.is_channel_switch(UpdateTrack::Stable));
    assert!(!unknown.is_channel_switch(UpdateTrack::Nightly));
    let stable = engine().with_current_track(UpdateTrack::Stable);
    assert!(!stable.is_channel_switch(UpdateTrack::Stable));
    assert!(stable.is_channel_switch(UpdateTrack::Nightly));
    let nightly = engine().with_current_track(UpdateTrack::Nightly);
    assert!(nightly.is_channel_switch(UpdateTrack::Stable));
    assert!(!nightly.is_channel_switch(UpdateTrack::Nightly));
}

#[test]
fn same_channel_stable_allows_upgrade_and_blocks_equal_or_lower() {
    let lang = weir_contract::build_info::LANG_CODE;
    let (pair, public_key) = test_keypair();
    let feed = MockFeed::start(|_| HashMap::new());
    let stable_ui = b"stable-ui-0.3.1-fixture".to_vec();
    let original = b"stable-ui-0.3.0-fixture".to_vec();
    publish_release(&feed, &pair, lang, "stable", "0.3.1", &stable_ui);

    let home = fresh_home("stable-chain-notify");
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
    feed.clear_requests();
    assert_eq!(
        engine.check(UpdateTrack::Stable, UpdateMode::Notify, None),
        CheckOutcome::Available {
            version: "0.3.1".into(),
            channel_switch: false,
        }
    );
    assert_not_installed(&home, &exe, &original);
    let status = read_status_json(&home);
    assert_eq!(status["track"], "stable");
    assert_eq!(status["status"], "available");
    assert_eq!(status["detail"], "0.3.1");
    assert!(
        feed.requests()
            .iter()
            .all(|path| path.starts_with("/stable/") || path.starts_with("/assets/stable/")),
        "stable check must only touch stable routes: {:?}",
        feed.requests()
    );
    let _ = fs::remove_dir_all(&home);

    let home = fresh_home("stable-chain-auto");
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
    assert_eq!(fs::read(&exe).expect("installed exe"), stable_ui);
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
    assert_eq!(guard.pending_version.as_deref(), Some("0.3.1"));
    assert_eq!(guard.current_version, "0.3.0");
    assert!(guard.pending_rollback_dir.contains("0.3.0"));
    let status = read_status_json(&home);
    assert_eq!(status["track"], "stable");
    assert_eq!(status["status"], "ready");
    assert_eq!(status["detail"], "0.3.1");
    let _ = fs::remove_dir_all(&home);

    for (current, candidate) in [("0.3.1", "0.3.1"), ("0.3.0", "0.2.9"), ("0.3.1", "0.3.0")] {
        let candidate_ui = format!("stable-ui-{candidate}-fixture").into_bytes();
        publish_release(&feed, &pair, lang, "stable", candidate, &candidate_ui);
        for auto in [false, true] {
            let home = fresh_home("stable-chain-blocked");
            let exe = seed_exe(&home, &original);
            let engine = engine_for(
                &feed,
                lang,
                &home,
                &exe,
                &public_key,
                current,
                Some(UpdateTrack::Stable),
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
                    latest: candidate.into(),
                },
                "same-channel stable must reject {candidate} over {current} (auto={auto})"
            );
            assert_not_installed(&home, &exe, &original);
            let status = read_status_json(&home);
            assert_eq!(status["track"], "stable");
            assert_eq!(status["status"], "up_to_date");
            let _ = fs::remove_dir_all(&home);
        }
    }

    publish_release(&feed, &pair, lang, "stable", "0.3.1", &stable_ui);
    let home = fresh_home("stable-chain-blacklisted");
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
fn same_channel_preview_allows_upgrade_and_blocks_equal_or_reverse() {
    let lang = weir_contract::build_info::LANG_CODE;
    let (pair, public_key) = test_keypair();
    let feed = MockFeed::start(|_| HashMap::new());
    let preview_1 = b"preview-ui-0.3.0-preview.1".to_vec();
    let preview_2 = b"preview-ui-0.3.0-preview.2".to_vec();
    publish_release(&feed, &pair, lang, "nightly", "0.3.0-preview.1", &preview_1);
    publish_release(&feed, &pair, lang, "nightly", "0.3.0-preview.2", &preview_2);

    let home = fresh_home("preview-chain-notify");
    let exe = seed_exe(&home, &preview_1);
    let engine = engine_for(
        &feed,
        lang,
        &home,
        &exe,
        &public_key,
        "0.3.0-preview.1",
        Some(UpdateTrack::Nightly),
    );
    feed.clear_requests();
    assert_eq!(
        engine.check(UpdateTrack::Nightly, UpdateMode::Notify, None),
        CheckOutcome::Available {
            version: "0.3.0-preview.2".into(),
            channel_switch: false,
        }
    );
    assert_not_installed(&home, &exe, &preview_1);
    let status = read_status_json(&home);
    assert_eq!(status["track"], "nightly");
    assert_eq!(status["status"], "available");
    assert_eq!(status["detail"], "0.3.0-preview.2");
    assert!(
        feed.requests()
            .iter()
            .all(|path| path.starts_with("/nightly/") || path.starts_with("/assets/nightly/")),
        "preview check must only touch nightly routes: {:?}",
        feed.requests()
    );
    let _ = fs::remove_dir_all(&home);

    let home = fresh_home("preview-chain-auto");
    let exe = seed_exe(&home, &preview_1);
    let engine = engine_for(
        &feed,
        lang,
        &home,
        &exe,
        &public_key,
        "0.3.0-preview.1",
        Some(UpdateTrack::Nightly),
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
            version: "0.3.0-preview.2".into(),
            channel_switch: false,
        }
    );
    assert_eq!(fs::read(&exe).expect("installed preview exe"), preview_2);
    assert_eq!(
        fs::read(
            home.join("updater")
                .join("rollback")
                .join("0.3.0-preview.1")
                .join("Weir.exe")
        )
        .expect("rollback package exe"),
        preview_1
    );
    let guard = crate::boot_guard::load_state(&home);
    assert_eq!(guard.pending_version.as_deref(), Some("0.3.0-preview.2"));
    assert_eq!(guard.current_version, "0.3.0-preview.1");
    let status = read_status_json(&home);
    assert_eq!(status["track"], "nightly");
    assert_eq!(status["status"], "ready");
    assert_eq!(status["detail"], "0.3.0-preview.2");
    let _ = fs::remove_dir_all(&home);

    for (current, candidate) in [
        ("0.3.0-preview.2", "0.3.0-preview.2"),
        ("0.3.0-preview.2", "0.3.0-preview.1"),
    ] {
        if candidate == "0.3.0-preview.1" {
            publish_release(&feed, &pair, lang, "nightly", "0.3.0-preview.1", &preview_1);
        } else {
            publish_release(&feed, &pair, lang, "nightly", "0.3.0-preview.2", &preview_2);
        }
        for auto in [false, true] {
            let home = fresh_home("preview-chain-blocked");
            let exe = seed_exe(&home, &preview_1);
            let engine = engine_for(
                &feed,
                lang,
                &home,
                &exe,
                &public_key,
                current,
                Some(UpdateTrack::Nightly),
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
                    latest: candidate.into(),
                },
                "same-channel preview must reject {candidate} over {current} (auto={auto})"
            );
            assert_not_installed(&home, &exe, &preview_1);
            let status = read_status_json(&home);
            assert_eq!(status["track"], "nightly");
            assert_eq!(status["status"], "up_to_date");
            let _ = fs::remove_dir_all(&home);
        }
    }
}
