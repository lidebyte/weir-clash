// Tests are organized by domain under tests/.
#[cfg(test)]
use super::*;

use std::collections::HashMap;

use std::path::Path;

use std::sync::{Arc, Mutex as StdMutex};

use serde_json::Value;

use crate::boot_guard::prev_path_for;

use crate::test_http::{MockHttpRequest, MockHttpResponse, MockHttpServer};

use crate::test_zip::valid_package_bytes;

fn engine() -> UpdateEngine {
    UpdateEngine {
        home: PathBuf::from("."),
        feed_url: String::new(),
        feed_dev: None,
        feed_stable: Some("https://example.test/stable.json".into()),
        feed_nightly: Some("https://example.test/nightly.json".into()),
        current_version: "0.2.0".into(),
        current_track: None,
        public_key: String::new(),
        exe: PathBuf::from("Weir.exe"),
    }
}

fn fresh_home(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "weir-updater-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0)
    ));
    fs::create_dir_all(&dir).expect("create temp home");
    dir
}

fn test_keypair() -> (minisign::KeyPair, String) {
    let pair = minisign::KeyPair::generate_unencrypted_keypair(minisign::KeyAlgorithm::Ed25519)
        .expect("generate keypair");
    let public_key = pair.pk.to_box().expect("public key box").into_string();
    (pair, public_key)
}

fn sign_bytes(pair: &minisign::KeyPair, bytes: &[u8]) -> String {
    minisign::sign(
        None,
        &pair.sk,
        std::io::Cursor::new(bytes),
        None,
        Some("weir release asset"),
    )
    .expect("sign bytes")
    .into_string()
}

#[allow(clippy::too_many_arguments)]
fn manifest_bytes(
    track: &str,
    version: &str,
    lang: &str,
    ui_url: &str,
    ui_bytes: &[u8],
    ui_signature: &str,
    core_url: &str,
    core_bytes: &[u8],
    core_signature: &str,
    package_url: &str,
) -> Vec<u8> {
    let asset = |url: &str, bytes: &[u8], signature: &str| {
        json!({
            "url": url,
            "sha256": sha256_hex(bytes),
            "size": bytes.len(),
            "signature": signature,
        })
    };
    let package_bytes = valid_package_bytes(ui_bytes, core_bytes, &[]);
    let mut channels = serde_json::Map::new();
    channels.insert(
        track.to_string(),
        json!({
            "version": version,
            "published_at": "2026-12-22T08:08:39Z",
            "notes": format!("Weir {version} ({track}, {lang})"),
            "lang": lang,
            "ui": asset(ui_url, ui_bytes, ui_signature),
            "core": asset(core_url, core_bytes, core_signature),
            "package": {
                "url": package_url,
                "sha256": sha256_hex(&package_bytes),
                "size": package_bytes.len(),
            },
        }),
    );
    serde_json::to_vec(&json!({
        "schema": UPDATE_MANIFEST_SCHEMA,
        "min_contract": UPDATE_CONTRACT_VERSION,
        "core_recommended": "v1.19.35",
        "channels": Value::Object(channels),
    }))
    .expect("serialize manifest")
}

fn manifest_with_fields(
    version: &str,
    lang: &str,
    schema: u32,
    min_contract: u32,
    track: Option<&str>,
) -> Vec<u8> {
    let mut channels = serde_json::Map::new();
    if let Some(track) = track {
        channels.insert(
            track.to_string(),
            json!({
                "version": version,
                "published_at": "2026-12-22T08:08:39Z",
                "notes": format!("Weir {version} ({track}, {lang})"),
                "lang": lang,
                "ui": {
                    "url": "https://example.test/Weir.exe",
                    "sha256": "00".repeat(32),
                    "size": 1,
                    "signature": "sig",
                },
                "package": {
                    "url": "https://example.test/Weir-zh-portable.zip",
                    "sha256": "11".repeat(32),
                    "size": 1,
                },
            }),
        );
    }
    serde_json::to_vec(&json!({
        "schema": schema,
        "min_contract": min_contract,
        "core_recommended": "v1.19.35",
        "channels": Value::Object(channels),
    }))
    .expect("serialize manifest")
}

struct MockFeed {
    routes: Arc<StdMutex<HashMap<String, Vec<u8>>>>,
    requests: Arc<StdMutex<Vec<String>>>,
    if_none_match: Arc<StdMutex<Vec<String>>>,
    server: MockHttpServer,
}

impl MockFeed {
    fn start<F>(build_routes: F) -> Self
    where
        F: FnOnce(&str) -> HashMap<String, Vec<u8>>,
    {
        let routes = Arc::new(StdMutex::new(HashMap::new()));
        let requests = Arc::new(StdMutex::new(Vec::new()));
        let if_none_match = Arc::new(StdMutex::new(Vec::new()));
        let routes_for_build = Arc::clone(&routes);
        let routes_for_handler = Arc::clone(&routes);
        let requests_for_handler = Arc::clone(&requests);
        let if_none_match_for_handler = Arc::clone(&if_none_match);
        let server = MockHttpServer::start(move |base| {
            *routes_for_build.lock().unwrap() = build_routes(base);
            let routes = Arc::clone(&routes_for_handler);
            let requests = Arc::clone(&requests_for_handler);
            let if_none_match = Arc::clone(&if_none_match_for_handler);
            move |request: &MockHttpRequest| {
                requests.lock().unwrap().push(request.path.clone());
                if_none_match
                    .lock()
                    .unwrap()
                    .push(request.if_none_match.clone());
                let body = match routes.lock().unwrap().get(&request.path) {
                    Some(body) => body.clone(),
                    None => return MockHttpResponse::new(404, Vec::new()),
                };
                let digest = sha256_hex(&body);
                let etag = format!("\"{}\"", &digest[..24]);
                if !request.if_none_match.is_empty() && request.if_none_match == etag {
                    return MockHttpResponse::new(304, Vec::new()).header("ETag", etag);
                }
                MockHttpResponse::new(200, body)
                    .header("Content-Type", "application/octet-stream")
                    .header("ETag", etag)
            }
        });
        Self {
            routes,
            requests,
            if_none_match,
            server,
        }
    }

    fn url(&self, path: &str) -> String {
        self.server.url(path)
    }

    fn set_route(&self, path: &str, body: Vec<u8>) {
        self.routes.lock().unwrap().insert(path.to_string(), body);
    }

    fn requests(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }

    fn if_none_match_headers(&self) -> Vec<String> {
        self.if_none_match.lock().unwrap().clone()
    }

    fn clear_requests(&self) {
        self.requests.lock().unwrap().clear();
        self.if_none_match.lock().unwrap().clear();
    }
}

fn publish_release(
    feed: &MockFeed,
    pair: &minisign::KeyPair,
    lang: &str,
    track: &str,
    version: &str,
    ui_bytes: &[u8],
) -> (String, Vec<u8>) {
    let asset_base = format!("/assets/{track}/{version}");
    let ui_url = feed.url(&format!("{asset_base}/Weir-{lang}.exe"));
    let core_url = feed.url(&format!("{asset_base}/mihomo.exe"));
    let package_url = feed.url(&format!("{asset_base}/Weir-{lang}-portable.zip"));
    let core_bytes = b"core-binary-fixture".to_vec();
    let package_bytes = valid_package_bytes(ui_bytes, &core_bytes, &[]);
    let ui_sig = sign_bytes(pair, ui_bytes);
    let core_sig = sign_bytes(pair, &core_bytes);
    let manifest = manifest_bytes(
        track,
        version,
        lang,
        &ui_url,
        ui_bytes,
        &ui_sig,
        &core_url,
        &core_bytes,
        &core_sig,
        &package_url,
    );
    let manifest_path = format!("/{track}/update-manifest-{lang}.json");
    let signature = sign_bytes(pair, &manifest);
    feed.set_route(&manifest_path, manifest.clone());
    feed.set_route(&format!("{manifest_path}.minisig"), signature.into_bytes());
    feed.set_route(&format!("{asset_base}/Weir-{lang}.exe"), ui_bytes.to_vec());
    feed.set_route(&format!("{asset_base}/mihomo.exe"), core_bytes);
    feed.set_route(
        &format!("{asset_base}/Weir-{lang}-portable.zip"),
        package_bytes,
    );
    (manifest_path, manifest)
}

fn publish_fields_manifest(
    feed: &MockFeed,
    pair: &minisign::KeyPair,
    path: &str,
    manifest: Vec<u8>,
) {
    let signature = sign_bytes(pair, &manifest);
    feed.set_route(path, manifest);
    feed.set_route(&format!("{path}.minisig"), signature.into_bytes());
}

fn mock_etag(manifest: &[u8]) -> String {
    format!("\"{}\"", &sha256_hex(manifest)[..24])
}

fn seed_exe(home: &Path, bytes: &[u8]) -> PathBuf {
    let exe = home.join("Weir.exe");
    fs::write(&exe, bytes).expect("write fixture exe");
    let bin = home.join("bin");
    fs::create_dir_all(&bin).expect("create fixture bin");
    for (name, data) in [
        ("weir.exe", b"old-cli-fixture".as_slice()),
        ("mihomo.exe", b"old-core-fixture".as_slice()),
        ("weir-tun-service.exe", b"old-tun-fixture".as_slice()),
        (
            "weir-tun-service-install.exe",
            b"old-tun-install".as_slice(),
        ),
        (
            "weir-tun-service-uninstall.exe",
            b"old-tun-uninstall".as_slice(),
        ),
        ("weir-uninstall.exe", b"old-uninstaller".as_slice()),
    ] {
        fs::write(bin.join(name), data).expect("write fixture bin file");
    }
    exe
}

fn engine_for(
    feed: &MockFeed,
    lang: &str,
    home: &Path,
    exe: &Path,
    public_key: &str,
    current_version: &str,
    current_track: Option<UpdateTrack>,
) -> UpdateEngine {
    UpdateEngine {
        home: home.to_path_buf(),
        feed_url: String::new(),
        feed_dev: None,
        feed_stable: Some(feed.url(&format!("/stable/update-manifest-{lang}.json"))),
        feed_nightly: Some(feed.url(&format!("/nightly/update-manifest-{lang}.json"))),
        current_version: current_version.to_string(),
        current_track,
        public_key: public_key.to_string(),
        exe: exe.to_path_buf(),
    }
}

fn simulated_replace(_exe: &Path) -> impl FnOnce(&Path) -> Result<(), String> + '_ {
    move |_staged| Ok(())
}

fn restore_exe_replace(exe: &Path) -> impl FnOnce(&Path) -> Result<(), String> + '_ {
    move |staged| {
        fs::copy(staged, exe)
            .map(|_| ())
            .map_err(|err| err.to_string())
    }
}

fn read_status_json(home: &Path) -> Value {
    serde_json::from_slice(
        &fs::read(home.join("updater").join("status.json")).expect("read status.json"),
    )
    .expect("parse status.json")
}

fn assert_not_installed(home: &Path, exe: &Path, original_exe: &[u8]) {
    assert_eq!(fs::read(exe).expect("exe remains"), original_exe);
    assert!(
        !prev_path_for(exe).exists(),
        "rejected or blocked update must not create a .prev backup"
    );
    assert!(
        crate::boot_guard::load_state(home)
            .pending_version
            .is_none(),
        "rejected or blocked update must not record a pending version"
    );
}

fn signed_release_fixture(
    pair: &minisign::KeyPair,
    ui: &[u8],
    core: &[u8],
    package: &[u8],
    package_signature: Option<&str>,
) -> TrackRelease {
    let ui_signature = sign_bytes(pair, ui);
    let core_signature = sign_bytes(pair, core);
    let mut package_json = json!({
        "url": "https://example.test/Weir-zh-portable.zip",
        "sha256": sha256_hex(package),
        "size": package.len(),
    });
    if let Some(signature) = package_signature {
        package_json["signature"] = json!(signature);
    }
    serde_json::from_value(json!({
        "version": "0.3.7",
        "published_at": "2026-12-30T00:00:00Z",
        "notes": "fixture",
        "lang": weir_contract::build_info::LANG_CODE,
        "ui": {
            "url": "https://example.test/Weir.exe",
            "sha256": sha256_hex(ui),
            "size": ui.len(),
            "signature": ui_signature,
        },
        "core": {
            "url": "https://example.test/mihomo.exe",
            "sha256": sha256_hex(core),
            "size": core.len(),
            "signature": core_signature,
        },
        "package": package_json,
    }))
    .expect("release fixture")
}

fn stage_signed_fixture(
    tag: &str,
) -> (
    PathBuf,
    minisign::KeyPair,
    String,
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
    StagedPackage,
) {
    let lang = weir_contract::build_info::LANG_CODE;
    let (pair, public_key) = test_keypair();
    let ui = b"detached-ui-fixture".to_vec();
    let core = b"detached-core-fixture".to_vec();
    let package = valid_package_bytes(&ui, &core, &[]);
    let home = fresh_home(tag);
    let staged = crate::handoff::stage_package_with_notes(
        &home,
        "0.3.7",
        lang,
        &package,
        &sha256_hex(&package),
        &[],
    )
    .expect("stage package");
    (home, pair, public_key, ui, core, package, staged)
}

mod check;
mod download;
