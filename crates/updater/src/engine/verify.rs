use super::*;

pub(super) fn validate_release_package(release: &TrackRelease) -> Result<(), String> {
    let Some(package) = release.package.as_ref() else {
        return Err("manifest release has no package payload".to_string());
    };
    if package.url.trim().is_empty() {
        return Err("package payload URL is empty".to_string());
    }
    let digest = package.sha256.trim();
    if digest.len() != 64 || !digest.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return Err("package payload digest is invalid".to_string());
    }
    if package.size > MAX_PACKAGE_BYTES as u64 {
        return Err("package payload exceeds the size limit".to_string());
    }
    Ok(())
}

pub(super) fn verify_staged_asset(
    payload_dir: &Path,
    staged: &StagedPackage,
    path: &str,
    asset: &UpdateAsset,
    public_key: &str,
) -> Result<(), String> {
    let Some(file) = staged.files.iter().find(|file| file.path == path) else {
        return Err("staged package is missing a manifest-declared binary".to_string());
    };
    if asset.size > 0 && file.size != asset.size {
        return Err("staged binary size does not match the signed manifest".to_string());
    }
    if !file.sha256.eq_ignore_ascii_case(asset.sha256.trim()) {
        return Err("staged binary digest does not match the signed manifest".to_string());
    }
    let bytes = fs::read(payload_dir.join(path))
        .map_err(|err| format!("cannot read staged binary for signature verification: {err}"))?;
    crate::verify::verify_bytes(&bytes, asset, public_key)
}

pub(super) fn verify_staged_package(
    stage_dir: &Path,
    staged: &StagedPackage,
    package: &crate::model::UpdatePackage,
    public_key: &str,
) -> Result<(), String> {
    let signature = package
        .signature
        .as_deref()
        .ok_or_else(|| "package signature field is absent".to_string())?;
    if !staged
        .package_sha256
        .eq_ignore_ascii_case(package.sha256.trim())
    {
        return Err("staged package digest does not match the signed manifest".to_string());
    }
    let bytes = fs::read(stage_dir.join("package.zip"))
        .map_err(|err| format!("cannot read staged package for signature verification: {err}"))?;
    let asset = UpdateAsset {
        url: package.url.clone(),
        sha256: package.sha256.clone(),
        size: package.size,
        signature: signature.to_string(),
    };
    crate::verify::verify_bytes(&bytes, &asset, public_key)
}

pub(super) fn verify_staged_assets(
    home: &Path,
    staged: &StagedPackage,
    release: &TrackRelease,
    public_key: &str,
) -> Result<(), String> {
    let stage_dir = crate::handoff::stage_dir_for(home, &staged.version)?;
    let payload_dir = stage_dir.join("payload");
    verify_staged_asset(&payload_dir, staged, "Weir.exe", &release.ui, public_key)?;
    if let Some(core) = release.core.as_ref() {
        verify_staged_asset(&payload_dir, staged, "bin/mihomo.exe", core, public_key)?;
    }
    if let Some(package) = release.package.as_ref()
        && package.signature.is_some()
    {
        verify_staged_package(&stage_dir, staged, package, public_key)?;
    }
    Ok(())
}
