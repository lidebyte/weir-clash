# Code Signing Policy

Weir is a free and open-source Windows desktop client for `mihomo`. This document defines the project's code signing policy, signing roles, and privacy commitments for official releases.

## Code Signing Policy

Official release artifacts are built exclusively by GitHub Actions from the public source in this repository. Maintainers do not build or sign release binaries on local machines.

Authenticode signing for official Windows release artifacts is performed through SignPath.io under the SignPath Foundation program. The signing scope covers:

- `Weir.exe` (Chinese and English UI builds)
- `weir.exe` (Chinese and English CLI builds)
- `weir-tun-service.exe`, `weir-tun-service-install.exe`, and `weir-tun-service-uninstall.exe`
- `Weir-zh-Setup.exe` and `Weir-en-Setup.exe`

Every official release also publishes Minisign Ed25519 signatures for the installers, update manifests, and `SHA256SUMS.txt`, together with `SHA256SUMS.txt` covering the final release artifacts. Raw executable signatures are carried in the signed update manifests. Users can verify every artifact independently with the published `weir-release.pub` Minisign key.

**Enrollment status:** SignPath Foundation onboarding is in preparation. The SignPath signing step is not yet enabled in `.github/workflows/release.yml`; until it is enabled, official releases carry the existing Minisign signatures and SHA-256 checksums only.

## Team and Roles

- **Release submitter (build initiator):** a repository maintainer who creates a release tag or manually dispatches the release workflow. The GitHub Actions workflow builds the artifacts, and the submitter opens the corresponding SignPath signing request.
- **Signing approver:** a designated maintainer with access to the SignPath project who is not the submitter for that signing request. The approver verifies the source commit, release tag, workflow run, test and hygiene results, and artifact hashes before approving.
- **Separation of duties:** self-approval is prohibited. The build submitter and the signing approver for a given release must be different people. If no second authorized maintainer is available to approve, the signing request must remain unapproved.
- **Key custody:** signing private keys and certificates are held by the SignPath.io managed signing service and are never stored in this repository, in GitHub Actions secrets, or on maintainer machines. The repository only stores public verification material such as the Minisign public key and workflow configuration.
- **Change control:** changes to `.github/workflows/release.yml`, signing configuration, or release scripts require maintainer review before the next signing request.

## Privacy Policy

Weir is local-first with zero telemetry:

- Weir does not collect, store, transmit, sell, or share personal data, device identifiers, installation IDs, usage statistics, crash reports, or behavioral telemetry.
- Weir does not operate any backend server, analytics service, or remote logging endpoint.
- User configuration, subscription URLs, proxy node credentials, rules, logs, diagnostics exports, and runtime state remain on the user's device under the local `runtime/` directory and are never uploaded by Weir.
- Network communication is limited to local loopback services, user-configured proxy traffic, and the optional signed GitHub Releases update check, which can be disabled in Settings.
- Signing and distribution through GitHub Actions, GitHub Releases, SignPath.io, and Winget do not require Weir to collect any user data.

## Release Pipeline Signing Order

When SignPath signing is enabled, Authenticode signatures must be applied before generating checksums, Minisign signatures, and update manifests:

1. Build the TUN service binaries. Authenticode-sign `weir-tun-service.exe`, `weir-tun-service-install.exe`, and `weir-tun-service-uninstall.exe` before the workspace build reads their hashes as compile-time SHA-256 anchors.
2. Build the Chinese and English UI and CLI binaries. Authenticode-sign `Weir.exe` and `weir.exe` for both language tracks before staging portable layouts and before creating the portable ZIP archives.
3. Build the NSIS installers from the already-signed payloads. Authenticode-sign `Weir-zh-Setup.exe` and `Weir-en-Setup.exe` before Minisign signing and checksum generation.
4. Generate Minisign signatures for the final signed installers and raw executables, build and Minisign-sign the update manifests, generate `SHA256SUMS.txt` over the final signed files, then Minisign-sign `SHA256SUMS.txt` before publishing the GitHub Release.

`mihomo.exe` is an upstream third-party binary pinned by SHA-256 in `release-pins.json`; it is not Authenticode-signed by Weir and remains covered by `SHA256SUMS.txt` and the release integrity checks.
