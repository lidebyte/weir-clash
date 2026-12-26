#!/usr/bin/env python3
"""Generate winget-pkgs schema 1.6.0 manifests for Weir release installers."""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys

MANIFEST_VERSION = "1.6.0"
DEFAULT_PACKAGE_ID = "Weir.Weir"
DEFAULT_REPO = "weir9943/weir-clash"
DEFAULT_OUT_DIR = "dist/winget"
DEFAULT_NSI = pathlib.Path(__file__).resolve().parent / "installer" / "weir-installer.nsi"

INSTALLER_ASSETS = (
    ("en-US", "Weir-en-Setup.exe"),
    ("zh-CN", "Weir-zh-Setup.exe"),
)

SHORT_DESCRIPTION_EN = (
    "A lightweight native Windows desktop client for mihomo, built with Rust and "
    "GPUI, with zero telemetry."
)
DESCRIPTION_EN = (
    "Weir is a local-first Windows desktop client for mihomo with native Paper and "
    "Ink themes. It ships separate Chinese and English builds, runs without Electron "
    "or WebView, supports Clash profiles and subscriptions, and collects no telemetry."
)
# Keep the source ASCII-only for the public hygiene gate; emit localized text at runtime.
SHORT_DESCRIPTION_ZH = (
    "\u8f7b\u91cf\u3001\u539f\u751f\u7684 Windows \u684c\u9762\u5ba2\u6237\u7aef\uff0c"
    "\u57fa\u4e8e mihomo \u4e0e Rust/GPUI \u6784\u5efa\uff0c\u96f6\u9065\u6d4b\u3002"
)
DESCRIPTION_ZH = (
    "Weir \u662f\u672c\u5730\u4f18\u5148\u7684 Windows \u684c\u9762\u5ba2\u6237\u7aef\uff0c"
    "\u5185\u7f6e Paper \u4e0e Ink \u53cc\u4e3b\u9898\uff0c\u63d0\u4f9b\u72ec\u7acb\u7684"
    "\u4e2d\u82f1\u6587\u6784\u5efa\uff1b\u65e0\u9700 Electron \u6216 WebView\uff0c\u652f\u6301 "
    "Clash \u914d\u7f6e\u4e0e\u8ba2\u9605\uff0c\u4e0d\u6536\u96c6\u4efb\u4f55\u9065\u6d4b"
    "\u6570\u636e\u3002"
)
TAGS_EN = ("proxy", "mihomo", "clash", "windows", "desktop-client")
TAGS_ZH = (
    "\u4ee3\u7406",
    "mihomo",
    "Clash",
    "Windows",
    "\u684c\u9762\u5ba2\u6237\u7aef",
)

PACKAGE_ID_RE = re.compile(
    r'^[^.\s\\/:*?"<>|\x01-\x1f]{1,32}(?:\.[^.\s\\/:*?"<>|\x01-\x1f]{1,32}){1,7}$'
)
VERSION_RE = re.compile(r"^[0-9A-Za-z][0-9A-Za-z.+-]{0,127}$")
TAG_RE = re.compile(r"^v[0-9A-Za-z][0-9A-Za-z.+-]{0,127}$")
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
CHECKSUM_LINE_RE = re.compile(r"^([0-9A-Fa-f]{64})  (\S.*)$")
NSIS_REG_RE = re.compile(
    r'^\s*WriteRegStr\s+HKCU\s+"([^"]+)"\s+"([^"]+)"\s+"([^"]*)"\s*$',
    re.MULTILINE,
)
NSIS_MACRO_RE = re.compile(r"\$\{([A-Za-z0-9_]+)\}")
NSIS_FIELDS = ("DisplayName", "Publisher", "DisplayVersion")


class WingetManifestError(RuntimeError):
    pass


def validate_inputs(version: str, tag: str, package_id: str, repo: str) -> None:
    if not VERSION_RE.fullmatch(version):
        raise WingetManifestError(f"invalid release version: {version!r}")
    if not TAG_RE.fullmatch(tag):
        raise WingetManifestError(f"invalid release tag: {tag!r}")
    if not PACKAGE_ID_RE.fullmatch(package_id):
        raise WingetManifestError(f"invalid winget package identifier: {package_id!r}")
    if not REPO_RE.fullmatch(repo) or ".." in repo:
        raise WingetManifestError(f"invalid GitHub repository slug: {repo!r}")


def parse_sha256sums(path: pathlib.Path) -> dict[str, str]:
    try:
        text = path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise WingetManifestError(
            f"cannot read SHA256SUMS.txt at {path}: {exc}"
        ) from exc
    sums: dict[str, str] = {}
    for lineno, raw_line in enumerate(text.splitlines(), 1):
        line = raw_line.strip()
        if not line:
            continue
        match = CHECKSUM_LINE_RE.fullmatch(line)
        if not match:
            raise WingetManifestError(
                f"invalid SHA-256 line {lineno} in SHA256SUMS.txt: "
                "expected '<64 hex>  <filename>'"
            )
        digest, name = match.group(1).lower(), match.group(2).strip()
        if name in sums:
            raise WingetManifestError(
                f"duplicate SHA-256 entry for {name} in SHA256SUMS.txt"
            )
        sums[name] = digest
    for _locale, asset in INSTALLER_ASSETS:
        if asset not in sums:
            raise WingetManifestError(
                f"missing target installer artifact {asset} in SHA256SUMS.txt"
            )
    return sums


def resolve_nsis_value(value: str, version: str, field: str) -> str:
    def replace(match: re.Match[str]) -> str:
        macro = match.group(1)
        if macro == "WEIR_VERSION":
            return version
        raise WingetManifestError(
            f"weir-installer.nsi {field} uses unsupported macro ${{{macro}}}"
        )

    return NSIS_MACRO_RE.sub(replace, value)


def parse_nsis_fields(path: pathlib.Path, version: str) -> dict[str, str]:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise WingetManifestError(f"cannot read NSIS template {path}: {exc}") from exc
    raw: dict[str, str] = {}
    for key, field, value in NSIS_REG_RE.findall(text):
        if key.strip() != "$UninstallRegKey" or field.strip() not in NSIS_FIELDS:
            continue
        name = field.strip()
        if name in raw:
            raise WingetManifestError(
                f"weir-installer.nsi defines duplicate Uninstall registry field {name}"
            )
        raw[name] = value
    fields: dict[str, str] = {}
    for name in NSIS_FIELDS:
        if name not in raw:
            raise WingetManifestError(
                f"weir-installer.nsi is missing Uninstall registry field {name}"
            )
        resolved = resolve_nsis_value(raw[name], version, name).strip()
        if not resolved:
            raise WingetManifestError(f"weir-installer.nsi {name} is empty")
        fields[name] = resolved
    if fields["DisplayVersion"] != version:
        raise WingetManifestError(
            "weir-installer.nsi DisplayVersion "
            f"{fields['DisplayVersion']!r} does not match release version {version!r}"
        )
    return fields


def build_manifests(
    version: str,
    tag: str,
    sums: dict[str, str],
    nsis_fields: dict[str, str],
    package_id: str,
    repo: str,
    include_zh_cn: bool,
) -> list[tuple[str, str, dict]]:
    base_url = f"https://github.com/{repo}"
    download_base = f"{base_url}/releases/download/{tag}"
    apps_and_features = [
        {
            "DisplayName": nsis_fields["DisplayName"],
            "Publisher": nsis_fields["Publisher"],
            "DisplayVersion": nsis_fields["DisplayVersion"],
        }
    ]
    installers = []
    for locale, asset in INSTALLER_ASSETS:
        installers.append(
            {
                "Architecture": "x64",
                "InstallerLocale": locale,
                "InstallerUrl": f"{download_base}/{asset}",
                "InstallerSha256": sums[asset],
                "InstallerSwitches": {
                    "Silent": "/S",
                    "SilentWithProgress": "/S",
                },
                "AppsAndFeaturesEntries": [dict(entry) for entry in apps_and_features],
            }
        )

    manifests: list[tuple[str, str, dict]] = []
    manifests.append(
        (
            f"{package_id}.yaml",
            "version",
            {
                "PackageIdentifier": package_id,
                "PackageVersion": version,
                "DefaultLocale": "en-US",
                "ManifestType": "version",
                "ManifestVersion": MANIFEST_VERSION,
            },
        )
    )
    manifests.append(
        (
            f"{package_id}.installer.yaml",
            "installer",
            {
                "PackageIdentifier": package_id,
                "PackageVersion": version,
                "InstallerType": "nullsoft",
                "Scope": "user",
                "InstallModes": ["interactive", "silent", "silentWithProgress"],
                "UpgradeBehavior": "install",
                "Installers": installers,
                "ManifestType": "installer",
                "ManifestVersion": MANIFEST_VERSION,
            },
        )
    )

    def locale_manifest(
        locale: str, short_description: str, description: str, tags
    ) -> tuple[str, str, dict]:
        return (
            f"{package_id}.locale.{locale}.yaml",
            "locale",
            {
                "PackageIdentifier": package_id,
                "PackageVersion": version,
                "PackageLocale": locale,
                "Publisher": nsis_fields["Publisher"],
                "PackageName": nsis_fields["DisplayName"],
                "PackageUrl": base_url,
                "PublisherUrl": base_url,
                "License": "GPL-3.0-only",
                "LicenseUrl": f"{base_url}/blob/main/LICENSE",
                "ShortDescription": short_description,
                "Description": description,
                "Tags": list(tags),
                "ReleaseNotesUrl": f"{base_url}/releases/tag/{tag}",
                "ManifestType": "locale",
                "ManifestVersion": MANIFEST_VERSION,
            },
        )

    manifests.append(
        locale_manifest(
            "en-US", SHORT_DESCRIPTION_EN, DESCRIPTION_EN, TAGS_EN
        )
    )
    if include_zh_cn:
        manifests.append(
            locale_manifest(
                "zh-CN", SHORT_DESCRIPTION_ZH, DESCRIPTION_ZH, TAGS_ZH
            )
        )
    return manifests


def yaml_scalar(value) -> str:
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    raise TypeError(f"unsupported YAML scalar type: {type(value).__name__}")


def emit_yaml_node(value, indent: int) -> list[str]:
    spaces = " " * indent
    if isinstance(value, dict):
        lines: list[str] = []
        for key, item in value.items():
            if isinstance(item, (dict, list)):
                lines.append(f"{spaces}{key}:")
                lines.extend(emit_yaml_node(item, indent + 2))
            else:
                lines.append(f"{spaces}{key}: {yaml_scalar(item)}")
        return lines
    if isinstance(value, list):
        lines = []
        for item in value:
            if isinstance(item, dict):
                first = True
                for key, child in item.items():
                    prefix = f"{spaces}- " if first else f"{spaces}  "
                    if isinstance(child, (dict, list)):
                        lines.append(f"{prefix}{key}:")
                        lines.extend(emit_yaml_node(child, indent + 4))
                    else:
                        lines.append(f"{prefix}{key}: {yaml_scalar(child)}")
                    first = False
            else:
                lines.append(f"{spaces}- {yaml_scalar(item)}")
        return lines
    raise TypeError(f"unsupported YAML node type: {type(value).__name__}")


def render_yaml(document: dict, schema_name: str) -> str:
    header = (
        "# yaml-language-server: $schema=https://aka.ms/"
        f"winget-manifest.{schema_name}.{MANIFEST_VERSION}.schema.json"
    )
    lines = [header, "", *emit_yaml_node(document, 0)]
    return "\n".join(lines) + "\n"


def write_manifests(
    out_dir: pathlib.Path, manifests: list[tuple[str, str, dict]]
) -> None:
    rendered = [
        (out_dir / filename, render_yaml(document, schema_name))
        for filename, schema_name, document in manifests
    ]
    try:
        out_dir.mkdir(parents=True, exist_ok=True)
        for target, text in rendered:
            tmp = target.with_name(target.name + ".tmp")
            tmp.write_bytes(text.encode("utf-8"))
            tmp.replace(target)
    except OSError as exc:
        raise WingetManifestError(f"cannot write winget manifests under {out_dir}: {exc}") from exc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True, help="Release PackageVersion value")
    parser.add_argument("--tag", required=True, help="GitHub Release tag, for example v0.3.3-dev.6")
    parser.add_argument("--sha256sums", required=True, help="Path to release SHA256SUMS.txt")
    parser.add_argument("--out-dir", default=DEFAULT_OUT_DIR, help="Directory for generated manifests")
    parser.add_argument("--nsi", default=str(DEFAULT_NSI), help="Path to scripts/installer/weir-installer.nsi")
    parser.add_argument("--package-id", default=DEFAULT_PACKAGE_ID, help="Winget PackageIdentifier")
    parser.add_argument("--repo", default=DEFAULT_REPO, help="GitHub owner/repo slug")
    parser.add_argument(
        "--include-zh-cn",
        action="store_true",
        help="Also emit the optional zh-CN locale manifest",
    )
    args = parser.parse_args(argv)
    try:
        validate_inputs(args.version, args.tag, args.package_id, args.repo)
        sums = parse_sha256sums(pathlib.Path(args.sha256sums))
        nsis_fields = parse_nsis_fields(pathlib.Path(args.nsi), args.version)
        manifests = build_manifests(
            args.version,
            args.tag,
            sums,
            nsis_fields,
            args.package_id,
            args.repo,
            args.include_zh_cn,
        )
        write_manifests(pathlib.Path(args.out_dir), manifests)
    except WingetManifestError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(
        f"Generated {len(manifests)} winget manifests for "
        f"{args.package_id} {args.version} in {args.out_dir}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
