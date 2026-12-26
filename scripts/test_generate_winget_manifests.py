#!/usr/bin/env python3
"""Unit tests for scripts/generate_winget_manifests.py."""

from __future__ import annotations

import pathlib
import re
import subprocess
import sys
import tempfile
import unittest

import yaml

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent
REPO_ROOT = SCRIPTS_DIR.parent
GENERATOR = SCRIPTS_DIR / "generate_winget_manifests.py"
NSIS_TEMPLATE = SCRIPTS_DIR / "installer" / "weir-installer.nsi"

VERSION = "0.3.3-dev-45"
TAG = "v0.3.3-dev.6"
EN_HASH = "ab" * 32
ZH_HASH = "cd" * 32
REPO_SLUG = "weir9943/weir-clash"


def run_generator(args):
    return subprocess.run(
        [sys.executable, "-B", str(GENERATOR), *args],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )


def write_checksums(path, entries=None, extra_lines=()):
    if entries is None:
        entries = [
            ("Weir-en-Setup.exe", EN_HASH),
            ("Weir-zh-Setup.exe", ZH_HASH),
        ]
    lines = [f"{digest}  {name}" for name, digest in entries]
    lines.extend(extra_lines)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def load_yaml(path):
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def parse_nsis_registry_fields(text):
    fields = {}
    pattern = re.compile(
        r'^\s*WriteRegStr\s+HKCU\s+"\$UninstallRegKey"\s+"([^"]+)"\s+"([^"]*)"\s*$',
        re.MULTILINE,
    )
    for key, value in pattern.findall(text):
        fields[key] = value
    return fields


class GenerateWingetManifestsTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="weir-winget-test-")
        self.tmp = pathlib.Path(self._tmp.name)
        self.sums = self.tmp / "SHA256SUMS.txt"
        self.out = self.tmp / "out"
        write_checksums(self.sums)
        self.base_args = [
            "--version",
            VERSION,
            "--tag",
            TAG,
            "--sha256sums",
            str(self.sums),
            "--out-dir",
            str(self.out),
            "--nsi",
            str(NSIS_TEMPLATE),
        ]

    def tearDown(self):
        self._tmp.cleanup()

    def test_generates_schema_160_manifests_matching_checksums_and_nsis(self):
        proc = run_generator(self.base_args)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        files = sorted(path.name for path in self.out.iterdir())
        self.assertEqual(
            files,
            [
                "Weir.Weir.installer.yaml",
                "Weir.Weir.locale.en-US.yaml",
                "Weir.Weir.yaml",
            ],
        )

        version_doc = load_yaml(self.out / "Weir.Weir.yaml")
        self.assertEqual(
            version_doc,
            {
                "PackageIdentifier": "Weir.Weir",
                "PackageVersion": VERSION,
                "DefaultLocale": "en-US",
                "ManifestType": "version",
                "ManifestVersion": "1.6.0",
            },
        )

        installer_doc = load_yaml(self.out / "Weir.Weir.installer.yaml")
        self.assertEqual(installer_doc["PackageIdentifier"], "Weir.Weir")
        self.assertEqual(installer_doc["PackageVersion"], VERSION)
        self.assertEqual(installer_doc["InstallerType"], "nullsoft")
        self.assertEqual(installer_doc["Scope"], "user")
        self.assertEqual(
            installer_doc["InstallModes"],
            ["interactive", "silent", "silentWithProgress"],
        )
        self.assertEqual(installer_doc["UpgradeBehavior"], "install")
        self.assertEqual(installer_doc["ManifestType"], "installer")
        self.assertEqual(installer_doc["ManifestVersion"], "1.6.0")

        expected = {
            "Weir-en-Setup.exe": ("en-US", EN_HASH),
            "Weir-zh-Setup.exe": ("zh-CN", ZH_HASH),
        }
        seen = set()
        for item in installer_doc["Installers"]:
            asset = item["InstallerUrl"].rsplit("/", 1)[-1]
            self.assertIn(asset, expected)
            locale, digest = expected[asset]
            self.assertEqual(item["Architecture"], "x64")
            self.assertEqual(item["InstallerLocale"], locale)
            self.assertEqual(item["InstallerSha256"], digest)
            self.assertEqual(
                item["InstallerUrl"],
                f"https://github.com/{REPO_SLUG}/releases/download/{TAG}/{asset}",
            )
            self.assertEqual(item["InstallerSwitches"]["Silent"], "/S")
            self.assertEqual(item["InstallerSwitches"]["SilentWithProgress"], "/S")
            self.assertEqual(
                item["AppsAndFeaturesEntries"],
                [
                    {
                        "DisplayName": "Weir",
                        "Publisher": "Weir",
                        "DisplayVersion": VERSION,
                    }
                ],
            )
            seen.add(asset)
        self.assertEqual(seen, set(expected))

        locale_doc = load_yaml(self.out / "Weir.Weir.locale.en-US.yaml")
        self.assertEqual(locale_doc["PackageIdentifier"], "Weir.Weir")
        self.assertEqual(locale_doc["PackageVersion"], VERSION)
        self.assertEqual(locale_doc["PackageLocale"], "en-US")
        self.assertEqual(locale_doc["Publisher"], "Weir")
        self.assertEqual(locale_doc["PackageName"], "Weir")
        self.assertEqual(locale_doc["License"], "GPL-3.0-only")
        self.assertEqual(
            locale_doc["LicenseUrl"],
            f"https://github.com/{REPO_SLUG}/blob/main/LICENSE",
        )
        self.assertEqual(locale_doc["PackageUrl"], f"https://github.com/{REPO_SLUG}")
        self.assertGreaterEqual(len(locale_doc["ShortDescription"]), 3)
        self.assertGreaterEqual(len(locale_doc["Description"]), 3)
        self.assertEqual(locale_doc["ManifestType"], "locale")
        self.assertEqual(locale_doc["ManifestVersion"], "1.6.0")
        self.assertEqual(
            locale_doc["ReleaseNotesUrl"],
            f"https://github.com/{REPO_SLUG}/releases/tag/{TAG}",
        )

        installer_text = (self.out / "Weir.Weir.installer.yaml").read_text(
            encoding="utf-8"
        )
        self.assertIn("winget-manifest.installer.1.6.0.schema.json", installer_text)

    def test_optional_zh_cn_locale_manifest_is_generated_only_when_requested(self):
        proc = run_generator(self.base_args)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertFalse((self.out / "Weir.Weir.locale.zh-CN.yaml").exists())

        out_zh = self.tmp / "out-zh"
        zh_args = [arg if arg != str(self.out) else str(out_zh) for arg in self.base_args]
        proc = run_generator([*zh_args, "--include-zh-cn"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        zh_path = out_zh / "Weir.Weir.locale.zh-CN.yaml"
        self.assertTrue(zh_path.is_file())
        zh_doc = load_yaml(zh_path)
        en_doc = load_yaml(self.out / "Weir.Weir.locale.en-US.yaml")
        self.assertEqual(zh_doc["PackageIdentifier"], "Weir.Weir")
        self.assertEqual(zh_doc["PackageVersion"], VERSION)
        self.assertEqual(zh_doc["PackageLocale"], "zh-CN")
        self.assertEqual(zh_doc["Publisher"], "Weir")
        self.assertEqual(zh_doc["PackageName"], "Weir")
        self.assertEqual(zh_doc["ManifestType"], "locale")
        self.assertEqual(zh_doc["ManifestVersion"], "1.6.0")
        self.assertEqual(
            zh_doc["ReleaseNotesUrl"],
            f"https://github.com/{REPO_SLUG}/releases/tag/{TAG}",
        )
        self.assertNotEqual(zh_doc["ShortDescription"], en_doc["ShortDescription"])
        self.assertTrue(any(ord(ch) > 127 for ch in zh_doc["ShortDescription"]))
        self.assertTrue(any(ord(ch) > 127 for ch in zh_doc["Description"]))

    def test_rejects_invalid_sha256_format(self):
        cases = {
            "short": [
                ("Weir-en-Setup.exe", "ab" * 31),
                ("Weir-zh-Setup.exe", ZH_HASH),
            ],
            "long": [
                ("Weir-en-Setup.exe", "ab" * 33),
                ("Weir-zh-Setup.exe", ZH_HASH),
            ],
            "non-hex": [
                ("Weir-en-Setup.exe", "zz" * 32),
                ("Weir-zh-Setup.exe", ZH_HASH),
            ],
        }
        for label, entries in cases.items():
            with self.subTest(label=label):
                out = self.tmp / f"bad-{label}"
                sums = self.tmp / f"bad-{label}.txt"
                write_checksums(sums, entries)
                proc = run_generator(
                    [
                        "--version",
                        VERSION,
                        "--tag",
                        TAG,
                        "--sha256sums",
                        str(sums),
                        "--out-dir",
                        str(out),
                        "--nsi",
                        str(NSIS_TEMPLATE),
                    ]
                )
                self.assertNotEqual(proc.returncode, 0)
                self.assertRegex(proc.stderr, r"SHA-?256")
                self.assertFalse(out.exists() and any(out.iterdir()))

        with self.subTest(label="malformed-separator"):
            out = self.tmp / "bad-separator"
            sums = self.tmp / "bad-separator.txt"
            sums.write_text(
                f"{EN_HASH} Weir-en-Setup.exe\n{ZH_HASH}  Weir-zh-Setup.exe\n",
                encoding="utf-8",
            )
            proc = run_generator(
                [
                    "--version",
                    VERSION,
                    "--tag",
                    TAG,
                    "--sha256sums",
                    str(sums),
                    "--out-dir",
                    str(out),
                    "--nsi",
                    str(NSIS_TEMPLATE),
                ]
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertRegex(proc.stderr, r"SHA-?256")
            self.assertFalse(out.exists() and any(out.iterdir()))

    def test_missing_target_installer_artifact_fails(self):
        for missing in ("Weir-en-Setup.exe", "Weir-zh-Setup.exe"):
            with self.subTest(missing=missing):
                out = self.tmp / f"missing-{missing}"
                sums = self.tmp / f"missing-{missing}.txt"
                entries = [
                    item
                    for item in [
                        ("Weir-en-Setup.exe", EN_HASH),
                        ("Weir-zh-Setup.exe", ZH_HASH),
                    ]
                    if item[0] != missing
                ]
                write_checksums(sums, entries)
                proc = run_generator(
                    [
                        "--version",
                        VERSION,
                        "--tag",
                        TAG,
                        "--sha256sums",
                        str(sums),
                        "--out-dir",
                        str(out),
                        "--nsi",
                        str(NSIS_TEMPLATE),
                    ]
                )
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn(missing, proc.stderr)
                self.assertFalse(out.exists() and any(out.iterdir()))

        with self.subTest(label="missing-checksum-file"):
            out = self.tmp / "missing-sums-file"
            proc = run_generator(
                [
                    "--version",
                    VERSION,
                    "--tag",
                    TAG,
                    "--sha256sums",
                    str(self.tmp / "does-not-exist.txt"),
                    "--out-dir",
                    str(out),
                    "--nsi",
                    str(NSIS_TEMPLATE),
                ]
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertRegex(proc.stderr, r"SHA256SUMS")
            self.assertFalse(out.exists() and any(out.iterdir()))

    def test_nsis_apps_and_features_fields_match_and_mismatch_fails(self):
        template_text = NSIS_TEMPLATE.read_text(encoding="utf-8")
        fields = parse_nsis_registry_fields(template_text)
        self.assertEqual(fields.get("DisplayName"), "Weir")
        self.assertEqual(fields.get("Publisher"), "Weir")
        self.assertEqual(fields.get("DisplayVersion"), "${WEIR_VERSION}")

        proc = run_generator(self.base_args)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        installer_doc = load_yaml(self.out / "Weir.Weir.installer.yaml")
        for item in installer_doc["Installers"]:
            self.assertEqual(
                item["AppsAndFeaturesEntries"],
                [
                    {
                        "DisplayName": fields["DisplayName"],
                        "Publisher": fields["Publisher"],
                        "DisplayVersion": VERSION,
                    }
                ],
            )

        custom_text = template_text.replace(
            '"DisplayName" "Weir"', '"DisplayName" "Weir Studio"'
        ).replace('"Publisher" "Weir"', '"Publisher" "Weir Studio"')
        custom_nsi = self.tmp / "custom.nsi"
        custom_nsi.write_text(custom_text, encoding="utf-8")
        custom_out = self.tmp / "custom-out"
        custom_args = [
            arg if arg != str(NSIS_TEMPLATE) else str(custom_nsi)
            for arg in self.base_args
        ]
        custom_args = [
            arg if arg != str(self.out) else str(custom_out) for arg in custom_args
        ]
        proc = run_generator(custom_args)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        custom_installer = load_yaml(custom_out / "Weir.Weir.installer.yaml")
        custom_en = load_yaml(custom_out / "Weir.Weir.locale.en-US.yaml")
        self.assertEqual(custom_en["Publisher"], "Weir Studio")
        self.assertEqual(custom_en["PackageName"], "Weir Studio")
        for item in custom_installer["Installers"]:
            self.assertEqual(
                item["AppsAndFeaturesEntries"][0],
                {
                    "DisplayName": "Weir Studio",
                    "Publisher": "Weir Studio",
                    "DisplayVersion": VERSION,
                },
            )

        mismatch_text = template_text.replace(
            '"DisplayVersion" "${WEIR_VERSION}"',
            '"DisplayVersion" "0.2.0"',
        )
        self.assertNotEqual(mismatch_text, template_text)
        mismatch_nsi = self.tmp / "mismatch.nsi"
        mismatch_nsi.write_text(mismatch_text, encoding="utf-8")
        mismatch_out = self.tmp / "mismatch-out"
        mismatch_args = [
            arg if arg != str(NSIS_TEMPLATE) else str(mismatch_nsi)
            for arg in self.base_args
        ]
        mismatch_args = [
            arg if arg != str(self.out) else str(mismatch_out)
            for arg in mismatch_args
        ]
        proc = run_generator(mismatch_args)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("DisplayVersion", proc.stderr)
        self.assertFalse(mismatch_out.exists() and any(mismatch_out.iterdir()))

        missing_publisher_text = template_text.replace(
            '  WriteRegStr HKCU "$UninstallRegKey" "Publisher" "Weir"\n', ""
        )
        self.assertNotEqual(missing_publisher_text, template_text)
        missing_nsi = self.tmp / "missing-publisher.nsi"
        missing_nsi.write_text(missing_publisher_text, encoding="utf-8")
        missing_out = self.tmp / "missing-publisher-out"
        missing_args = [
            arg if arg != str(NSIS_TEMPLATE) else str(missing_nsi)
            for arg in self.base_args
        ]
        missing_args = [
            arg if arg != str(self.out) else str(missing_out)
            for arg in missing_args
        ]
        proc = run_generator(missing_args)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("Publisher", proc.stderr)
        self.assertFalse(missing_out.exists() and any(missing_out.iterdir()))


if __name__ == "__main__":
    unittest.main()
