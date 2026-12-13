from __future__ import annotations

import json
import io
import copy
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from typing import Any
from contextlib import redirect_stderr
from unittest.mock import patch

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scripts.lib import orchestrator  # noqa: E402
from scripts.lib.sanitizer import SanitizationError, load_rules  # noqa: E402


def _read_fixture_os_release(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        values[key] = value.strip().strip('"').strip("'")
    return values


class MigrationRunner:
    def __init__(self, *, target_release: str, trusted_key: Path) -> None:
        self.target_release = target_release
        self.trusted_key = trusted_key
        self.calls: list[tuple[list[str], dict[str, Any]]] = []

    def __call__(self, argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        command = list(argv)
        self.calls.append((command, dict(kwargs)))
        if command[:4] == ["dnf5", "repo", "list", "--enabled"] and command[-1:] == ["--json"]:
            repos = [
                {"repo_id": "fedora", "enabled": True},
                {"repo_id": "updates", "enabled": True},
                {"repo_id": "rpmfusion-free", "enabled": True},
            ]
            return subprocess.CompletedProcess(command, 0, json.dumps(repos), "")
        if command[0] == "dnf5" and len(command) > 1 and command[1].startswith("--dump-repo-config="):
            repo = command[1].split("=", 1)[1]
            if repo not in {"fedora", "updates"}:
                return subprocess.CompletedProcess(command, 1, "", "")
            baseurl = (
                f"https://download-ib01.fedoraproject.org/pub/fedora/linux/releases/{self.target_release}/"
                "Everything/x86_64/os/"
                if repo == "fedora"
                else f"https://download-ib01.fedoraproject.org/pub/fedora/linux/updates/{self.target_release}/Everything/x86_64/"
            )
            text = (
                f'======== "{repo}" repository configuration\n'
                "enabled: true\n"
                "pkg_gpgcheck: true\n"
                f"baseurl: {baseurl}\n"
                f"gpgkey: {self.trusted_key.as_uri()}\n"
            )
            return subprocess.CompletedProcess(command, 0, text, "")
        if command[:3] == ["uv", "tool", "list"]:
            return subprocess.CompletedProcess(command, 0, "ruff v0.15.0\n", "")
        if command[:3] == ["rustup", "toolchain", "list"]:
            return subprocess.CompletedProcess(command, 0, "stable-x86_64-unknown-linux-gnu (default)\n", "")
        if command[:3] == ["rustup", "show", "active-toolchain"]:
            return subprocess.CompletedProcess(command, 0, "stable-x86_64-unknown-linux-gnu (default)\n", "")
        if command[:3] == ["rustup", "target", "list"]:
            return subprocess.CompletedProcess(command, 0, "x86_64-unknown-linux-gnu\n", "")
        if command[:3] == ["rustup", "component", "list"]:
            return subprocess.CompletedProcess(command, 0, "clippy-x86_64-unknown-linux-gnu\n", "")
        if command[:3] == ["cargo", "install", "--list"]:
            return subprocess.CompletedProcess(command, 0, "ripgrep v14.0.0:\n    rg\n", "")
        if command[0] == "code" and "--list-extensions" in command:
            return subprocess.CompletedProcess(command, 0, "", "")
        return subprocess.CompletedProcess(command, 0, "", "")


def _delegate(module: Any, *, available_tools: set[str], runner: MigrationRunner, trusted_keys: Path | None = None, has_gui: bool = False) -> Any:
    class Delegate:
        @staticmethod
        def apply(payload: dict[str, Any], context: dict[str, Any]) -> tuple[int, str]:
            adjusted = dict(context)
            adjusted["available_tools"] = sorted(available_tools)
            adjusted["run_command"] = runner
            adjusted["has_gui"] = has_gui
            if trusted_keys is not None:
                adjusted["trusted_gpg_key_dirs"] = [trusted_keys]
            return module.apply(payload, adjusted)

    return Delegate


class Ultramarine44To45Tests(unittest.TestCase):
    def test_export_sanitizer_preserves_only_the_gnome_uuid_exception(self) -> None:
        with (PROJECT_ROOT / "config" / "sync.toml").open("rb") as stream:
            sync = tomllib.load(stream)
        rules = load_rules(PROJECT_ROOT / "config" / "sanitize-rules.toml")
        base = {
            "schema_version": 1,
            "source": {"os_family": "Fedora", "fedora_release": "44", "arch": "x86_64"},
            "modules": {
                "gnome": {"dconf": "", "extensions": [{"uuid": "fixture@extensions.invalid", "enabled": True}]},
                "python": {"uv_tools": []},
            },
            "dotfiles": [],
        }

        def sanitize(candidate: dict[str, Any], home: Path) -> dict[str, Any]:
            return orchestrator._sanitize_export_manifest(
                candidate,
                home=home,
                source_fedora_version="44",
                source_username="source-fixture-user-71",
                source_hostname="source-fixture-host-71",
                rules=rules,
                sync=sync,
            )

        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory) / "fixture-home"
            home.mkdir()
            sanitized = sanitize(copy.deepcopy(base), home)
            self.assertEqual(
                sanitized["modules"]["gnome"]["extensions"][0]["uuid"],
                "fixture@extensions.invalid",
            )

            invalid_candidates = (
                ("person@example.invalid", "real email in another module value"),
                ("source-fixture-user-71@extensions.invalid", "source username embedded in UUID"),
                ("fixture@source-fixture-host-71.invalid", "source hostname embedded in UUID"),
                ("ghp_abcdefghijklmnopqrstuvwxyzABCDEFGHIJ@extensions.invalid", "secret pattern embedded in UUID"),
            )
            for value, label in invalid_candidates:
                with self.subTest(case=label):
                    candidate = copy.deepcopy(base)
                    if label == "real email in another module value":
                        candidate["modules"]["python"]["uv_tools"] = [value]
                    else:
                        candidate["modules"]["gnome"]["extensions"][0]["uuid"] = value
                    with self.assertRaises((orchestrator.SecurityAbort, SanitizationError)) as raised:
                        sanitize(candidate, home)
                    self.assertNotIn(value, str(raised.exception))

    def test_source_release_is_detected_from_ultramarine_fixture(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            fixture = Path(directory) / "os-release"
            fixture.write_text('ID=ultramarine\nID_LIKE="fedora"\nVERSION_ID=44\n', encoding="utf-8")
            values = _read_fixture_os_release(fixture)
            with patch.object(orchestrator, "_os_release_values", return_value=values):
                metadata = orchestrator._source_metadata(arch="x86_64")
        self.assertEqual(metadata["os_family"], "Fedora")
        self.assertEqual(metadata["fedora_release"], "44")

    def test_release_template_uses_target_45_instead_of_source_44(self) -> None:
        from scripts.modules import gnome

        rendered = gnome._render_variant(
            "'Fedora {{FEDORA_VERSION}}'",
            {"home": "/tmp/sava-fixture-home", "target_fedora_version": "45"},
        )
        self.assertEqual(rendered, "'Fedora 45'")
        self.assertNotIn("44", rendered)

    def test_fedora_derived_target_45_applies_safe_fixture_manifest_in_dry_run(self) -> None:
        # This end-to-end migration fixture models Ultramarine 44 -> a Fedora
        # derivative with a different distro ID on release 45. It exercises
        # the real DNF, GNOME, Python, Rust and IDE appliers with a fake runner.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fixture_home = root / "target-home"
            fixture_home.mkdir()
            key_dir = root / "trusted-keys"
            key_dir.mkdir()
            key = key_dir / "RPM-GPG-KEY-fedora-fixture"
            key.write_text("synthetic GPG key fixture", encoding="utf-8")
            runner = MigrationRunner(target_release="45", trusted_key=key)

            from scripts.modules import dnf, gnome  # noqa: PLC0415

            python = __import__("scripts.modules.python", fromlist=["python"])
            rust = __import__("scripts.modules.rust", fromlist=["rust"])
            ide = __import__("scripts.modules.ide_and_editors", fromlist=["ide_and_editors"])

            registry = {
                "dnf": _delegate(dnf, available_tools={"dnf5"}, runner=runner, trusted_keys=key_dir),
                "gnome": _delegate(gnome, available_tools=set(), runner=runner, has_gui=True),
                "python": _delegate(python, available_tools={"uv"}, runner=runner),
                "rust": _delegate(rust, available_tools={"rustup", "cargo"}, runner=runner),
                "ide_and_editors": _delegate(ide, available_tools={"code"}, runner=runner),
            }
            manifest = {
                "schema_version": 1,
                "source": {"os_family": "Fedora", "fedora_release": "44", "arch": "x86_64"},
                "modules": {
                    "dnf": {
                        "packages": ["vim-enhanced"],
                        "third_party_repository_ids": ["rpmfusion-free"],
                        "repository_auto_enable": False,
                    },
                    "gnome": {
                        "dconf": "[desktop/interface]\nclock-show-date=true\n",
                        # This conventional GNOME UUID resembles an email to
                        # the generic secret auditor; only this exact schema
                        # field is allowed to contain it.
                        "extensions": [{"uuid": "fixture@extensions.invalid", "enabled": True}],
                    },
                    "python": {
                        "uv_tools": ["ruff"],
                        "pipx_tools": [],
                        "poetry_plugins": [],
                        "pipx_injected": {},
                    },
                    "rust": {
                        "toolchains": [
                            {
                                "name": "stable-x86_64-unknown-linux-gnu",
                                "targets": ["x86_64-unknown-linux-gnu"],
                                "components": ["clippy-x86_64-unknown-linux-gnu"],
                            }
                        ],
                        "default_toolchain": "stable-x86_64-unknown-linux-gnu",
                        "cargo_crates": ["ripgrep"],
                    },
                    "ide_and_editors": {
                        "extensions": {"code": ["fixture.publisher"]},
                        "settings": [
                            {
                                "path": ".config/zed/settings.json",
                                "content": '{"fontSize":14}\n',
                                "mode": 0o600,
                            }
                        ],
                    },
                },
                "dotfiles": [],
            }
            manifest_path = root / "sava-manifest.json"
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
            fixture_os_release = root / "os-release"
            fixture_os_release.write_text(
                'ID=ultramarine-derivative\nID_LIKE="fedora"\nVERSION_ID=45\n',
                encoding="utf-8",
            )
            target_values = _read_fixture_os_release(fixture_os_release)
            stderr = io.StringIO()
            with patch.object(orchestrator, "_os_release_values", return_value=target_values), patch.dict(
                "os.environ", {"SAVA_TARGET_GNOME_SHELL_VERSION": "51"}
            ), redirect_stderr(stderr):
                status = orchestrator.run_import(
                    project_root=PROJECT_ROOT,
                    manifest_path=manifest_path,
                    report_path=root / "RESTORE_REPORT.md",
                    home=fixture_home,
                    dry_run=True,
                    no_sudo=True,
                    module_registry=registry,
                    target_fedora_version=None,
                    target_username="target-fixture-user",
                    target_hostname="target-fixture-host",
                )

            calls = [argv for argv, _options in runner.calls]
            report = stderr.getvalue()
            self.assertEqual(status, 20, report)
            self.assertIn("Migration inter-version : Fedora 44 → Fedora 45", report)
            self.assertIn("[PARTIAL] dnf", report)
            for name in ("gnome", "python", "rust", "ide_and_editors"):
                with self.subTest(module_status=name):
                    self.assertIn(f"[OK] {name}", report)
            self.assertNotIn("[FAILED]", report)
            self.assertNotIn("fixture-user", report)
            self.assertNotIn("fixture-host", report)
            self.assertIn(["dnf5", "repo", "list", "--enabled", "--json"], calls)
            self.assertIn("--dump-repo-config=fedora", [arg for call in calls for arg in call])
            self.assertIn("--dump-repo-config=updates", [arg for call in calls for arg in call])
            self.assertFalse(any("rpmfusion-free" in call for call in calls))
            self.assertFalse(any("install" in call and call[0] == "dnf5" for call in calls))
            self.assertFalse(any("--install-extension" in call for call in calls))
            self.assertFalse((fixture_home / ".config" / "zed" / "settings.json").exists())
            self.assertFalse((fixture_home / ".local" / "state" / "sava" / "backups").exists())
            self.assertFalse((root / "RESTORE_REPORT.md").exists())


if __name__ == "__main__":
    unittest.main()
