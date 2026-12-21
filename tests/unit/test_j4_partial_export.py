from __future__ import annotations

import io
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from typing import Any
from unittest.mock import patch

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scripts.lib import orchestrator  # noqa: E402
from scripts.modules import dnf  # noqa: E402


class _PartialPython:
    def __init__(self, observed_homes: list[Path], sentinel: str) -> None:
        self.observed_homes = observed_homes
        self.sentinel = sentinel

    def collect(self, context: dict[str, Any]) -> tuple[dict[str, Any], int, str]:
        self.observed_homes.append(Path(context["home"]))
        return (
            {"uv_tools": ["ruff"], "pipx_tools": [], "poetry_plugins": [], "pipx_injected": {}},
            20,
            f"partial inventory diagnostic includes {self.sentinel}",
        )


class _SuccessfulRust:
    def __init__(self, observed_homes: list[Path]) -> None:
        self.observed_homes = observed_homes

    def collect(self, context: dict[str, Any]) -> tuple[dict[str, Any], int, str]:
        self.observed_homes.append(Path(context["home"]))
        return (
            {"toolchains": [], "default_toolchain": None, "cargo_crates": ["ripgrep"]},
            0,
            "Rust inventory complete.",
        )


class PartialExportOrchestratorTests(unittest.TestCase):
    def test_partial_module_continues_and_publishes_manifest_atomically_after_audit(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            project = root / "portable-sava"
            project.mkdir()
            shutil.copytree(PROJECT_ROOT / "config", project / "config")
            home = root / "fixture-home"
            home.mkdir()
            manifest_path = project / "sava-manifest.json"
            manifest_path.write_text("previous manifest fixture", encoding="utf-8")
            sentinel = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
            observed_homes: list[Path] = []
            calls: list[str] = []

            class PartialModule:
                def collect(self, context: dict[str, Any]) -> tuple[dict[str, Any], int, str]:
                    calls.append("python")
                    return _PartialPython(observed_homes, sentinel).collect(context)

            class SuccessModule:
                def collect(self, context: dict[str, Any]) -> tuple[dict[str, Any], int, str]:
                    calls.append("rust")
                    return _SuccessfulRust(observed_homes).collect(context)

            metadata = {
                "ID": "ultramarine",
                "ID_LIKE": "fedora",
                "VERSION_ID": "44",
            }
            stderr = io.StringIO()
            replacements: list[tuple[str | bytes, str | bytes, int | None, int | None]] = []
            real_replace = orchestrator.os.replace

            def tracked_replace(
                source: str | bytes,
                destination: str | bytes,
                *,
                src_dir_fd: int | None = None,
                dst_dir_fd: int | None = None,
            ) -> None:
                replacements.append((source, destination, src_dir_fd, dst_dir_fd))
                real_replace(
                    source,
                    destination,
                    src_dir_fd=src_dir_fd,
                    dst_dir_fd=dst_dir_fd,
                )

            with patch.object(orchestrator, "_os_release_values", return_value=metadata), patch.object(
                orchestrator, "_load_identity", return_value=("fixture-user", "fixture-host")
            ), patch.object(orchestrator.os, "replace", side_effect=tracked_replace), redirect_stderr(stderr):
                status = orchestrator.run_export(
                    project_root=project,
                    manifest_path=manifest_path,
                    home=home,
                    only=["python", "rust"],
                    module_registry={"python": PartialModule(), "rust": SuccessModule()},
                    source_username="fixture-user",
                    source_hostname="fixture-host",
                    source_fedora_version="44",
                    source_arch="x86_64",
                    source_os_family="Fedora",
                )

            output = stderr.getvalue()
            self.assertEqual(status, 20, output)
            backups = list((home / ".local/state/sava/manifests").glob("*.json"))
            self.assertEqual(len(backups), 1)
            self.assertEqual(backups[0].read_text(), "previous manifest fixture")
            self.assertEqual(backups[0].stat().st_mode & 0o777, 0o600)
            self.assertEqual(calls, ["python", "rust"])
            self.assertEqual(observed_homes, [home, home])
            self.assertIn("[PARTIAL] python", output)
            self.assertIn("[OK] rust", output)
            self.assertNotIn("[FAILED]", output)
            self.assertNotIn(sentinel, output)

            document = json.loads(manifest_path.read_text(encoding="utf-8"))
            self.assertEqual(document["modules"]["python"]["uv_tools"], ["ruff"])
            self.assertEqual(document["modules"]["rust"]["cargo_crates"], ["ripgrep"])
            self.assertNotIn(sentinel, manifest_path.read_text(encoding="utf-8"))
            self.assertEqual(len(replacements), 1)
            stage, destination, source_fd, destination_fd = replacements[0]
            self.assertEqual(stage, "sava-manifest.json")
            self.assertEqual(destination, "sava-manifest.json")
            self.assertIsNotNone(source_fd)
            self.assertIsNotNone(destination_fd)
            self.assertNotEqual(source_fd, destination_fd)
            self.assertEqual(list(project.glob(".sava-stage-*")), [])


class DnfTargetCompatibilityTests(unittest.TestCase):
    class Runner:
        def __init__(self, key_path: Path) -> None:
            self.key_path = key_path
            self.calls: list[tuple[list[str], dict[str, Any]]] = []

        def __call__(self, argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            command = list(argv)
            self.calls.append((command, dict(kwargs)))
            if command == ["dnf5", "repo", "list", "--enabled", "--json"]:
                repos = [
                    {"repo_id": "fedora", "enabled": True},
                    {"repo_id": "updates", "enabled": True},
                ]
                return subprocess.CompletedProcess(command, 0, json.dumps(repos), "")
            if command[0] == "dnf5" and len(command) > 1 and command[1].startswith("--dump-repo-config="):
                repo_id = command[1].split("=", 1)[1]
                if repo_id not in {"fedora", "updates"}:
                    return subprocess.CompletedProcess(command, 1, "", "")
                baseurl = (
                    "https://download-ib01.fedoraproject.org/pub/fedora/linux/releases/45/Everything/x86_64/os/"
                    if repo_id == "fedora"
                    else "https://download-ib01.fedoraproject.org/pub/fedora/linux/updates/45/Everything/x86_64/"
                )
                output = (
                    f'======== "{repo_id}" repository configuration\n'
                    "enabled: true\n"
                    "pkg_gpgcheck: true\n"
                    f"baseurl: {baseurl}\n"
                    f"gpgkey: {self.key_path.as_uri()}\n"
                )
                return subprocess.CompletedProcess(command, 0, output, "")
            if "repoquery" in command and "--available" in command:
                # F45 no longer provides the legacy scheduler package; the
                # independent editor package remains available.
                return subprocess.CompletedProcess(command, 0, "vim-enhanced\n", "")
            if "install" in command:
                return subprocess.CompletedProcess(command, 0, "", "")
            return subprocess.CompletedProcess(command, 1, "", "")

    def test_missing_legacy_scheduler_is_partial_and_does_not_map_to_scx(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            key_dir = root / "trusted-keys"
            key_dir.mkdir()
            key_path = key_dir / "RPM-GPG-KEY-fedora-fixture"
            key_path.write_text("synthetic Fedora public key", encoding="utf-8")
            runner = self.Runner(key_path)

            context = {
                "run_command": runner,
                "trusted_gpg_key_dirs": [key_dir],
                "target_fedora_version": "45",
                "arch": "x86_64",
                "dry_run": False,
            }
            status, detail = dnf.apply(
                {
                    "packages": ["system76-scheduler", "vim-enhanced"],
                    "third_party_repository_ids": [],
                    "repository_auto_enable": False,
                },
                context,
            )
            self.assertEqual(context["dnf_unavailable"], ("system76-scheduler",))

        calls = [argv for argv, _options in runner.calls]
        install_calls = [argv for argv in calls if "install" in argv]
        available_queries = [argv for argv in calls if "repoquery" in argv and "--available" in argv]
        self.assertEqual(status, 20, detail)
        self.assertIn("1 target package names unavailable", detail)
        self.assertEqual(len(available_queries), 1)
        self.assertEqual(len(install_calls), 1)
        install = install_calls[0]
        self.assertIn("--skip-unavailable", install)
        self.assertEqual(
            install[install.index("--skip-unavailable") + 1 :],
            ["system76-scheduler", "vim-enhanced"],
        )
        self.assertFalse(any("scx-scheds" in argv for argv in calls))
        self.assertNotIn("scx-scheds", detail)


if __name__ == "__main__":
    unittest.main()
