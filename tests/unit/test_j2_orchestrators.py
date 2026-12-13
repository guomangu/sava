from __future__ import annotations

import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scripts.lib import orchestrator
from scripts.lib.sanitizer import canonical_json
from scripts.lib.runtime import make_command_runner


def _copy_project_config(project: Path) -> None:
    shutil.copytree(PROJECT_ROOT / "config", project / "config")


def _manifest(*, modules: dict[str, object] | None = None) -> dict[str, object]:
    return {
        "schema_version": 1,
        "source": {"os_family": "Fedora", "fedora_release": "44", "arch": "x86_64"},
        "modules": modules or {},
        "dotfiles": [],
    }


class OrchestratorCliTests(unittest.TestCase):
    def test_parser_forwards_only_dry_run_and_module_options(self) -> None:
        parser = orchestrator._cli_parser()
        export_args = parser.parse_args(["export", "--dry-run", "--only", "dnf,node"])
        import_args = parser.parse_args(
            ["import", "--no-sudo", "--no-gui", "--only", "flatpak", "--manifest", "test.json"]
        )
        self.assertEqual(export_args.operation, "export")
        self.assertTrue(export_args.dry_run)
        self.assertEqual(export_args.only, ["dnf,node"])
        self.assertEqual(import_args.operation, "import")
        self.assertTrue(import_args.no_sudo)
        self.assertTrue(import_args.no_gui)
        self.assertEqual(import_args.only, ["flatpak"])
        self.assertEqual(import_args.manifest, Path("test.json"))

    def test_runtime_runner_closes_stdin_and_never_uses_shell(self) -> None:
        with patch("scripts.lib.runtime.subprocess.run") as run:
            run.return_value = subprocess.CompletedProcess(["true"], 0, "", "")
            runner = make_command_runner(no_sudo=True)
            result = runner(["true"])
            self.assertEqual(result.returncode, 0)
            kwargs = run.call_args.kwargs
            self.assertEqual(kwargs["stdin"], subprocess.DEVNULL)
            self.assertEqual(kwargs["stdout"], subprocess.PIPE)
            self.assertEqual(kwargs["stderr"], subprocess.PIPE)
            self.assertNotIn("shell", kwargs)

            blocked = runner(["dnf5", "install", "sample"], privileged=True)
            self.assertEqual(blocked.returncode, 77)
            self.assertEqual(run.call_count, 1)

    def test_install_script_uses_noninteractive_sudo_only(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            fake_bin = root / "bin"
            fake_bin.mkdir()
            trace = root / "sudo-args"
            dnf_trace = root / "dnf-called"
            (fake_bin / "id").write_text("#!/bin/sh\nprintf '1000\\n'\n", encoding="utf-8")
            (fake_bin / "sudo").write_text(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$SAVA_SUDO_TRACE\"\nexit 1\n",
                encoding="utf-8",
            )
            (fake_bin / "dnf5").write_text(
                "#!/bin/sh\nprintf called > \"$SAVA_DNF_TRACE\"\nexit 0\n", encoding="utf-8"
            )
            for path in fake_bin.iterdir():
                path.chmod(0o700)

            environment = {
                "PATH": str(fake_bin),
                "SAVA_SUDO_TRACE": str(trace),
                "SAVA_DNF_TRACE": str(dnf_trace),
                "SAVA_NO_SUDO": "0",
            }
            result = subprocess.run(
                [shutil.which("bash") or "/bin/bash", str(PROJECT_ROOT / "install.sh")],
                env=environment,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )

            self.assertEqual(result.returncode, 1)
            self.assertEqual(trace.read_text(encoding="utf-8").splitlines(), ["-n -- true"])
            self.assertFalse(dnf_trace.exists())
            self.assertIn("non-interactive sudo is unavailable", result.stderr)

    def test_entry_wrappers_run_install_first_and_forward_options(self) -> None:
        for operation in ("export", "import"):
            with self.subTest(operation=operation), tempfile.TemporaryDirectory() as temp_dir:
                root = Path(temp_dir) / "portable-sava"
                fake_bin = Path(temp_dir) / "bin"
                root.mkdir()
                fake_bin.mkdir()
                order = Path(temp_dir) / "order.log"
                install_args = Path(temp_dir) / "install.args"
                python_args = Path(temp_dir) / "python.args"

                shutil.copyfile(PROJECT_ROOT / f"{operation}.sh", root / f"{operation}.sh")
                (root / "install.sh").write_text(
                    "#!/usr/bin/env bash\nprintf 'install\\n' >> \"$SAVA_ORDER_LOG\"\n"
                    "printf '%s\\0' \"$@\" > \"$SAVA_INSTALL_ARGS\"\n",
                    encoding="utf-8",
                )
                (fake_bin / "python3").write_text(
                    "#!/bin/sh\nprintf 'python\\n' >> \"$SAVA_ORDER_LOG\"\n"
                    "printf '%s\\0' \"$@\" > \"$SAVA_PYTHON_ARGS\"\n",
                    encoding="utf-8",
                )
                (root / "install.sh").chmod(0o700)
                (fake_bin / "python3").chmod(0o700)
                environment = os.environ.copy()
                environment.update(
                    {
                        "PATH": str(fake_bin) + os.pathsep + os.defpath,
                        "SAVA_ORDER_LOG": str(order),
                        "SAVA_INSTALL_ARGS": str(install_args),
                        "SAVA_PYTHON_ARGS": str(python_args),
                    }
                )

                result = subprocess.run(
                    [
                        shutil.which("bash") or "/bin/bash",
                        str(root / f"{operation}.sh"),
                        "--dry-run",
                        "--only",
                        "node",
                    ],
                    env=environment,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )

                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(order.read_text(encoding="utf-8").splitlines(), ["install", "python"])
                self.assertEqual(install_args.read_bytes().split(b"\0")[:-1], [b"--dry-run", b"--only", b"node"])
                forwarded = python_args.read_bytes().split(b"\0")[:-1]
                self.assertEqual(forwarded[1], operation.encode())
                self.assertEqual(forwarded[2:], [b"--dry-run", b"--only", b"node"])


class OrchestratorPipelineTests(unittest.TestCase):
    def _project(self, temp_dir: str) -> Path:
        project = Path(temp_dir) / "portable"
        project.mkdir()
        _copy_project_config(project)
        return project

    def test_export_dry_run_does_not_replace_manifest_or_leave_staging(self) -> None:
        class Node:
            @staticmethod
            def collect(_context: object) -> tuple[dict[str, object], int, str]:
                return {"npm": ["typescript"]}, 0, "safe fixture"

        with tempfile.TemporaryDirectory() as temp_dir:
            project = self._project(temp_dir)
            home = Path(temp_dir) / "home"
            home.mkdir()
            manifest = project / "sava-manifest.json"
            manifest.write_bytes(b"old manifest fixture\n")
            original = manifest.read_bytes()
            with patch("sys.stderr", io.StringIO()):
                status = orchestrator.run_export(
                    project_root=project,
                    home=home,
                    manifest_path=manifest,
                    only=["node"],
                    dry_run=True,
                    module_registry={"node": Node},
                    source_username="source-user",
                    source_hostname="source-host",
                    source_fedora_version="44",
                    source_arch="x86_64",
                    source_os_family="Fedora",
                )

            self.assertEqual(status, 0)
            self.assertEqual(manifest.read_bytes(), original)
            self.assertEqual(list(project.glob(".sava-stage-*")), [])

    def test_export_publishes_only_after_audit_and_uses_atomic_replace(self) -> None:
        class Node:
            @staticmethod
            def collect(_context: object) -> tuple[dict[str, object], int, str]:
                return {"npm": ["typescript"]}, 0, "safe fixture"

        with tempfile.TemporaryDirectory() as temp_dir:
            project = self._project(temp_dir)
            home = Path(temp_dir) / "home"
            home.mkdir()
            manifest = project / "sava-manifest.json"
            manifest.write_text("old manifest fixture", encoding="utf-8")
            real_replace = os.replace
            with patch.object(orchestrator.os, "replace", wraps=real_replace) as replace, patch(
                "sys.stderr", io.StringIO()
            ):
                status = orchestrator.run_export(
                    project_root=project,
                    home=home,
                    manifest_path=manifest,
                    only=["node"],
                    module_registry={"node": Node},
                    source_username="alice",
                    source_hostname="workstation42",
                    source_fedora_version="44",
                    source_arch="x86_64",
                    source_os_family="Fedora",
                )

            self.assertEqual(status, 0)
            self.assertEqual(replace.call_count, 1)
            document = json.loads(manifest.read_text(encoding="utf-8"))
            self.assertEqual(document["schema_version"], 1)
            self.assertEqual(document["modules"]["node"], {"npm": ["typescript"]})
            self.assertNotIn("alice", manifest.read_text(encoding="utf-8"))
            self.assertNotIn("workstation42", manifest.read_text(encoding="utf-8"))
            self.assertEqual(list(project.glob(".sava-stage-*")), [])

    def test_export_security_audit_failure_preserves_existing_manifest_and_redacts_secret(self) -> None:
        fake_secret = "ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"

        class Node:
            @staticmethod
            def collect(_context: object) -> tuple[dict[str, object], int, str]:
                return {"npm": [fake_secret]}, 0, "collection complete"

        with tempfile.TemporaryDirectory() as temp_dir:
            project = self._project(temp_dir)
            home = Path(temp_dir) / "home"
            home.mkdir()
            manifest = project / "sava-manifest.json"
            manifest.write_text("previous portable state", encoding="utf-8")
            original = manifest.read_bytes()
            stderr = io.StringIO()
            with patch("sys.stderr", stderr):
                status = orchestrator.run_export(
                    project_root=project,
                    home=home,
                    manifest_path=manifest,
                    only=["node"],
                    module_registry={"node": Node},
                    source_username="alice",
                    source_hostname="source-host",
                    source_fedora_version="44",
                    source_arch="x86_64",
                    source_os_family="Fedora",
                )

            self.assertEqual(status, 2)
            self.assertEqual(manifest.read_bytes(), original)
            self.assertNotIn(fake_secret, stderr.getvalue())
            self.assertEqual(list(project.glob(".sava-stage-*")), [])

    def test_export_continues_modules_but_does_not_publish_after_collection_failure(self) -> None:
        calls: list[str] = []

        class Dnf:
            @staticmethod
            def collect(_context: object) -> tuple[dict[str, object], int, str]:
                calls.append("dnf")
                return {"packages": []}, 1, "failed safely"

        class Node:
            @staticmethod
            def collect(_context: object) -> tuple[dict[str, object], int, str]:
                calls.append("node")
                return {"npm": ["typescript"]}, 0, "safe fixture"

        with tempfile.TemporaryDirectory() as temp_dir:
            project = self._project(temp_dir)
            home = Path(temp_dir) / "home"
            home.mkdir()
            manifest = project / "sava-manifest.json"
            manifest.write_bytes(b"previous manifest fixture\n")
            original = manifest.read_bytes()
            with patch("sys.stderr", io.StringIO()):
                status = orchestrator.run_export(
                    project_root=project,
                    home=home,
                    manifest_path=manifest,
                    only=["dnf,node"],
                    module_registry={"dnf": Dnf, "node": Node},
                    source_username="source-user",
                    source_hostname="source-host",
                    source_fedora_version="44",
                    source_arch="x86_64",
                    source_os_family="Fedora",
                )

            self.assertEqual(status, 1)
            self.assertEqual(calls, ["dnf", "node"])
            self.assertEqual(manifest.read_bytes(), original)
            self.assertEqual(list(project.glob(".sava-stage-*")), [])

    def test_import_dry_run_invokes_only_plan_and_writes_no_report(self) -> None:
        calls: list[bool] = []

        class Node:
            @staticmethod
            def apply(_payload: object, context: object) -> tuple[int, str]:
                calls.append(bool(context["dry_run"]))
                return 0, "one package planned"

        with tempfile.TemporaryDirectory() as temp_dir:
            project = self._project(temp_dir)
            home = Path(temp_dir) / "target-home"
            home.mkdir()
            manifest = project / "sava-manifest.json"
            manifest.write_text(canonical_json(_manifest(modules={"node": {"npm": ["typescript"]}})), encoding="utf-8")
            report = project / "RESTORE_REPORT.md"
            with patch("sys.stderr", io.StringIO()):
                status = orchestrator.run_import(
                    project_root=project,
                    manifest_path=manifest,
                    report_path=report,
                    home=home,
                    dry_run=True,
                    only=["node"],
                    module_registry={"node": Node},
                    target_fedora_version="45",
                    target_username="target-user",
                    target_hostname="target-host",
                )

            self.assertEqual(status, 0)
            self.assertEqual(calls, [True])
            self.assertEqual(list(home.iterdir()), [])
            self.assertFalse(report.exists())

    def test_import_continues_after_module_failure_and_writes_redacted_report(self) -> None:
        calls: list[str] = []

        class Dnf:
            @staticmethod
            def apply(_payload: object, _context: object) -> tuple[int, str]:
                calls.append("dnf")
                return 1, "failed with fake secret ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"

        class Flatpak:
            @staticmethod
            def apply(_payload: object, _context: object) -> tuple[int, str]:
                calls.append("flatpak")
                return 0, "complete"

        with tempfile.TemporaryDirectory() as temp_dir:
            project = self._project(temp_dir)
            home = Path(temp_dir) / "target-home"
            home.mkdir()
            manifest = project / "sava-manifest.json"
            manifest.write_text(
                canonical_json(
                    _manifest(
                        modules={
                            "dnf": {"packages": ["sample-package"]},
                            "flatpak": {"apps": [], "remotes": [], "permission_overrides": []},
                        }
                    )
                ),
                encoding="utf-8",
            )
            report = project / "RESTORE_REPORT.md"
            stderr = io.StringIO()
            with patch("sys.stderr", stderr):
                status = orchestrator.run_import(
                    project_root=project,
                    manifest_path=manifest,
                    report_path=report,
                    home=home,
                    only=["dnf,flatpak"],
                    no_sudo=True,
                    module_registry={"dnf": Dnf, "flatpak": Flatpak},
                    target_fedora_version="45",
                    target_username="target-user",
                    target_hostname="target-host",
                )

            self.assertEqual(status, 1)
            self.assertEqual(calls, ["dnf", "flatpak"])
            self.assertTrue(report.is_file())
            report_text = report.read_text(encoding="utf-8")
            self.assertIn("| dnf | FAILED |", report_text)
            self.assertIn("| flatpak | OK |", report_text)
            self.assertNotIn("ghp_", report_text)
            self.assertNotIn("ghp_", stderr.getvalue())

    def test_import_rejects_secret_manifest_before_calling_any_module(self) -> None:
        called: list[str] = []

        class Node:
            @staticmethod
            def apply(_payload: object, _context: object) -> tuple[int, str]:
                called.append("apply")
                return 0, "unexpected"

        fake_secret = "ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
        with tempfile.TemporaryDirectory() as temp_dir:
            project = self._project(temp_dir)
            home = Path(temp_dir) / "target-home"
            home.mkdir()
            manifest = project / "sava-manifest.json"
            manifest.write_text(
                canonical_json(_manifest(modules={"node": {"npm": [fake_secret]}})),
                encoding="utf-8",
            )
            report = project / "RESTORE_REPORT.md"
            stderr = io.StringIO()
            with patch("sys.stderr", stderr):
                status = orchestrator.run_import(
                    project_root=project,
                    manifest_path=manifest,
                    report_path=report,
                    home=home,
                    module_registry={"node": Node},
                    target_username="target-user",
                    target_hostname="target-host",
                )

            self.assertEqual(status, 2)
            self.assertEqual(called, [])
            self.assertFalse(report.exists())
            self.assertNotIn(fake_secret, stderr.getvalue())

    def test_import_manifest_limit_is_larger_than_one_mebibyte(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            project = self._project(temp_dir)
            manifest_path = project / "sava-manifest.json"
            manifest = _manifest(modules={"node": {"npm": [], "annotation": "x" * (1024 * 1024 + 128)}})
            manifest_path.write_text(canonical_json(manifest), encoding="utf-8")
            self.assertGreater(manifest_path.stat().st_size, 1024 * 1024)
            self.assertLess(manifest_path.stat().st_size, orchestrator.MAX_MANIFEST_BYTES)

            sync, rules = orchestrator._load_configuration(project)
            loaded, order = orchestrator._load_manifest_file(manifest_path, sync, rules)

            self.assertEqual(loaded["modules"]["node"]["npm"], [])
            self.assertIn("node", order)


if __name__ == "__main__":
    unittest.main()
