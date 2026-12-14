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

    def test_runtime_runner_uses_deterministic_environment_and_strips_sensitive_values(self) -> None:
        sentinels = {
            "GITHUB_TOKEN": "sava-test-github-secret",
            "GH_TOKEN": "sava-test-gh-secret",
            "NPM_TOKEN": "sava-test-npm-secret",
            "NODE_AUTH_TOKEN": "sava-test-node-secret",
            "NPM_CONFIG_USERCONFIG": "/private/fixture/.npmrc",
            "npm_config_registry": "https://private-registry.example.invalid/",
            "AWS_SECRET_ACCESS_KEY": "sava-test-aws-secret",
            "GIT_ASKPASS": "/private/fixture/git-askpass",
            "PIP_INDEX_URL": "https://fixture-user:fixture-password@example.invalid/simple",
            "HTTPS_PROXY": "http://proxy-user:proxy-password@proxy.example.invalid:8080",
            "PYTHONPATH": "/home/private-user/work/private-python",
            "SAVA_PRIVATE_CONFIG": "/home/private-user/.config/secrets.ini",
        }
        safe_session = {
            "DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/1000/bus",
            "XDG_RUNTIME_DIR": "/run/user/1000",
            "DISPLAY": ":0",
            "WAYLAND_DISPLAY": "wayland-0",
        }
        with patch.dict(
            os.environ,
            {**sentinels, **safe_session, "PATH": "/tmp/sava-fake-bin:/usr/bin:/tmp/sava-fake-bin:relative-bin"},
            clear=False,
        ), patch("scripts.lib.runtime.subprocess.run") as run:
            run.return_value = subprocess.CompletedProcess(["npm", "--version"], 0, "10.0.0", "")
            runner = make_command_runner(home="/tmp/sava-test-home", no_sudo=True)
            first = runner(["npm", "--version"])
            second = runner(["npm", "--version"])

        self.assertEqual(first.returncode, 0)
        self.assertEqual(second.returncode, 0)
        self.assertEqual(run.call_count, 2)
        first_child = run.call_args_list[0].kwargs
        second_child = run.call_args_list[1].kwargs
        child_environment = first_child["env"]
        self.assertEqual(Path(first_child["cwd"]).resolve(), Path("/"))
        self.assertEqual(Path(second_child["cwd"]).resolve(), Path("/"))
        self.assertEqual(child_environment["HOME"], "/tmp/sava-test-home")
        self.assertEqual(child_environment["PATH"], second_child["env"]["PATH"])
        self.assertEqual(
            child_environment["PATH"],
            os.pathsep.join(
                [
                    "/usr/local/sbin",
                    "/usr/local/bin",
                    "/usr/sbin",
                    "/usr/bin",
                    "/sbin",
                    "/bin",
                    "/tmp/sava-fake-bin",
                    "/tmp/sava-test-home/.local/bin",
                    "/tmp/sava-test-home/.npm-global/bin",
                    "/tmp/sava-test-home/.cargo/bin",
                    "/tmp/sava-test-home/.bun/bin",
                    "/tmp/sava-test-home/.deno/bin",
                ]
            ),
        )
        for name, value in sentinels.items():
            self.assertNotIn(name, child_environment)
            self.assertNotIn(value, child_environment.values())
        for name, value in safe_session.items():
            self.assertEqual(child_environment[name], value)

    def test_install_fails_closed_when_python_runtime_is_missing(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            fake_bin = root / "bin"
            fake_bin.mkdir()
            trace = root / "sudo-args"
            dnf_trace = root / "dnf-called"
            (fake_bin / "id").write_text("#!/bin/sh\nprintf '1000\\n'\n", encoding="utf-8")
            (fake_bin / "dirname").write_text(
                "#!/bin/sh\n"
                "[ \"$1\" = '--' ] && shift\n"
                "case \"$1\" in */*) printf '%s\\n' \"${1%/*}\" ;; *) printf '.\\n' ;; esac\n",
                encoding="utf-8",
            )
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
            self.assertFalse(trace.exists())
            self.assertFalse(dnf_trace.exists())
            self.assertIn("Python 3.11+ is unavailable", result.stderr)
            self.assertIn("DNF was not run", result.stderr)

    def _run_install_with_fake_repository_gate(
        self, gate_result: str
    ) -> tuple[subprocess.CompletedProcess[str], list[str], list[str], list[str], list[str]]:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            fake_bin = root / "bin"
            fake_bin.mkdir()
            dnf_trace = root / "dnf-calls.log"
            sudo_trace = root / "sudo-calls.log"
            rpm_trace = root / "rpm-calls.log"
            python_trace = root / "python-calls.log"

            (fake_bin / "id").write_text("#!/bin/sh\nprintf '1000\\n'\n", encoding="utf-8")
            (fake_bin / "dirname").write_text(
                "#!/bin/sh\n"
                "[ \"$1\" = '--' ] && shift\n"
                "case \"$1\" in */*) printf '%s\\n' \"${1%/*}\" ;; *) printf '.\\n' ;; esac\n",
                encoding="utf-8",
            )
            (fake_bin / "python3").write_text(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$SAVA_PYTHON_TRACE\"\n"
                "[ \"$1\" = '-c' ] && exit 0\n"
                "case \"$1\" in */scripts/lib/orchestrator.py)\n"
                "  if [ \"$SAVA_GATE_RESULT\" = success ]; then printf 'fedora,updates\\n'; exit 0; fi\n"
                "  exit 77 ;;\n"
                "esac\nexit 2\n",
                encoding="utf-8",
            )
            (fake_bin / "sudo").write_text(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$SAVA_SUDO_TRACE\"\n"
                "[ \"$1\" = '-n' ] || exit 3\nshift\n"
                "[ \"$1\" = '--' ] && shift\n"
                "[ \"$1\" = true ] && exit 0\n"
                "exec \"$@\"\n",
                encoding="utf-8",
            )
            (fake_bin / "dnf5").write_text(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$SAVA_DNF_TRACE\"\nexit 0\n",
                encoding="utf-8",
            )
            for command in ("rpm", "rpmkeys"):
                (fake_bin / command).write_text(
                    "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$SAVA_RPM_TRACE\"\nexit 0\n",
                    encoding="utf-8",
                )
            for path in fake_bin.iterdir():
                path.chmod(0o700)

            environment = {
                "PATH": str(fake_bin),
                "HOME": str(root / "fixture-home"),
                "SAVA_GATE_RESULT": gate_result,
                "SAVA_DNF_TRACE": str(dnf_trace),
                "SAVA_SUDO_TRACE": str(sudo_trace),
                "SAVA_RPM_TRACE": str(rpm_trace),
                "SAVA_PYTHON_TRACE": str(python_trace),
            }
            result = subprocess.run(
                [shutil.which("bash") or "/bin/bash", str(PROJECT_ROOT / "install.sh")],
                env=environment,
                cwd=PROJECT_ROOT,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )

            def lines(path: Path) -> list[str]:
                return path.read_text(encoding="utf-8").splitlines() if path.exists() else []

            return result, lines(dnf_trace), lines(sudo_trace), lines(rpm_trace), lines(python_trace)

    def test_install_skips_dnf_transaction_and_key_import_when_repo_gate_fails(self) -> None:
        result, dnf_calls, sudo_calls, rpm_calls, python_calls = self._run_install_with_fake_repository_gate("fail")

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("no verified Fedora repository set", result.stderr)
        self.assertTrue(any("trusted-install-repositories" in call for call in python_calls))
        self.assertEqual(dnf_calls, [])
        self.assertEqual(sudo_calls, [])
        self.assertFalse(any("--import" in call.split() for call in rpm_calls))

    def test_install_scopes_successful_gate_transaction_to_exact_verified_repositories(self) -> None:
        result, dnf_calls, sudo_calls, rpm_calls, python_calls = self._run_install_with_fake_repository_gate("success")

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(any("trusted-install-repositories" in call for call in python_calls))
        self.assertEqual(dnf_calls, ["--repo=fedora,updates install -y --setopt=gpgcheck=True git"])
        self.assertEqual(
            sudo_calls,
            [
                "-n -- true",
                "-n -- dnf5 --repo=fedora,updates install -y --setopt=gpgcheck=True git",
            ],
        )
        self.assertNotIn("rpmfusion", " ".join(dnf_calls + sudo_calls))
        self.assertFalse(any("--import" in call.split() for call in rpm_calls))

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

    def test_import_skips_empty_module_payloads_from_unavailable_export_modules(self) -> None:
        calls: list[str] = []

        class GitRepos:
            @staticmethod
            def apply(_payload: object, _context: object) -> tuple[int, str]:
                calls.append("apply")
                return 1, "empty payload must not reach the module"

        with tempfile.TemporaryDirectory() as temp_dir:
            project = self._project(temp_dir)
            home = Path(temp_dir) / "target-home"
            home.mkdir()
            manifest = project / "sava-manifest.json"
            manifest.write_text(
                canonical_json(_manifest(modules={"git_repos": {}})),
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
                    dry_run=True,
                    only=["git_repos"],
                    module_registry={"git_repos": GitRepos},
                    target_fedora_version="45",
                    target_username="target-user",
                    target_hostname="target-host",
                )

            self.assertEqual(status, 0, stderr.getvalue())
            self.assertEqual(calls, [])
            self.assertIn("[SKIPPED] git_repos", stderr.getvalue())
            self.assertNotIn("[FAILED]", stderr.getvalue())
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
