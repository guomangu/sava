from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[2]
BASH = shutil.which("bash") or "/bin/bash"


def _executable(path: Path, contents: str) -> None:
    path.write_text(contents, encoding="utf-8")
    path.chmod(0o700)


class InstallBootstrapTests(unittest.TestCase):
    @staticmethod
    def _python_arguments(trace: Path) -> list[bytes]:
        return trace.read_bytes().split(b"\0")[:-1] if trace.exists() else []

    def _run_install(
        self,
        *,
        python_check: str | None = None,
        package_managers: tuple[str, ...] = ("dnf5", "dnf"),
        sudo: str = "success",
        dnf_exit: int = 0,
        repo_json: str = '[\n  {\n    "id": "fedora",\n    "name": "Fedora",\n    "is_enabled": true\n  },\n  {\n    "id": "updates",\n    "name": "Fedora Updates",\n    "is_enabled": true\n  }\n]',
        repo_exit: int = 0,
        force_root: bool = False,
        force_nonroot: bool = False,
        arguments: tuple[str, ...] = (),
    ) -> tuple[subprocess.CompletedProcess[str], list[str], Path]:
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        root = Path(temp_dir.name)
        fake_bin = root / "bin"
        fake_bin.mkdir()
        simulated_system_bin = root / "system-bin"
        simulated_system_bin.mkdir()
        trace = root / "commands.log"
        dnf_trace = root / "dnf.log"
        python_trace = root / "python.args"
        path_sudo_marker = root / "path-sudo-executed"
        environment = {
            "PATH": str(fake_bin),
            "HOME": str(root / "fixture-home"),
            "SAVA_FAKE_BIN": str(fake_bin),
            "SAVA_TRACE": str(trace),
            "SAVA_PATH_SUDO_MARKER": str(path_sudo_marker),
            "SAVA_DNF_TRACE": str(dnf_trace),
            "SAVA_PYTHON_TRACE": str(python_trace),
            "SAVA_DNF_EXIT": str(dnf_exit),
            "SAVA_REPO_JSON": repo_json,
            "SAVA_REPO_EXIT": str(repo_exit),
        }

        if python_check is not None:
            _executable(
                fake_bin / "python3",
                "#!/bin/sh\n"
                "printf '%s\\0' \"$@\" >> \"$SAVA_PYTHON_TRACE\"\n"
                "if [ \"$1\" = '-I' ] && [ \"$2\" = '-S' ] && [ \"$3\" = '-c' ]; then "
                "exit \"${SAVA_PYTHON_CHECK:-0}\"; fi\n"
                "exit 92\n",
            )
            environment["SAVA_PYTHON_CHECK"] = python_check

        for manager in package_managers:
            _executable(
                fake_bin / manager,
                "#!/bin/sh\n"
                "if [ \"$1\" = 'repo' ] && [ \"$2\" = 'list' ]; then kind=repo-list; else kind=transaction; fi\n"
                "printf 'operation=%s\\n' \"$kind\" >> \"$SAVA_DNF_TRACE\"\n"
                "printf 'manager=%s\\n' \"$0\" >> \"$SAVA_DNF_TRACE\"\n"
                "for arg in \"$@\"; do printf 'arg=%s\\n' \"$arg\" >> \"$SAVA_DNF_TRACE\"; done\n"
                "if [ \"$kind\" = 'repo-list' ]; then "
                "if IFS= read -r _; then printf 'stdin=has-data\\n' >> \"$SAVA_DNF_TRACE\"; "
                "else printf 'stdin=eof\\n' >> \"$SAVA_DNF_TRACE\"; fi; "
                "printf '%s\\n' \"$SAVA_REPO_JSON\"; exit \"$SAVA_REPO_EXIT\"; fi\n"
                "if IFS= read -r _; then printf 'stdin=has-data\\n' >> \"$SAVA_DNF_TRACE\"; "
                "else printf 'stdin=eof\\n' >> \"$SAVA_DNF_TRACE\"; fi\n"
                "printf 'DNF_STDOUT_SENTINEL\\n'\n"
                "printf 'DNF_STDERR_SENTINEL\\n' >&2\n"
                "if [ \"$SAVA_DNF_EXIT\" -eq 0 ]; then "
                "printf '#!/bin/sh\\nif [ \\\"$1\\\" = \\\"-I\\\" ] && [ \\\"$2\\\" = \\\"-S\\\" ] && [ \\\"$3\\\" = \\\"-c\\\" ]; then exit 0; fi\\nexit 92\\n' > \"$SAVA_FAKE_BIN/python3\"; "
                "/bin/chmod 700 \"$SAVA_FAKE_BIN/python3\"; fi\n"
                "exit \"$SAVA_DNF_EXIT\"\n",
            )

        # This hostile PATH candidate must never be selected by install.sh.
        _executable(
            fake_bin / "sudo",
            "#!/bin/sh\nprintf 'path-sudo\\n' >> \"$SAVA_TRACE\"\n"
            "printf 'PATH_SUDO_SENTINEL\\n' > \"$SAVA_PATH_SUDO_MARKER\"\n"
            "printf 'PATH_SUDO_SENTINEL\\n'\nexit 98\n",
        )
        if sudo == "success":
            _executable(
                simulated_system_bin / "sudo",
                "#!/bin/sh\nprintf 'sudo-system' >> \"$SAVA_TRACE\"\n"
                "for arg in \"$@\"; do printf ' <%s>' \"$arg\" >> \"$SAVA_TRACE\"; done\n"
                "printf '\\n' >> \"$SAVA_TRACE\"\n"
                "[ \"$1\" = '-n' ] || exit 91\nshift\n"
                "[ \"$1\" = '--' ] || exit 92\nshift\n"
                "exec \"$@\"\n",
            )
        elif sudo == "failure":
            _executable(
                simulated_system_bin / "sudo",
                "#!/bin/sh\nprintf 'sudo-system-failed\\n' >> \"$SAVA_TRACE\"\n"
                "printf 'SUDO_SYSTEM_STDOUT_SENTINEL\\n'\n"
                "printf 'SUDO_SYSTEM_STDERR_SENTINEL\\n' >&2\nexit 77\n",
            )

        # Non-root execution must not elevate an arbitrary package-manager
        # binary from PATH. Replace the two trusted system paths in a private
        # copy so the test still exercises that branch without invoking DNF.
        install_script = root / "install.sh"
        install_text = (PROJECT_ROOT / "install.sh").read_text(encoding="utf-8")
        install_text = install_text.replace("/usr/bin/dnf5", str(fake_bin / "dnf5"))
        install_text = install_text.replace("/usr/bin/dnf", str(fake_bin / "dnf"))
        install_text = install_text.replace("/usr/bin/sudo", str(simulated_system_bin / "sudo"))
        if force_root and force_nonroot:
            raise ValueError("only one privilege branch can be simulated at a time")
        if force_root:
            # Test only: exercise the root control-flow branch in an isolated
            # copy without obtaining real privileges or altering the source.
            install_text = install_text.replace("((EUID != 0))", "((0 != 0))")
            install_text = install_text.replace("((EUID == 0))", "((0 == 0))")
        elif force_nonroot:
            # Test only: exercise the sudo control-flow branch in an isolated
            # copy without changing the process's actual privileges.
            install_text = install_text.replace("((EUID != 0))", "((0 != 1))")
            install_text = install_text.replace("((EUID == 0))", "((0 == 1))")
        install_script.write_text(install_text, encoding="utf-8")
        install_script.chmod(0o700)

        result = subprocess.run(
            [BASH, str(install_script), *arguments],
            env=environment,
            cwd=PROJECT_ROOT,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        calls = trace.read_text(encoding="utf-8").splitlines() if trace.exists() else []
        return result, calls, dnf_trace

    @staticmethod
    def _operation_args(dnf_trace: Path, operation: str) -> list[str]:
        if not dnf_trace.exists():
            return []
        lines = dnf_trace.read_text(encoding="utf-8").splitlines()
        try:
            start = lines.index(f"operation={operation}") + 1
        except ValueError:
            return []
        end = next(
            (index for index in range(start, len(lines)) if lines[index].startswith("operation=")),
            len(lines),
        )
        return [line[4:] for line in lines[start:end] if line.startswith("arg=")]

    @staticmethod
    def _transaction_args(dnf_trace: Path) -> list[str]:
        return InstallBootstrapTests._operation_args(dnf_trace, "transaction")

    def test_existing_supported_python_is_a_no_op(self) -> None:
        result, calls, dnf_trace = self._run_install(python_check="0")

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls, [])
        self.assertFalse(dnf_trace.exists())
        self.assertNotIn("DNF_", result.stdout + result.stderr)
        self.assertEqual(
            self._python_arguments(dnf_trace.parent / "python.args"),
            [
                b"-I",
                b"-S",
                b"-c",
                b"import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)",
            ],
        )

    def test_old_python_is_rejected_without_package_manager_or_upgrade(self) -> None:
        result, calls, dnf_trace = self._run_install(python_check="1")

        self.assertEqual(result.returncode, 1)
        self.assertIn("Python 3.11+ is required", result.stderr)
        self.assertEqual(calls, [])
        self.assertFalse(dnf_trace.exists())

    def test_missing_python_dry_run_fails_without_system_commands(self) -> None:
        result, calls, dnf_trace = self._run_install(
            python_check=None,
            arguments=("--dry-run",),
        )

        self.assertEqual(result.returncode, 1)
        self.assertIn("dry-run will not install packages", result.stderr)
        self.assertEqual(calls, [])
        self.assertFalse(dnf_trace.exists())
        self.assertNotIn("SENTINEL", result.stdout + result.stderr)

    def test_no_sudo_option_skips_all_bootstrap_commands(self) -> None:
        result, calls, dnf_trace = self._run_install(
            python_check=None,
            force_nonroot=True,
            arguments=("--no-sudo",),
        )

        self.assertEqual(result.returncode, 1)
        self.assertIn("Python 3.11+", result.stderr)
        self.assertEqual(calls, [])
        self.assertFalse(dnf_trace.exists())
        self.assertNotIn("SENTINEL", result.stdout + result.stderr)

    def test_no_sudo_option_skips_bootstrap_in_root_control_flow(self) -> None:
        result, calls, dnf_trace = self._run_install(
            python_check=None,
            force_root=True,
            sudo="missing",
            arguments=("--no-sudo",),
        )

        self.assertEqual(result.returncode, 1)
        self.assertIn("Python 3.11+", result.stderr)
        self.assertEqual(calls, [])
        self.assertFalse(dnf_trace.exists())
        self.assertNotIn("SENTINEL", result.stdout + result.stderr)

    def test_missing_python_bootstraps_with_sudo_n_and_dnf5(self) -> None:
        result, calls, dnf_trace = self._run_install(
            python_check=None,
            force_nonroot=True,
        )

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(calls), 2)
        for call in calls:
            self.assertIn("sudo-system <-n>", call)
            self.assertIn("/dnf5>", call)
        self.assertIn("<repo> <list> <--json> <--enabled> <fedora> <updates>", calls[0])
        self.assertIn("<--repo=fedora,updates> <install> <--assumeyes> <python3>", calls[1])
        trace = dnf_trace.read_text(encoding="utf-8").splitlines()
        self.assertEqual(
            [line for line in trace if line.startswith("operation=")],
            ["operation=repo-list", "operation=transaction"],
        )
        repo_list_args = self._operation_args(dnf_trace, "repo-list")
        self.assertEqual(repo_list_args, ["repo", "list", "--json", "--enabled", "fedora", "updates"])
        transaction_args = self._transaction_args(dnf_trace)
        self.assertEqual(
            transaction_args,
            ["--repo=fedora,updates", "install", "--assumeyes", "python3"],
        )
        self.assertEqual(trace.count("stdin=eof"), 2)
        self.assertFalse(
            any("gpgcheck" in line.casefold() or "auto_import" in line.casefold() for line in trace)
        )
        self.assertNotIn("arg=--nogpgcheck", trace)
        self.assertNotIn("SENTINEL", result.stdout + result.stderr)

    def test_unavailable_noninteractive_sudo_fails_without_dnf(self) -> None:
        result, calls, dnf_trace = self._run_install(
            python_check=None,
            sudo="missing",
            force_nonroot=True,
        )

        self.assertEqual(result.returncode, 1)
        self.assertIn("non-interactive administrative access is unavailable", result.stderr)
        self.assertEqual(calls, [])
        self.assertFalse(dnf_trace.exists())
        self.assertNotIn("SENTINEL", result.stdout + result.stderr)

    def test_sudo_failure_is_generic_and_never_reaches_dnf(self) -> None:
        result, calls, dnf_trace = self._run_install(
            python_check=None,
            sudo="failure",
            force_nonroot=True,
        )

        self.assertEqual(result.returncode, 1)
        self.assertIn("repositories could not be validated", result.stderr.casefold())
        self.assertEqual(calls, ["sudo-system-failed"])
        self.assertFalse(dnf_trace.exists())
        self.assertNotIn("SENTINEL", result.stdout + result.stderr)

    def test_dnf5_absent_falls_back_to_dnf_alias(self) -> None:
        result, calls, dnf_trace = self._run_install(
            python_check=None,
            package_managers=("dnf",),
            force_nonroot=True,
        )

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(calls), 2)
        self.assertTrue(all("/dnf>" in call for call in calls), calls)
        trace = dnf_trace.read_text(encoding="utf-8").splitlines()
        self.assertEqual(
            self._transaction_args(dnf_trace),
            ["--repo=fedora,updates", "install", "--assumeyes", "python3"],
        )
        self.assertFalse(
            any("gpgcheck" in line.casefold() or "auto_import" in line.casefold() for line in trace)
        )

    def test_transaction_uses_only_enabled_official_repo_ids(self) -> None:
        cases = (
            (
                '[\n  {\n    "id": "fedora",\n    "name": "Fedora",\n    "is_enabled": true\n  }\n]',
                "--repo=fedora",
            ),
            (
                '[\n  {\n    "id": "updates",\n    "name": "Fedora Updates",\n    "is_enabled": true\n  }\n]',
                "--repo=updates",
            ),
        )
        for repo_json, expected_repo in cases:
            with self.subTest(expected_repo=expected_repo):
                result, _calls, dnf_trace = self._run_install(
                    python_check=None,
                    repo_json=repo_json,
                    force_nonroot=True,
                )

                self.assertEqual(result.returncode, 0, result.stderr)
                transaction_args = self._transaction_args(dnf_trace)
                self.assertEqual(
                    transaction_args,
                    [expected_repo, "install", "--assumeyes", "python3"],
                )

    def test_no_enabled_fedora_repo_fails_before_transaction(self) -> None:
        result, _calls, dnf_trace = self._run_install(
            python_check=None,
            repo_json='[\n  {\n    "id": "ultramarine",\n    "name": "Ultramarine",\n    "is_enabled": true\n  }\n]',
            force_nonroot=True,
        )

        self.assertEqual(result.returncode, 1)
        if dnf_trace.exists():
            trace = dnf_trace.read_text(encoding="utf-8").splitlines()
            self.assertIn("operation=repo-list", trace)
            self.assertNotIn("operation=transaction", trace)
        self.assertNotIn("ultramarine", result.stdout + result.stderr)

    def test_repository_listing_error_fails_before_transaction(self) -> None:
        result, _calls, dnf_trace = self._run_install(
            python_check=None,
            repo_json="DNF_REPOSITORY_SENTINEL",
            repo_exit=37,
            force_nonroot=True,
        )

        self.assertEqual(result.returncode, 1)
        if dnf_trace.exists():
            trace = dnf_trace.read_text(encoding="utf-8").splitlines()
            self.assertIn("operation=repo-list", trace)
            self.assertNotIn("operation=transaction", trace)
        self.assertNotIn("DNF_REPOSITORY_SENTINEL", result.stdout + result.stderr)

    def test_unexpected_copr_id_in_filtered_listing_fails_closed(self) -> None:
        result, _calls, dnf_trace = self._run_install(
            python_check=None,
            repo_json='[\n  {\n    "id": "copr:third-party/project",\n    "name": "Unexpected COPR",\n    "is_enabled": true\n  }\n]',
            force_nonroot=True,
        )

        self.assertEqual(result.returncode, 1)
        if dnf_trace.exists():
            trace = dnf_trace.read_text(encoding="utf-8").splitlines()
            self.assertIn("operation=repo-list", trace)
            self.assertNotIn("operation=transaction", trace)
        self.assertNotIn("third-party", result.stdout + result.stderr)

    def test_dnf_failure_hides_package_manager_output(self) -> None:
        result, calls, dnf_trace = self._run_install(
            python_check=None,
            dnf_exit=42,
            force_nonroot=True,
        )

        self.assertEqual(result.returncode, 1)
        self.assertIn("installation", result.stderr.casefold())
        self.assertTrue(any("/dnf5>" in call for call in calls))
        self.assertTrue(dnf_trace.exists())
        trace = dnf_trace.read_text(encoding="utf-8").splitlines()
        self.assertIn("--repo=fedora,updates", self._transaction_args(dnf_trace))
        self.assertIn("python3", self._transaction_args(dnf_trace))
        self.assertFalse(
            any("gpgcheck" in line.casefold() or "auto_import" in line.casefold() for line in trace)
        )
        self.assertNotIn("DNF_", result.stdout + result.stderr)

    @unittest.skipUnless(os.geteuid() == 0, "direct root path requires a root test process")
    def test_root_bootstraps_without_sudo(self) -> None:
        result, calls, dnf_trace = self._run_install(python_check=None, sudo="missing")

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls, [])
        trace = dnf_trace.read_text(encoding="utf-8").splitlines()
        self.assertEqual(
            [line for line in trace if line.startswith("operation=")],
            ["operation=repo-list", "operation=transaction"],
        )

    def test_root_control_flow_uses_fake_dnf_without_sudo_privilege(self) -> None:
        result, calls, dnf_trace = self._run_install(
            python_check=None,
            force_root=True,
            sudo="success",
        )

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls, [])
        trace = dnf_trace.read_text(encoding="utf-8").splitlines()
        self.assertEqual(
            [line for line in trace if line.startswith("operation=")],
            ["operation=repo-list", "operation=transaction"],
        )
        self.assertEqual(trace.count("stdin=eof"), 2)
        self.assertEqual(
            self._operation_args(dnf_trace, "repo-list"),
            ["repo", "list", "--json", "--enabled", "fedora", "updates"],
        )
        self.assertEqual(
            self._transaction_args(dnf_trace),
            ["--repo=fedora,updates", "install", "--assumeyes", "python3"],
        )

    def test_missing_package_manager_fails_generically(self) -> None:
        result, calls, dnf_trace = self._run_install(
            python_check=None,
            package_managers=(),
        )

        self.assertEqual(result.returncode, 1)
        self.assertIn("no Fedora DNF command is available", result.stderr)
        self.assertEqual(calls, [])
        self.assertFalse(dnf_trace.exists())
        self.assertNotIn("SENTINEL", result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
