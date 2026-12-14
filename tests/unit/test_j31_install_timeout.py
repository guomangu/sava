from __future__ import annotations

import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[2]
BASH = shutil.which("bash") or "/bin/bash"
REPO_JSON = (
    '[\n  {\n    "id": "fedora",\n    "name": "Fedora",\n    "is_enabled": true\n  },\n'
    '  {\n    "id": "updates",\n    "name": "Fedora Updates",\n    "is_enabled": true\n  }\n]'
)


def _executable(path: Path, contents: str) -> None:
    path.write_text(contents, encoding="utf-8")
    path.chmod(0o700)


class InstallTimeoutTests(unittest.TestCase):
    def _fixture(
        self,
        *,
        timeout: str = "success",
        python_check: str | None = None,
        sudo: str = "success",
        dnf_exit: int = 0,
        force_root: bool = False,
        force_nonroot: bool = False,
        real_timeout: bool = False,
        short_deadline: bool = False,
        blocking_dnf: bool = False,
        arguments: tuple[str, ...] = (),
    ) -> tuple[subprocess.CompletedProcess[str], list[str], Path]:
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        root = Path(temp_dir.name)
        fake_bin = root / "bin"
        fake_bin.mkdir()
        trace = root / "commands.log"
        dnf_trace = root / "dnf.log"
        python_trace = root / "python.args"
        environment = {
            "PATH": str(fake_bin),
            "HOME": str(root / "fixture-home"),
            "SAVA_FAKE_BIN": str(fake_bin),
            "SAVA_TRACE": str(trace),
            "SAVA_DNF_TRACE": str(dnf_trace),
            "SAVA_PYTHON_TRACE": str(python_trace),
            "SAVA_DNF_EXIT": str(dnf_exit),
            "SAVA_REPO_JSON": REPO_JSON,
        }

        if python_check is not None:
            _executable(
                fake_bin / "python3",
                "#!/bin/sh\n"
                "printf '%s\\0' \"$@\" >> \"$SAVA_PYTHON_TRACE\"\n"
                "if [ \"$1\" = '-I' ] && [ \"$2\" = '-S' ] && [ \"$3\" = '-c' ]; then "
                "exit \"$SAVA_PYTHON_CHECK\"; fi\n"
                "exit 92\n",
            )
            environment["SAVA_PYTHON_CHECK"] = python_check

        if blocking_dnf:
            _executable(
                fake_bin / "dnf5",
                "#!/usr/bin/python3\n"
                "import signal, sys, time\n"
                "if sys.argv[1:3] == ['repo', 'list']:\n"
                "    print('BLOCKED_DNF_SENTINEL', flush=True)\n"
                "    signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
                "    time.sleep(20)\n"
                "raise SystemExit(92)\n",
            )
        else:
            _executable(
                fake_bin / "dnf5",
                "#!/bin/sh\n"
                "if [ \"$1\" = repo ] && [ \"$2\" = list ]; then kind=repo-list; else kind=transaction; fi\n"
                "printf 'operation=%s\\n' \"$kind\" >> \"$SAVA_DNF_TRACE\"\n"
                "for arg in \"$@\"; do printf 'arg=%s\\n' \"$arg\" >> \"$SAVA_DNF_TRACE\"; done\n"
                "if IFS= read -r _; then printf 'stdin=has-data\\n' >> \"$SAVA_DNF_TRACE\"; "
                "else printf 'stdin=eof\\n' >> \"$SAVA_DNF_TRACE\"; fi\n"
                "printf 'dnf' >> \"$SAVA_TRACE\"; for arg in \"$@\"; do "
                "printf ' <%s>' \"$arg\" >> \"$SAVA_TRACE\"; done; printf '\\n' >> \"$SAVA_TRACE\"\n"
                "if [ \"$1\" = repo ] && [ \"$2\" = list ]; then "
                "printf '%s\\n' \"$SAVA_REPO_JSON\"; exit 0; fi\n"
                "printf 'DNF_STDOUT_SENTINEL\\n'; printf 'DNF_STDERR_SENTINEL\\n' >&2\n"
                "if [ \"$SAVA_DNF_EXIT\" -eq 0 ]; then "
                "printf '#!/bin/sh\\nif [ \"$1\" = \"-I\" ] && [ \"$2\" = \"-S\" ] && [ \"$3\" = \"-c\" ]; then exit 0; fi\\nexit 92\\n' > \"$SAVA_FAKE_BIN/python3\"; "
                "/bin/chmod 700 \"$SAVA_FAKE_BIN/python3\"; fi\n"
                "exit \"$SAVA_DNF_EXIT\"\n",
            )

        timeout_path = Path("/usr/bin/timeout") if real_timeout else fake_bin / "timeout"
        if not real_timeout and timeout == "success":
            _executable(
                fake_bin / "timeout",
                "#!/bin/sh\n"
                "printf 'timeout' >> \"$SAVA_TRACE\"; for arg in \"$@\"; do "
                "printf ' <%s>' \"$arg\" >> \"$SAVA_TRACE\"; done; printf '\\n' >> \"$SAVA_TRACE\"\n"
                "[ \"$1\" = '--signal=TERM' ] || exit 91\n"
                "[ \"$2\" = '--kill-after=30s' ] || exit 92\n"
                "[ \"$3\" = '600s' ] || exit 93\n"
                "shift 3\nexec \"$@\"\n",
            )
        elif not real_timeout and timeout == "failure":
            _executable(
                fake_bin / "timeout",
                "#!/bin/sh\n"
                "printf 'timeout-failed\\n' >> \"$SAVA_TRACE\"\n"
                "printf 'TIMEOUT_STDOUT_SENTINEL\\n'; printf 'TIMEOUT_STDERR_SENTINEL\\n' >&2\n"
                "exit 124\n",
            )
        elif timeout == "missing":
            timeout_path.unlink(missing_ok=True)

        install_text = (PROJECT_ROOT / "install.sh").read_text(encoding="utf-8")
        install_text = install_text.replace("/usr/bin/dnf5", str(fake_bin / "dnf5"))
        install_text = install_text.replace("/usr/bin/dnf", str(fake_bin / "dnf"))
        # J31 fixtures must never touch a host sudo binary, even after the
        # runtime stops resolving sudo through PATH. Keep every invocation in
        # this private script copy pointed at the fake PATH executable.
        install_text = install_text.replace("/usr/bin/sudo", str(fake_bin / "sudo"))
        if not real_timeout:
            # A private copy makes it possible to emulate an absent utility and
            # to record exact argv without shadowing any host executable.
            install_text = install_text.replace("/usr/bin/timeout", str(timeout_path))
        if short_deadline:
            install_text = install_text.replace("--kill-after=30s", "--kill-after=0.1s")
            install_text = install_text.replace("600s", "0.15s")
        if force_root and force_nonroot:
            raise ValueError("only one privilege branch can be simulated at a time")
        if force_root:
            install_text = install_text.replace("((EUID != 0))", "((0 != 0))")
            install_text = install_text.replace("((EUID == 0))", "((0 == 0))")
        elif force_nonroot:
            install_text = install_text.replace("((EUID != 0))", "((0 != 1))")
            install_text = install_text.replace("((EUID == 0))", "((0 == 1))")
        install_script = root / "install.sh"
        install_script.write_text(install_text, encoding="utf-8")
        install_script.chmod(0o700)

        if sudo == "success":
            _executable(
                fake_bin / "sudo",
                "#!/bin/sh\n"
                "printf 'sudo' >> \"$SAVA_TRACE\"; for arg in \"$@\"; do "
                "printf ' <%s>' \"$arg\" >> \"$SAVA_TRACE\"; done; printf '\\n' >> \"$SAVA_TRACE\"\n"
                "[ \"$1\" = '-n' ] || exit 91\nshift\n"
                "[ \"$1\" = '--' ] || exit 92\nshift\nexec \"$@\"\n",
            )

        started = time.monotonic()
        result = subprocess.run(
            [BASH, str(install_script), *arguments],
            env=environment,
            cwd=PROJECT_ROOT,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        elapsed = time.monotonic() - started
        calls = trace.read_text(encoding="utf-8").splitlines() if trace.exists() else []
        if blocking_dnf:
            calls.append(f"elapsed={elapsed:.3f}")
        return result, calls, dnf_trace

    def test_root_uses_exact_timeout_arguments_for_both_dnf_commands(self) -> None:
        result, calls, dnf_trace = self._fixture(python_check=None, force_root=True)

        self.assertEqual(result.returncode, 0, result.stderr)
        timeout_calls = [call for call in calls if call.startswith("timeout ")]
        fake_dnf = dnf_trace.parent / "bin" / "dnf5"
        self.assertEqual(
            timeout_calls,
            [
                f"timeout <--signal=TERM> <--kill-after=30s> <600s> <{fake_dnf}> "
                "<repo> <list> <--json> <--enabled> <fedora> <updates>",
                f"timeout <--signal=TERM> <--kill-after=30s> <600s> <{fake_dnf}> "
                "<--repo=fedora,updates> <install> <--assumeyes> <python3>",
            ],
        )
        self.assertFalse(any(call.startswith("sudo ") for call in calls))
        self.assertEqual(
            [line for line in dnf_trace.read_text(encoding="utf-8").splitlines() if line.startswith("stdin=")],
            ["stdin=eof", "stdin=eof"],
        )
        self.assertNotIn("SENTINEL", result.stdout + result.stderr)

    def test_nonroot_passes_exact_timeout_argv_through_sudo_n(self) -> None:
        result, calls, dnf_trace = self._fixture(python_check=None, force_nonroot=True)

        self.assertEqual(result.returncode, 0, result.stderr)
        sudo_calls = [call for call in calls if call.startswith("sudo ")]
        timeout_calls = [call for call in calls if call.startswith("timeout ")]
        fake_dnf = dnf_trace.parent / "bin" / "dnf5"
        timeout_path = dnf_trace.parent / "bin" / "timeout"
        self.assertEqual(
            sudo_calls,
            [
                f"sudo <-n> <--> <{timeout_path}> <--signal=TERM> <--kill-after=30s> <600s> "
                f"<{fake_dnf}> <repo> <list> <--json> <--enabled> <fedora> <updates>",
                f"sudo <-n> <--> <{timeout_path}> <--signal=TERM> <--kill-after=30s> <600s> "
                f"<{fake_dnf}> <--repo=fedora,updates> <install> <--assumeyes> <python3>",
            ],
        )
        self.assertEqual(len(timeout_calls), 2)
        self.assertNotIn("SENTINEL", result.stdout + result.stderr)

    def test_real_gnu_timeout_kills_blocked_fake_dnf_without_leaking_output(self) -> None:
        if not Path("/usr/bin/timeout").is_file() or not Path("/usr/bin/python3").is_file():
            self.skipTest("GNU timeout and /usr/bin/python3 are required for this fixture")

        result, calls, _dnf_trace = self._fixture(
            python_check=None,
            force_root=True,
            real_timeout=True,
            short_deadline=True,
            blocking_dnf=True,
        )

        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("repositories could not be validated", result.stderr)
        self.assertNotIn("BLOCKED_DNF_SENTINEL", result.stdout + result.stderr)
        self.assertNotIn("TIMEOUT", result.stdout + result.stderr)
        elapsed = float(next(line.split("=", 1)[1] for line in calls if line.startswith("elapsed=")))
        self.assertGreaterEqual(elapsed, 0.15)
        self.assertLess(elapsed, 3.0)

    def test_missing_timeout_fails_generically_before_dnf_or_sudo(self) -> None:
        result, calls, dnf_trace = self._fixture(
            python_check=None,
            timeout="missing",
            force_nonroot=True,
        )

        self.assertEqual(result.returncode, 1)
        self.assertIn("sava:", result.stderr)
        self.assertNotIn("/timeout", result.stdout + result.stderr)
        self.assertEqual(calls, [])
        self.assertFalse(dnf_trace.exists())
        self.assertNotIn("SENTINEL", result.stdout + result.stderr)

    def test_timeout_and_dnf_failures_are_generic_and_mask_output(self) -> None:
        timeout_result, timeout_calls, timeout_trace = self._fixture(
            python_check=None,
            timeout="failure",
            force_root=True,
        )
        self.assertEqual(timeout_result.returncode, 1)
        self.assertIn("sava:", timeout_result.stderr)
        self.assertNotIn("TIMEOUT_", timeout_result.stdout + timeout_result.stderr)
        self.assertNotIn("DNF_", timeout_result.stdout + timeout_result.stderr)
        self.assertEqual(timeout_calls, ["timeout-failed"])
        self.assertFalse(timeout_trace.exists())

        dnf_result, dnf_calls, _dnf_trace = self._fixture(
            python_check=None,
            dnf_exit=42,
            force_root=True,
        )
        self.assertEqual(dnf_result.returncode, 1)
        self.assertIn("sava:", dnf_result.stderr)
        self.assertNotIn("DNF_", dnf_result.stdout + dnf_result.stderr)
        self.assertNotIn("SENTINEL", dnf_result.stdout + dnf_result.stderr)
        self.assertEqual(len([call for call in dnf_calls if call.startswith("timeout ")]), 2)

    def test_unavailable_privilege_fails_without_timeout_or_dnf(self) -> None:
        result, calls, dnf_trace = self._fixture(
            python_check=None,
            sudo="missing",
            force_nonroot=True,
        )

        self.assertEqual(result.returncode, 1)
        self.assertIn("sava:", result.stderr)
        self.assertNotIn("sudo", result.stdout + result.stderr)
        self.assertEqual(calls, [])
        self.assertFalse(dnf_trace.exists())

    def test_pure_paths_do_not_invoke_timeout(self) -> None:
        cases = (
            ({"python_check": "0", "force_root": True}, 0),
            ({"python_check": None, "arguments": ("--dry-run",)}, 1),
            (
                {
                    "python_check": None,
                    "force_nonroot": True,
                    "arguments": ("--no-sudo",),
                },
                1,
            ),
        )
        for options, expected_code in cases:
            with self.subTest(options=options):
                result, calls, dnf_trace = self._fixture(**options)
                self.assertEqual(result.returncode, expected_code, result.stderr)
                self.assertFalse(any(call.startswith("timeout ") for call in calls), calls)
                self.assertFalse(any(call.startswith("sudo ") or call.startswith("dnf ") for call in calls), calls)
                self.assertFalse(dnf_trace.exists())
                self.assertNotIn("SENTINEL", result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
