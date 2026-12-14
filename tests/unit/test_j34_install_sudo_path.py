from __future__ import annotations

import shutil
import subprocess
import tempfile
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


class InstallSudoPathTests(unittest.TestCase):
    def _fixture(
        self,
        *,
        system_sudo: str = "success",
        arguments: tuple[str, ...] = (),
    ) -> tuple[subprocess.CompletedProcess[str], list[list[str]], list[str], Path]:
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        root = Path(temp_dir.name)
        path_bin = root / "path-bin"
        system_bin = root / "system-bin"
        path_bin.mkdir()
        system_bin.mkdir()

        path_sudo_marker = root / "path-sudo-was-called"
        sudo_trace = root / "system-sudo.argv"
        dnf_trace = root / "dnf.argv"
        timeout_trace = root / "timeout.argv"
        environment = {
            "PATH": str(path_bin),
            "HOME": str(root / "fixture-home"),
            "SAVA_PATH_SUDO_MARKER": str(path_sudo_marker),
            "SAVA_SYSTEM_SUDO_TRACE": str(sudo_trace),
            "SAVA_DNF_TRACE": str(dnf_trace),
            "SAVA_TIMEOUT_TRACE": str(timeout_trace),
            "SAVA_PATH_BIN": str(path_bin),
            "SAVA_REPO_JSON": REPO_JSON,
        }

        # A caller-controlled command at the front of PATH must never run.
        _executable(
            path_bin / "sudo",
            "#!/bin/sh\n"
            "printf 'called\\n' > \"$SAVA_PATH_SUDO_MARKER\"\n"
            "printf 'PATH_SUDO_SENTINEL\\n'\n"
            "exit 97\n",
        )

        _executable(
            path_bin / "timeout",
            "#!/bin/sh\n"
            "printf 'CALL' >> \"$SAVA_TIMEOUT_TRACE\"; for arg in \"$@\"; do "
            "printf '\\t%s' \"$arg\" >> \"$SAVA_TIMEOUT_TRACE\"; done; printf '\\n' >> \"$SAVA_TIMEOUT_TRACE\"\n"
            "[ \"$1\" = '--signal=TERM' ] || exit 91\n"
            "[ \"$2\" = '--kill-after=30s' ] || exit 92\n"
            "[ \"$3\" = '600s' ] || exit 93\n"
            "shift 3\nexec \"$@\"\n",
        )
        _executable(
            path_bin / "dnf5",
            "#!/bin/sh\n"
            "printf 'CALL' >> \"$SAVA_DNF_TRACE\"; for arg in \"$@\"; do "
            "printf '\\t%s' \"$arg\" >> \"$SAVA_DNF_TRACE\"; done; printf '\\n' >> \"$SAVA_DNF_TRACE\"\n"
            "if [ \"$1\" = 'repo' ] && [ \"$2\" = 'list' ]; then "
            "printf '%s\\n' \"$SAVA_REPO_JSON\"; exit 0; fi\n"
            "printf 'DNF_STDOUT_SENTINEL\\n'; printf 'DNF_STDERR_SENTINEL\\n' >&2\n"
            "printf '#!/bin/sh\\nif [ \"$1\" = \"-I\" ] && [ \"$2\" = \"-S\" ] && [ \"$3\" = \"-c\" ]; then exit 0; fi\\nexit 92\\n' > \"$SAVA_PATH_BIN/python3\"\n"
            "/bin/chmod 700 \"$SAVA_PATH_BIN/python3\"\n"
            "exit 0\n",
        )

        system_sudo_path = system_bin / "sudo"
        if system_sudo == "success":
            _executable(
                system_sudo_path,
                "#!/bin/sh\n"
                "printf 'CALL' >> \"$SAVA_SYSTEM_SUDO_TRACE\"; for arg in \"$@\"; do "
                "printf '\\t%s' \"$arg\" >> \"$SAVA_SYSTEM_SUDO_TRACE\"; done; printf '\\n' >> \"$SAVA_SYSTEM_SUDO_TRACE\"\n"
                "[ \"$1\" = '-n' ] || exit 91\n"
                "shift\n[ \"$1\" = '--' ] || exit 92\nshift\n"
                "exec \"$@\"\n",
            )
        elif system_sudo == "failure":
            _executable(
                system_sudo_path,
                "#!/bin/sh\nprintf 'CALL\\tfailed\\n' >> \"$SAVA_SYSTEM_SUDO_TRACE\"\n"
                "printf 'SYSTEM_SUDO_STDOUT_SENTINEL\\n'\n"
                "printf 'SYSTEM_SUDO_STDERR_SENTINEL\\n' >&2\nexit 77\n",
            )
        elif system_sudo != "missing":
            raise ValueError(f"unknown system_sudo fixture: {system_sudo}")

        # Run only an isolated copy: the trusted path and package tools are all
        # redirected to temporary fakes, never the host's sudo or DNF.
        install_text = (PROJECT_ROOT / "install.sh").read_text(encoding="utf-8")
        install_text = install_text.replace("/usr/bin/sudo", str(system_sudo_path))
        install_text = install_text.replace("/usr/bin/timeout", str(path_bin / "timeout"))
        install_text = install_text.replace("/usr/bin/dnf5", str(path_bin / "dnf5"))
        install_text = install_text.replace("/usr/bin/dnf", str(path_bin / "dnf"))
        install_text = install_text.replace("((EUID != 0))", "((0 != 1))")
        install_text = install_text.replace("((EUID == 0))", "((0 == 1))")
        install_script = root / "install.sh"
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

        def calls(path: Path) -> list[list[str]]:
            if not path.exists():
                return []
            parsed: list[list[str]] = []
            for line in path.read_text(encoding="utf-8").splitlines():
                fields = line.split("\t")
                self.assertEqual(fields[0], "CALL")
                parsed.append(fields[1:])
            return parsed

        all_traces = calls(sudo_trace) + calls(timeout_trace) + calls(dnf_trace)
        return result, calls(sudo_trace), all_traces, path_sudo_marker

    def test_nonroot_uses_only_simulated_system_sudo_with_noninteractive_args(self) -> None:
        result, sudo_calls, all_traces, path_sudo_marker = self._fixture()

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(path_sudo_marker.exists())
        timeout_path = path_sudo_marker.parent / "path-bin" / "timeout"
        dnf_path = path_sudo_marker.parent / "path-bin" / "dnf5"
        self.assertEqual(
            sudo_calls,
            [
                [
                    "-n",
                    "--",
                    str(timeout_path),
                    "--signal=TERM",
                    "--kill-after=30s",
                    "600s",
                    str(dnf_path),
                    "repo",
                    "list",
                    "--json",
                    "--enabled",
                    "fedora",
                    "updates",
                ],
                [
                    "-n",
                    "--",
                    str(timeout_path),
                    "--signal=TERM",
                    "--kill-after=30s",
                    "600s",
                    str(dnf_path),
                    "--repo=fedora,updates",
                    "install",
                    "--assumeyes",
                    "python3",
                ],
            ],
        )
        self.assertTrue(all("PATH_SUDO_SENTINEL" not in call for call in all_traces))
        self.assertNotIn("SENTINEL", result.stdout + result.stderr)

    def test_missing_fixed_sudo_does_not_fall_back_to_path(self) -> None:
        result, sudo_calls, _all_traces, path_sudo_marker = self._fixture(system_sudo="missing")

        self.assertEqual(result.returncode, 1)
        self.assertIn("non-interactive administrative access is unavailable", result.stderr)
        self.assertEqual(sudo_calls, [])
        self.assertFalse(path_sudo_marker.exists())
        self.assertNotIn("PATH_SUDO_SENTINEL", result.stdout + result.stderr)
        self.assertNotIn("/sudo", result.stdout + result.stderr)

    def test_system_sudo_failure_is_redacted_and_path_fake_stays_unused(self) -> None:
        result, sudo_calls, _all_traces, path_sudo_marker = self._fixture(system_sudo="failure")

        self.assertEqual(result.returncode, 1)
        self.assertIn("repositories could not be validated", result.stderr.casefold())
        self.assertEqual(sudo_calls, [["failed"]])
        self.assertFalse(path_sudo_marker.exists())
        output = result.stdout + result.stderr
        self.assertNotIn("SYSTEM_SUDO_", output)
        self.assertNotIn("PATH_SUDO_SENTINEL", output)
        self.assertNotIn("DNF_", output)


if __name__ == "__main__":
    unittest.main()
