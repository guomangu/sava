from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scripts.lib.runtime import make_command_runner


class CommandRunnerOutputLimitTests(unittest.TestCase):
    def _runner(self, limit: int = 8):
        return make_command_runner(no_sudo=True, max_output_bytes=limit)

    def _python(self, code: str, *args: str) -> list[str]:
        return [sys.executable, "-c", code, *args]

    def test_exact_combined_limit_is_accepted_for_both_streams(self) -> None:
        runner = self._runner(8)
        result = runner(
            self._python("import os; os.write(1, b'1234'); os.write(2, b'5678')")
        )

        self.assertEqual(result.returncode, 0)
        self.assertEqual(len(result.stdout.encode("utf-8")) + len(result.stderr.encode("utf-8")), 8)
        self.assertEqual(result.stdout, "1234")
        self.assertEqual(result.stderr, "5678")

    def test_stdout_over_limit_discards_all_captured_text(self) -> None:
        result = self._runner(8)(self._python("import os; os.write(1, b'private-sentinel')"))

        self.assertEqual(result.returncode, 125)
        self.assertEqual(result.stdout, "")
        self.assertEqual(result.stderr, "")
        self.assertNotIn("private-sentinel", result.stdout + result.stderr)

    def test_stderr_over_limit_discards_all_captured_text(self) -> None:
        result = self._runner(8)(self._python("import os; os.write(2, b'private-sentinel')"))

        self.assertEqual(result.returncode, 125)
        self.assertEqual(result.stdout, "")
        self.assertEqual(result.stderr, "")
        self.assertNotIn("private-sentinel", result.stdout + result.stderr)

    def test_combined_streams_must_fit_one_shared_limit(self) -> None:
        result = self._runner(8)(
            self._python("import os; os.write(1, b'123456'); os.write(2, b'789')")
        )

        self.assertEqual(result.returncode, 125)
        self.assertEqual(result.stdout, "")
        self.assertEqual(result.stderr, "")

    def test_output_overflow_kills_and_reaps_a_continuous_writer(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            pid_path = Path(temp_dir) / "child.pid"
            code = "\n".join(
                (
                    "import os, sys",
                    "with open(sys.argv[1], 'w', encoding='ascii') as pid_file:",
                    "    pid_file.write(str(os.getpid()))",
                    "    pid_file.flush()",
                    "chunk = b'x' * 4096",
                    "while True:",
                    "    os.write(1, chunk)",
                )
            )
            started = time.monotonic()
            result = self._runner(1024)(self._python(code, str(pid_path)), timeout=3)
            elapsed = time.monotonic() - started

            self.assertEqual(result.returncode, 125)
            self.assertEqual(result.stdout, "")
            self.assertEqual(result.stderr, "")
            self.assertLess(elapsed, 2.0, "overflow should stop the command before its timeout")
            self.assertTrue(pid_path.exists(), "child should have started before its output was capped")
            child_pid = int(pid_path.read_text(encoding="ascii"))
            with self.assertRaises(ProcessLookupError):
                os.kill(child_pid, 0)

    @unittest.skipUnless(sys.platform == "linux" and Path("/proc").is_dir(), "requires Linux procfs")
    def test_output_overflow_kills_descendant_holding_inherited_pipes(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            pid_path = Path(temp_dir) / "descendant.pid"
            writer_code = "\n".join(
                (
                    "import os, time",
                    "time.sleep(0.1)",
                    "chunk = b'descendant-sentinel' * 128",
                    "while True:",
                    "    os.write(1, chunk)",
                )
            )
            parent_code = "\n".join(
                (
                    "import subprocess, sys",
                    "child = subprocess.Popen([sys.executable, '-c', sys.argv[2]])",
                    "with open(sys.argv[1], 'w', encoding='ascii') as pid_file:",
                    "    pid_file.write(str(child.pid))",
                )
            )
            started = time.monotonic()
            result = self._runner(1024)(self._python(parent_code, str(pid_path), writer_code), timeout=3)
            elapsed = time.monotonic() - started

            self.assertEqual(result.returncode, 125)
            self.assertEqual(result.stdout, "")
            self.assertEqual(result.stderr, "")
            self.assertNotIn("descendant-sentinel", result.stdout + result.stderr)
            self.assertLess(elapsed, 2.0, "overflow should stop the inherited pipe writer before timeout")
            self.assertTrue(pid_path.exists(), "parent should record the descendant before it exits")
            child_pid = int(pid_path.read_text(encoding="ascii"))
            deadline = time.monotonic() + 2.0
            child_state: str | None = None
            while time.monotonic() < deadline:
                try:
                    stat = Path(f"/proc/{child_pid}/stat").read_text(encoding="ascii")
                except FileNotFoundError:
                    child_state = "absent"
                    break
                child_state = stat.rsplit(")", 1)[1].split()[0]
                if child_state == "Z":
                    break
                time.sleep(0.05)
            self.assertIn(child_state, {"absent", "Z"}, "descendant must be stopped, not running")

    def test_timeout_keeps_its_code_and_discards_partial_output(self) -> None:
        code = "import sys, time; print('partial-output', flush=True); time.sleep(10)"
        result = self._runner(1024)(self._python(code), timeout=1)

        self.assertEqual(result.returncode, 124)
        self.assertEqual(result.stdout, "")
        self.assertEqual(result.stderr, "")

    def test_normal_output_replaces_invalid_utf8_bytes(self) -> None:
        result = self._runner(16)(self._python("import os; os.write(1, b'a\\xffb')"))

        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "a\ufffdb")
        self.assertEqual(result.stderr, "")


if __name__ == "__main__":
    unittest.main()
