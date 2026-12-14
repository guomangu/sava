from __future__ import annotations

import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scripts.modules import python as python_module


class CommandOutputFailureStateTests(unittest.TestCase):
    def test_output_limit_failure_marks_python_inventory_partial(self) -> None:
        calls: list[list[str]] = []

        def run_command(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            calls.append(list(argv))
            return subprocess.CompletedProcess(argv, 125, "", "")

        context = {
            "available_tools": {"uv"},
            "run_command": run_command,
        }
        with (
            patch.object(python_module, "_enabled", return_value=True),
            patch.object(
                python_module,
                "_section",
                return_value={"collect_uv_tools": True, "collect_pipx_tools": False, "collect_poetry_plugins": False},
            ),
        ):
            payload, code, detail = python_module.collect(context)

        self.assertEqual(calls, [["uv", "tool", "list"]])
        self.assertEqual(code, 20)
        self.assertIn("partiel", detail.casefold())
        self.assertEqual(payload["uv_tools"], [])
        self.assertNotIn("125", detail)


if __name__ == "__main__":
    unittest.main()
