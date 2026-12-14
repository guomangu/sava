from __future__ import annotations

import importlib
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch


PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


class FakeRunner:
    def __init__(self, handler: Any) -> None:
        self.handler = handler
        self.calls: list[list[str]] = []

    def __call__(self, argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        command = list(argv)
        self.calls.append(command)
        return self.handler(command)


def _context(home: Path, available_tools: set[str], runner: FakeRunner) -> dict[str, Any]:
    home.mkdir(parents=True, exist_ok=True)
    return {
        "home": home,
        "available_tools": sorted(available_tools),
        "run_command": runner,
        "dry_run": True,
    }


def _module(name: str) -> Any:
    return importlib.import_module(f"scripts.modules.{name}")


class BoundedInventoryTests(unittest.TestCase):
    def test_tool_versions_exact_cap_is_ok_and_over_cap_is_partial(self) -> None:
        module = _module("go_and_langs")
        runner = FakeRunner(
            lambda command: subprocess.CompletedProcess(command, 0, "", "")
        )
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory) / "fixture-home"
            context = _context(home, {"asdf"}, runner)

            for count, expected_code in ((512, 0), (513, 20)):
                with self.subTest(count=count):
                    lines = [f"fixture-tool-{index:03d} 1.2.3" for index in range(count)]
                    (home / ".tool-versions").write_text("\n".join(lines) + "\n", encoding="utf-8")
                    payload, code, detail = module.collect(context)
                    self.assertEqual(code, expected_code, detail)
                    self.assertEqual(len(payload["asdf_config_tools"]), 512)
                    if count == 512:
                        self.assertIn("fixture-tool-511", payload["asdf_config_tools"])
                    else:
                        self.assertNotIn("fixture-tool-512", payload["asdf_config_tools"])
                        self.assertNotIn(str(home), detail)

    def test_gopath_bin_exact_cap_is_ok_and_omitted_file_is_partial(self) -> None:
        module = _module("go_and_langs")
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory) / "fixture-home"
            binary_dir = home / "bin"
            binary_dir.mkdir(parents=True)

            def run(command: list[str]) -> subprocess.CompletedProcess[str]:
                if command[:3] == ["go", "env", "GOPATH"]:
                    return subprocess.CompletedProcess(command, 0, str(home), "")
                if command[:3] == ["go", "version", "-m"]:
                    binary_name = Path(command[3]).name
                    number = binary_name.removeprefix("fixture-bin-")
                    return subprocess.CompletedProcess(
                        command, 0, f"path github.com/fixture/module-{number}\n", ""
                    )
                return subprocess.CompletedProcess(command, 0, "", "")

            runner = FakeRunner(run)
            context = _context(home, {"go"}, runner)
            for count, expected_code in ((256, 0), (257, 20)):
                with self.subTest(count=count):
                    for child in binary_dir.iterdir():
                        child.unlink()
                    for index in range(count):
                        (binary_dir / f"fixture-bin-{index:03d}").touch()

                    payload, code, detail = module.collect(context)
                    self.assertEqual(code, expected_code, detail)
                    self.assertEqual(len(payload["go_modules"]), 256)
                    if count == 256:
                        self.assertIn("github.com/fixture/module-255", payload["go_modules"])
                    else:
                        self.assertNotIn("github.com/fixture/module-256", payload["go_modules"])
                        self.assertNotIn(str(home), detail)

    def _rust_inventory(self, home: Path, names: list[str], default: str) -> tuple[dict[str, Any], int]:
        rust = _module("rust")

        def run(command: list[str]) -> subprocess.CompletedProcess[str]:
            if command[:4] == ["rustup", "toolchain", "list", "--installed"]:
                output = "".join(
                    f"{name}{' (default)' if name == default else ''}\n" for name in names
                )
                return subprocess.CompletedProcess(command, 0, output, "")
            if command[:3] == ["rustup", "show", "active-toolchain"]:
                return subprocess.CompletedProcess(command, 0, f"{default} (default)\n", "")
            return subprocess.CompletedProcess(command, 0, "", "")

        runner = FakeRunner(run)
        context = _context(home, {"rustup"}, runner)
        with patch.object(
            rust,
            "_section",
            return_value={
                "enabled": True,
                "collect_rustup_toolchains": True,
                "collect_targets_and_components": False,
                "collect_cargo_crate_names": False,
            },
        ):
            payload, code, detail = rust.collect(context)
        return payload, code

    def test_rust_exact_cap_and_default_within_cap_are_ok(self) -> None:
        rust = _module("rust")
        names = [f"fixture-toolchain-{index:02d}" for index in range(64)]
        default = names[10]
        with tempfile.TemporaryDirectory() as directory:
            payload, code = self._rust_inventory(Path(directory) / "fixture-home", names, default)
        self.assertEqual(code, 0)
        self.assertEqual(len(payload["toolchains"]), 64)
        self.assertIn(default, {item["name"] for item in payload["toolchains"]})
        self.assertIsNotNone(rust._validate(payload))

    def test_rust_default_beyond_cap_is_kept_and_inventory_is_partial(self) -> None:
        rust = _module("rust")
        names = [f"fixture-toolchain-{index:02d}" for index in range(65)]
        default = names[-1]
        with tempfile.TemporaryDirectory() as directory:
            payload, code = self._rust_inventory(Path(directory) / "fixture-home", names, default)
        self.assertEqual(code, 20)
        records = payload["toolchains"]
        self.assertEqual(len(records), 64)
        self.assertIn(default, {item["name"] for item in records})
        self.assertIsNotNone(rust._validate(payload))


if __name__ == "__main__":
    unittest.main()
