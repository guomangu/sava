from __future__ import annotations

import importlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any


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


def _module() -> Any:
    return importlib.import_module("scripts.modules.go_and_langs")


def _context(home: Path, available_tools: set[str], runner: FakeRunner, *, dry_run: bool) -> dict[str, Any]:
    home.mkdir(parents=True, exist_ok=True)
    return {
        "home": home,
        "available_tools": sorted(available_tools),
        "run_command": runner,
        "dry_run": dry_run,
    }


def _success(command: list[str], output: str = "") -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(command, 0, output, "")


class DeclaredToolVersionTests(unittest.TestCase):
    def test_collection_preserves_ordered_asdf_and_mise_version_requests(self) -> None:
        module = _module()
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory) / "fixture-home"
            home.mkdir(parents=True)
            (home / ".tool-versions").write_text(
                "# Global asdf defaults\n"
                "nodejs 20.12.0 18.20.2 # fallback remains second\n"
                "ruby 3.3.0\n"
                "python 3.13 3.12 # dynamic prefix requests stay ordered\n",
                encoding="utf-8",
            )
            config = home / ".config" / "mise" / "config.toml"
            config.parent.mkdir(parents=True)
            config.write_text(
                "[tools]\nnode = '22.14.0'\npython = ['3.12.8', '3.13.1']\n"
                "rust = 'latest'\n",
                encoding="utf-8",
            )
            runner = FakeRunner(
                lambda command: _success(
                    command,
                    '{"node": [], "python": []}'
                    if command[:3] == ["mise", "ls", "--installed"]
                    else "nodejs\nruby\npython\n" if command == ["asdf", "plugin", "list"] else "",
                )
            )

            payload, code, detail = module.collect(_context(home, {"asdf", "mise"}, runner, dry_run=True))

        self.assertEqual(code, 0, detail)
        self.assertEqual(payload["asdf_config_tools"], ["nodejs", "python", "ruby"])
        self.assertEqual(
            payload["asdf_config_versions"],
            {"nodejs": ["20.12.0", "18.20.2"], "python": ["3.13", "3.12"], "ruby": ["3.3.0"]},
        )
        self.assertEqual(payload["mise_config_tools"], ["node", "python", "rust"])
        self.assertEqual(
            payload["mise_config_versions"],
            {"node": ["22.14.0"], "python": ["3.12.8", "3.13.1"], "rust": ["latest"]},
        )

    def test_nonportable_versions_are_omitted_and_mark_collection_partial(self) -> None:
        module = _module()
        marker = "PRIVATE_VERSION_FIXTURE_MARKER_241"
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory) / "fixture-home"
            home.mkdir(parents=True)
            (home / ".tool-versions").write_text(
                "good 1.2.3\n"
                "path-tool path:/tmp/" + marker + "\n"
                "ref-tool ref:bad-value\n"
                "slash-tool 1/2\n"
                "shell-tool 1.2;touch\n"
                "at-tool 1.2@other\n"
                "long-tool " + ("x" * 129) + "\n",
                encoding="utf-8",
            )
            config = home / ".config" / "mise" / "config.toml"
            config.parent.mkdir(parents=True)
            config.write_text(
                "[tools]\n"
                "node = '20.12.0'\n"
                "path_tool = 'path:/tmp/" + marker + "'\n",
                encoding="utf-8",
            )
            runner = FakeRunner(
                lambda command: _success(
                    command,
                    '{"node": []}'
                    if command[:3] == ["mise", "ls", "--installed"]
                    else "" if command == ["asdf", "plugin", "list"] else "",
                )
            )

            payload, code, detail = module.collect(_context(home, {"asdf", "mise"}, runner, dry_run=True))

        rendered = repr(payload) + detail
        self.assertEqual(code, 20, detail)
        self.assertEqual(payload["asdf_config_versions"]["good"], ["1.2.3"])
        for unsafe in (
            "path:", "ref:", "1/2", "1.2;touch", "1.2@other", "x" * 129, marker,
        ):
            self.assertNotIn(unsafe, rendered)
        self.assertNotIn(str(home), detail)

    def test_complex_mise_tool_options_are_partial_without_echoing_them(self) -> None:
        module = _module()
        marker = "PRIVATE_MISE_OPTION_FIXTURE_242"
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory) / "fixture-home"
            config = home / ".config" / "mise" / "config.toml"
            config.parent.mkdir(parents=True)
            config.write_text(
                "[tools]\n"
                "node = '22.14.0'\n"
                "ruby = { version = '3.3.0', postinstall = 'echo " + marker + "' }\n",
                encoding="utf-8",
            )
            runner = FakeRunner(
                lambda command: _success(
                    command,
                    '{"node": []}' if command[:3] == ["mise", "ls", "--installed"] else "",
                )
            )

            payload, code, detail = module.collect(_context(home, {"mise"}, runner, dry_run=True))

        self.assertEqual(code, 20, detail)
        self.assertEqual(payload["mise_config_versions"]["node"], ["22.14.0"])
        self.assertNotIn(marker, repr(payload) + detail)
        self.assertNotIn(str(home), detail)

    def test_mixed_supported_and_unsupported_lists_are_dropped_atomically(self) -> None:
        module = _module()
        marker = "PRIVATE_MIXED_VERSION_FIXTURE_244"
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory) / "fixture-home"
            home.mkdir(parents=True)
            (home / ".tool-versions").write_text(
                "ruby 3.3.0 path:/tmp/" + marker + "\n",
                encoding="utf-8",
            )
            config = home / ".config" / "mise" / "config.toml"
            config.parent.mkdir(parents=True)
            config.write_text(
                "[tools]\nnode = ['22.14.0', 'path:/tmp/" + marker + "']\n",
                encoding="utf-8",
            )

            collector = FakeRunner(
                lambda command: _success(
                    command,
                    "{}" if command[:3] == ["mise", "ls", "--installed"] else "",
                )
            )
            payload, code, detail = module.collect(
                _context(home, {"asdf", "mise"}, collector, dry_run=True)
            )

            apply_runner = FakeRunner(
                lambda command: _success(
                    command,
                    "{}" if command[:3] == ["mise", "ls", "--installed"] else "",
                )
            )
            apply_payload = {
                field: payload[field]
                for field in (
                    "mise_config_tools",
                    "mise_config_versions",
                    "asdf_config_tools",
                    "asdf_config_versions",
                )
            }
            target_home = Path(directory) / "target-home"
            apply_code, apply_detail = module.apply(
                apply_payload,
                _context(target_home, {"asdf", "mise"}, apply_runner, dry_run=False),
            )

        self.assertEqual(code, 20, detail)
        self.assertEqual(payload["mise_config_versions"]["node"], [])
        self.assertEqual(payload["asdf_config_versions"]["ruby"], [])
        self.assertNotIn(marker, repr(payload) + detail)
        self.assertEqual(apply_code, 20, apply_detail)
        self.assertFalse(
            any(
                call[:2] in (["mise", "install"], ["asdf", "install"])
                or "@latest" in call
                or "latest" in call
                for call in apply_runner.calls
            )
        )

    def test_apply_uses_declared_versions_and_never_adds_latest_for_pinned_tools(self) -> None:
        module = _module()

        def respond(command: list[str]) -> subprocess.CompletedProcess[str]:
            if command[:3] == ["mise", "ls", "--installed"]:
                return _success(command, "{}")
            if command == ["asdf", "plugin", "list"]:
                return _success(command, "")
            if command[:2] == ["asdf", "list"]:
                return _success(command, "")
            return _success(command)

        runner = FakeRunner(respond)
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory) / "target-home"
            payload = {
                "go_modules": [],
                "mise_tools": ["node"],
                "mise_config_tools": ["node"],
                "mise_config_versions": {"node": ["22.14.0", "20.18.1"]},
                "asdf_plugins": ["ruby"],
                "asdf_config_tools": ["ruby"],
                "asdf_config_versions": {"ruby": ["3.3.0"]},
                "sdkman_candidates": [],
                "gem_packages": [],
                "composer_packages": [],
            }
            code, detail = module.apply(payload, _context(home, {"asdf", "mise"}, runner, dry_run=False))

        self.assertEqual(code, 0, detail)
        self.assertIn(["mise", "install", "node@22.14.0"], runner.calls)
        self.assertIn(["mise", "install", "node@20.18.1"], runner.calls)
        self.assertIn(["asdf", "install", "ruby", "3.3.0"], runner.calls)
        self.assertIn(["asdf", "plugin", "add", "ruby"], runner.calls)
        self.assertFalse(any("@latest" in arg or arg == "latest" for call in runner.calls for arg in call))

    def test_legacy_manifest_without_version_maps_keeps_latest_fallback(self) -> None:
        module = _module()
        runner = FakeRunner(
            lambda command: _success(
                command,
                "{}" if command[:3] == ["mise", "ls", "--installed"] else "",
            )
        )
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory) / "target-home"
            old_payload = {
                "mise_config_tools": ["node"],
                "asdf_config_tools": ["ruby"],
            }

            code, detail = module.apply(
                old_payload,
                _context(home, {"asdf", "mise"}, runner, dry_run=False),
            )

        self.assertEqual(code, 0, detail)
        self.assertIn(["mise", "install", "node@latest"], runner.calls)
        self.assertIn(["asdf", "install", "ruby", "latest"], runner.calls)

    def test_empty_version_map_entry_does_not_fall_back_to_latest(self) -> None:
        module = _module()
        runner = FakeRunner(
            lambda command: _success(
                command,
                "{}" if command[:3] == ["mise", "ls", "--installed"] else "",
            )
        )
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory) / "target-home"
            payload = {
                "mise_config_tools": ["node"],
                "mise_config_versions": {"node": []},
            }

            code, detail = module.apply(
                payload,
                _context(home, {"mise"}, runner, dry_run=False),
            )

        self.assertEqual(code, 20, detail)
        self.assertFalse(any("@latest" in arg for call in runner.calls for arg in call))
        self.assertFalse(any(call[:2] == ["mise", "install"] for call in runner.calls))

    def test_system_version_is_preserved_but_never_installed(self) -> None:
        module = _module()
        runner = FakeRunner(
            lambda command: _success(
                command,
                "{}" if command[:3] == ["mise", "ls", "--installed"] else "",
            )
        )
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory) / "target-home"
            payload = {
                "mise_config_tools": ["node"],
                "mise_config_versions": {"node": ["system"]},
                "asdf_config_tools": ["ruby"],
                "asdf_config_versions": {"ruby": ["system"]},
            }

            code, detail = module.apply(
                payload,
                _context(home, {"asdf", "mise"}, runner, dry_run=False),
            )

        self.assertEqual(code, 0, detail)
        self.assertFalse(
            any(
                call[:2] in (["mise", "install"], ["asdf", "install"])
                for call in runner.calls
            )
        )

    def test_missing_manager_marks_partial_without_install_command(self) -> None:
        module = _module()
        runner = FakeRunner(lambda command: _success(command, ""))
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory) / "target-home"
            payload = {
                "mise_config_tools": ["node"],
                "mise_config_versions": {"node": ["22.14.0"]},
            }

            code, detail = module.apply(
                payload,
                _context(home, {"asdf"}, runner, dry_run=False),
            )

        self.assertEqual(code, 20, detail)
        self.assertFalse(
            any(
                call[:2] in (["mise", "install"], ["asdf", "install"])
                for call in runner.calls
            )
        )

    def test_dry_run_never_executes_version_install_commands(self) -> None:
        module = _module()
        runner = FakeRunner(
            lambda command: _success(
                command,
                "{}" if command[:3] == ["mise", "ls", "--installed"] else "",
            )
        )
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory) / "target-home"
            payload = {
                "mise_config_tools": ["node"],
                "mise_config_versions": {"node": ["22.14.0"]},
                "asdf_config_tools": ["ruby"],
                "asdf_config_versions": {"ruby": ["3.3.0"]},
            }

            code, detail = module.apply(
                payload,
                _context(home, {"asdf", "mise"}, runner, dry_run=True),
            )

        self.assertEqual(code, 0, detail)
        self.assertIn("action(s) prévues", detail)
        self.assertFalse(
            any(
                command[:2] in (["mise", "install"], ["asdf", "install"])
                or command[:3] == ["asdf", "plugin", "add"]
                for command in runner.calls
            )
        )

    def test_unsafe_manifest_version_is_rejected_before_it_reaches_argv(self) -> None:
        module = _module()
        runner = FakeRunner(
            lambda command: _success(
                command,
                "{}" if command[:3] == ["mise", "ls", "--installed"] else "",
            )
        )
        marker = "PRIVATE_UNSAFE_ARGV_FIXTURE_243"
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory) / "target-home"
            payload = {
                "mise_config_tools": ["node"],
                "mise_config_versions": {"node": ["1.2;touch", "path:/tmp/" + marker]},
                "asdf_config_tools": ["ruby"],
                "asdf_config_versions": {"ruby": ["3.3.0@other"]},
            }

            code, detail = module.apply(
                payload,
                _context(home, {"asdf", "mise"}, runner, dry_run=False),
            )

        self.assertEqual(code, 1, detail)
        self.assertNotIn(marker, detail + repr(runner.calls))
        self.assertFalse(
            any(
                call[:2] in (["mise", "install"], ["asdf", "install"])
                for call in runner.calls
            )
        )

    def test_repeated_apply_keeps_explicit_requests_and_does_not_schedule_latest(self) -> None:
        module = _module()
        installed_mise: dict[str, list[str]] = {}
        installed_asdf: dict[str, set[str]] = {}
        plugins: set[str] = set()

        def respond(command: list[str]) -> subprocess.CompletedProcess[str]:
            if command[:3] == ["mise", "ls", "--installed"]:
                document = {
                    tool: [{"version": version} for version in versions]
                    for tool, versions in installed_mise.items()
                }
                return _success(command, json.dumps(document))
            if command == ["asdf", "plugin", "list"]:
                return _success(command, "\n".join(sorted(plugins)))
            if command[:2] == ["asdf", "list"]:
                return _success(command, "\n".join(sorted(installed_asdf.get(command[2], set()))))
            if command[:2] == ["mise", "install"]:
                tool, version = command[2].rsplit("@", 1)
                installed_mise.setdefault(tool, []).append(version)
            elif command[:3] == ["asdf", "plugin", "add"]:
                plugins.add(command[3])
            elif command[:2] == ["asdf", "install"]:
                installed_asdf.setdefault(command[2], set()).add(command[3])
            return _success(command)

        runner = FakeRunner(respond)
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory) / "target-home"
            context = _context(home, {"asdf", "mise"}, runner, dry_run=False)
            payload = {
                "mise_config_tools": ["node"],
                "mise_config_versions": {"node": ["22.14.0"]},
                "asdf_config_tools": ["ruby"],
                "asdf_config_versions": {"ruby": ["3.3.0"]},
            }
            first_code, first_detail = module.apply(payload, context)
            first_install_count = sum(
                call[:2] in (["mise", "install"], ["asdf", "install"])
                for call in runner.calls
            )
            second_code, second_detail = module.apply(payload, context)
            second_install_count = sum(
                call[:2] in (["mise", "install"], ["asdf", "install"])
                for call in runner.calls
            ) - first_install_count

        self.assertEqual(first_code, 0, first_detail)
        self.assertEqual(second_code, 0, second_detail)
        self.assertEqual(first_install_count, 2)
        self.assertEqual(second_install_count, 0)
        self.assertEqual(installed_mise, {"node": ["22.14.0"]})
        self.assertEqual(installed_asdf, {"ruby": {"3.3.0"}})


if __name__ == "__main__":
    unittest.main()
