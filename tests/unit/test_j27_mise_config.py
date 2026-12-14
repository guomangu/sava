from __future__ import annotations

import importlib
import json
import os
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest.mock import patch


PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


PRIVATE_VALUES = (
    "J27_PRIVATE_ENV_SENTINEL",
    "J27_SOURCE_SENTINEL",
    "J27_PREINSTALL_SENTINEL",
    "J27_POSTINSTALL_SENTINEL",
    "J27_TASK_SENTINEL",
    "J27_INCLUDE_SENTINEL",
    "J27_ALIAS_SENTINEL",
    "J27_TOOL_OPTION_SENTINEL",
    "J27_RUBY_OPTION_SENTINEL",
    "J27_UNKNOWN_SENTINEL",
    "J27_SETTING_SENTINEL",
)


def _dotfiles_module():
    return importlib.import_module("scripts.modules.dotfiles_and_shell")


def _write_mise_config(home: Path, text: str) -> Path:
    path = home / ".config" / "mise" / "config.toml"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _unsafe_source_config() -> str:
    return """include = ["J27_INCLUDE_SENTINEL"]

[tools]
node = ["22", "20"]
python = "system"
ruby = ["3.3", { version = "3.4", postinstall = "J27_RUBY_OPTION_SENTINEL" }]

[tools.java]
version = "21"
postinstall = "J27_TOOL_OPTION_SENTINEL"

[settings]
color = false
trusted_config_paths = ["/"]
J27_UNKNOWN_SETTING = "J27_SETTING_SENTINEL"

[env]
J27_SECRET = "J27_PRIVATE_ENV_SENTINEL"
"_.source" = "J27_SOURCE_SENTINEL"

[vars]
J27_VALUE = "J27_PRIVATE_ENV_SENTINEL"

[hooks]
preinstall = "J27_PREINSTALL_SENTINEL"
postinstall = "J27_POSTINSTALL_SENTINEL"

[tasks.build]
run = "J27_TASK_SENTINEL"

[aliases]
node = "J27_ALIAS_SENTINEL"

[unknown_root]
value = "J27_UNKNOWN_SENTINEL"
"""


class MiseConfigTransferTests(unittest.TestCase):
    def test_collection_structurally_keeps_portable_tools_and_drops_active_toml(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir) / "fixture-home"
            _write_mise_config(home, _unsafe_source_config())

            payload, code, detail = _dotfiles_module().collect(
                {"home": home, "shell": "/bin/bash"}
            )

        self.assertEqual(code, 20, detail)
        self.assertEqual(len(payload["dotfiles"]), 1)
        entry = payload["dotfiles"][0]
        self.assertEqual(entry["path"], ".config/mise/config.toml")
        serialized = json.dumps(payload, sort_keys=True)
        for marker in PRIVATE_VALUES:
            self.assertNotIn(marker, serialized)
            self.assertNotIn(marker, detail)
        for forbidden_key in (
            "_.source",
            "preinstall",
            "postinstall",
            "tasks",
            "include",
            "aliases",
            "trusted_config_paths",
            "J27_UNKNOWN_SETTING",
            "unknown_root",
        ):
            self.assertNotIn(forbidden_key, serialized)
            self.assertNotIn(forbidden_key, detail)

        safe_document = tomllib.loads(entry["content"])
        self.assertEqual(safe_document["tools"]["node"], ["22", "20"])
        self.assertEqual(safe_document["tools"]["python"], "system")
        # A non-portable list/table is omitted atomically without discarding
        # other safe tool declarations from the same source file.
        self.assertNotIn("ruby", safe_document["tools"])
        self.assertNotIn("java", safe_document["tools"])
        if "settings" in safe_document:
            # The only acceptable retained global setting in this fixture is
            # a typed, inert terminal preference.
            self.assertEqual(safe_document["settings"], {"color": False})

    def test_apply_refuses_adversarial_mise_entry_but_applies_other_dotfiles(self) -> None:
        bad_config = """[tools]
node = "22"

[env]
J27_SECRET = "J27_PRIVATE_ENV_SENTINEL"
"_.source" = "J27_SOURCE_SENTINEL"

[hooks]
preinstall = "J27_PREINSTALL_SENTINEL"
postinstall = "J27_POSTINSTALL_SENTINEL"
"""
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir) / "fixture-home"
            mise_target = _write_mise_config(home, "[tools]\nnode = \"20\"\n")
            starship_target = home / ".config" / "starship.toml"
            starship_target.parent.mkdir(parents=True, exist_ok=True)
            starship_target.write_text("add_newline = true\n", encoding="utf-8")
            backup_root = home / ".local" / "state" / "sava" / "backups"
            payload = {
                "shell": None,
                "dotfiles": [
                    {
                        "path": ".config/mise/config.toml",
                        "content": bad_config,
                        "mode": 0o600,
                    },
                    {
                        "path": ".config/starship.toml",
                        "content": "add_newline = false\n",
                        "mode": 0o600,
                    },
                ],
            }

            code, detail = _dotfiles_module().apply(
                payload,
                {
                    "home": home,
                    "shell": "/bin/bash",
                    "backup_root": backup_root,
                    "dry_run": False,
                },
            )

            self.assertEqual(code, 20, detail)
            self.assertEqual(mise_target.read_text(encoding="utf-8"), '[tools]\nnode = "20"\n')
            self.assertEqual(starship_target.read_text(encoding="utf-8"), "add_newline = false\n")
            self.assertTrue(list(backup_root.rglob("starship.toml")))
            self.assertFalse(list(backup_root.rglob("config.toml")))
            for marker in PRIVATE_VALUES:
                self.assertNotIn(marker, detail)
            for unsafe_fragment in (".config/mise/config.toml", "_.source", "preinstall"):
                self.assertNotIn(unsafe_fragment, detail)

    def test_collection_rejects_toml_over_depth_limit_without_leaking_input(self) -> None:
        # The table root plus this nested array exceeds the shared TOML depth
        # bound while remaining small enough for a deterministic fixture.
        deeply_nested = "value = " + ("[" * 130) + "0" + ("]" * 130) + "\n"
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir) / "fixture-home"
            _write_mise_config(home, deeply_nested)

            payload, code, detail = _dotfiles_module().collect(
                {"home": home, "shell": "/bin/bash"}
            )

        self.assertEqual(code, 20, detail)
        self.assertEqual(payload["dotfiles"], [])
        self.assertNotIn(deeply_nested, repr(payload) + detail)
        self.assertNotIn(".config/mise/config.toml", detail)


class MiseChildEnvironmentTests(unittest.TestCase):
    def test_safe_mode_flags_are_scoped_to_mise_children_and_override_parent(self) -> None:
        from scripts.lib import runtime

        seen: dict[str, dict[str, str]] = {}

        def capture(argv, **kwargs):
            command = list(argv)
            seen[command[0]] = dict(kwargs["env"])
            return subprocess.CompletedProcess(command, 0, "", "")

        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir) / "fixture-home"
            home.mkdir()
            with patch.dict(
                os.environ,
                {"MISE_SAFE": "0", "MISE_NO_ENV": "0"},
                clear=False,
            ):
                with patch.object(runtime, "_run_bounded_command", side_effect=capture):
                    runner = runtime.make_command_runner(home=home, no_sudo=True)
                    runner(["mise", "install", "node@22.14.0"])
                    runner(["git", "status", "--short"])

                self.assertEqual(os.environ["MISE_SAFE"], "0")
                self.assertEqual(os.environ["MISE_NO_ENV"], "0")

        self.assertEqual(seen["mise"]["MISE_SAFE"], "1")
        self.assertEqual(seen["mise"]["MISE_NO_ENV"], "1")
        self.assertNotIn("MISE_SAFE", seen["git"])
        self.assertNotIn("MISE_NO_ENV", seen["git"])


if __name__ == "__main__":
    unittest.main()
