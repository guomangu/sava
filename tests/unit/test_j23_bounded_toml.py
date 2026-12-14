from __future__ import annotations

import importlib
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scripts.lib.policy_config import PolicyConfigError, load_policy_toml  # noqa: E402
from scripts.lib.toml_safety import (  # noqa: E402
    MAX_TOML_BYTES,
    MAX_TOML_CONTAINERS,
    TomlSafetyError,
    parse_toml_bytes,
    parse_toml_text,
)


class FakeRunner:
    def __init__(self) -> None:
        self.calls: list[list[str]] = []

    def __call__(self, argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        command = list(argv)
        self.calls.append(command)
        if command[:3] == ["mise", "ls", "--installed"]:
            return subprocess.CompletedProcess(
                command,
                0,
                '{"python": ["3.12.0"]}',
                "",
            )
        return subprocess.CompletedProcess(command, 0, "", "")


def _nested_array_toml(array_depth: int, *, prefix: str = "value = ") -> str:
    return prefix + ("[" * array_depth) + "1" + ("]" * array_depth) + "\n"


def _padded_toml(base: bytes, size: int) -> bytes:
    if len(base) > size:
        raise ValueError("base document exceeds fixture size")
    return base + b"#" * (size - len(base))


class BoundedTomlParsingTests(unittest.TestCase):
    def test_exact_container_depth_is_accepted(self) -> None:
        # The root table counts as one; the value contains 127 nested arrays.
        document = _nested_array_toml(MAX_TOML_CONTAINERS - 1)

        parsed = parse_toml_text(document)

        self.assertIn("value", parsed)

    def test_depth_one_over_limit_is_rejected(self) -> None:
        document = _nested_array_toml(MAX_TOML_CONTAINERS)

        with self.assertRaises(TomlSafetyError) as raised:
            parse_toml_text(document)

        self.assertNotIn(document, str(raised.exception))

    def test_extremely_nested_document_is_normalized_without_raw_input(self) -> None:
        marker = "PRIVATE_TOML_FIXTURE_MARKER_217"
        document = _nested_array_toml(2_000, prefix=f"marker = '{marker}'\nvalue = ")

        with self.assertRaises(TomlSafetyError) as raised:
            parse_toml_text(document)

        self.assertNotIn(marker, str(raised.exception))
        self.assertNotIn(document, str(raised.exception))

    def test_invalid_toml_is_normalized_without_document_text(self) -> None:
        marker = "PRIVATE_TOML_FIXTURE_MARKER_218"
        document = f"[broken\nvalue = '{marker}'\n"

        with self.assertRaises(TomlSafetyError) as raised:
            parse_toml_text(document)

        self.assertNotIn(marker, str(raised.exception))
        self.assertNotIn(document, str(raised.exception))

    def test_invalid_utf8_is_normalized_without_raw_bytes(self) -> None:
        with self.assertRaises(TomlSafetyError) as raised:
            parse_toml_bytes(b"value = '\xff'\n")

        self.assertNotIn("\\xff", str(raised.exception))

    def test_exact_byte_limit_is_accepted_and_one_over_is_rejected(self) -> None:
        exact = _padded_toml(b"value = 7\n", 32)
        oversized = exact + b"#"

        self.assertEqual(parse_toml_bytes(exact, max_bytes=32), {"value": 7})
        with self.assertRaises(TomlSafetyError):
            parse_toml_bytes(oversized, max_bytes=32)

    def test_hard_byte_limit_is_one_mib(self) -> None:
        self.assertEqual(MAX_TOML_BYTES, 1024 * 1024)

    def test_policy_reader_converts_excessive_depth_to_generic_error(self) -> None:
        marker = "PRIVATE_TOML_FIXTURE_MARKER_219"
        document = _nested_array_toml(
            MAX_TOML_CONTAINERS,
            prefix=f"marker = '{marker}'\nvalue = ",
        )
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "fixture-policy.toml"
            path.write_text(document, encoding="utf-8")

            with self.assertRaises(PolicyConfigError) as raised:
                load_policy_toml(path)

        self.assertNotIn(marker, str(raised.exception))
        self.assertNotIn(str(path), str(raised.exception))

    def test_mise_reader_reports_partial_without_toml_contents(self) -> None:
        module = importlib.import_module("scripts.modules.go_and_langs")
        marker = "PRIVATE_TOML_FIXTURE_MARKER_220"
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir) / "fixture-home"
            config = home / ".config" / "mise" / "config.toml"
            config.parent.mkdir(parents=True)
            config.write_text(
                "[tools]\npython = '3.12'\n"
                + _nested_array_toml(
                    MAX_TOML_CONTAINERS,
                    prefix=f"marker = '{marker}'\nvalue = ",
                ),
                encoding="utf-8",
            )
            runner = FakeRunner()

            payload, code, detail = module.collect(
                {
                    "home": home,
                    "available_tools": ["mise"],
                    "run_command": runner,
                }
            )

        self.assertEqual(code, 20, detail)
        self.assertEqual(payload["mise_config_tools"], [])
        self.assertNotIn(marker, repr(payload) + detail)
        self.assertNotIn(str(home), detail)

    def test_topgrade_reader_reports_partial_without_toml_contents(self) -> None:
        module = importlib.import_module("scripts.modules.git_repos")
        marker = "PRIVATE_TOML_FIXTURE_MARKER_221"
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir) / "fixture-home"
            config = home / ".config" / "topgrade.toml"
            config.parent.mkdir(parents=True)
            config.write_text(
                "[git]\nrepos = []\n"
                + _nested_array_toml(
                    MAX_TOML_CONTAINERS,
                    prefix=f"marker = '{marker}'\nprobe = ",
                ),
                encoding="utf-8",
            )

            payload, code, detail = module.collect(
                {
                    "project_root": PROJECT_ROOT,
                    "home": home,
                    "sync_path": PROJECT_ROOT / "config" / "sync.toml",
                    "rules_path": PROJECT_ROOT / "config" / "sanitize-rules.toml",
                    "sync": {
                        "modules": {
                            "git_repos": {
                                "enabled": True,
                                "topgrade_config_allow": [".config/topgrade.toml"],
                            }
                        }
                    },
                }
            )

        self.assertEqual(code, 20, detail)
        self.assertEqual(payload, {"repositories": []})
        self.assertNotIn(marker, repr(payload) + detail)
        self.assertNotIn(str(home), detail)

    def test_ordinary_toml_policy_and_mise_config_remain_compatible(self) -> None:
        module = importlib.import_module("scripts.modules.go_and_langs")
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            policy_path = root / "policy.toml"
            policy_path.write_text("[section]\nvalue = 7\n", encoding="utf-8")
            self.assertEqual(load_policy_toml(policy_path), {"section": {"value": 7}})

            home = root / "fixture-home"
            mise_path = home / ".config" / "mise" / "config.toml"
            mise_path.parent.mkdir(parents=True)
            mise_path.write_text("[tools]\npython = '3.12'\nrust = 'stable'\n", encoding="utf-8")

            names, malformed, present = module._mise_config_tools(home)

        self.assertEqual(names, {"python", "rust"})
        self.assertFalse(malformed)
        self.assertTrue(present)


if __name__ == "__main__":
    unittest.main()
