from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scripts.lib.json_safety import (  # noqa: E402
    JsonNestingError,
    JsonSafetyError,
    JsonSyntaxError,
    parse_json_text,
)
from scripts.modules import dnf, go_and_langs, ide_and_editors, node, python  # noqa: E402


class BoundedCommandJsonParserTests(unittest.TestCase):
    def test_exact_byte_limit_is_accepted_and_one_extra_byte_is_rejected(self) -> None:
        limit = 2 * 1024 * 1024
        exact = '"' + ("x" * (limit - 2)) + '"'
        self.assertEqual(limit, len(exact.encode("utf-8")))
        self.assertEqual(limit - 2, len(parse_json_text(exact).encode("utf-8")))

        with self.assertRaises(JsonSafetyError):
            parse_json_text(exact + " ")

    def test_utf8_byte_count_controls_the_limit(self) -> None:
        text = '"éé"'
        self.assertEqual(6, len(text.encode("utf-8")))
        self.assertEqual("éé", parse_json_text(text, max_bytes=6))
        with self.assertRaises(JsonSafetyError):
            parse_json_text(text, max_bytes=5)

    def test_depth_128_is_accepted_and_129_or_2000_are_rejected(self) -> None:
        exact = "[" * 128 + "0" + "]" * 128
        value = parse_json_text(exact)
        self.assertIsInstance(value, list)

        for depth in (129, 2000):
            with self.subTest(depth=depth), self.assertRaises(JsonNestingError):
                parse_json_text("[" * depth + "0" + "]" * depth)

    def test_duplicate_keys_and_non_finite_numbers_are_safety_errors(self) -> None:
        for text in (
            '{"value":1,"value":2}',
            '{"value":NaN}',
            '{"value":Infinity}',
            '{"value":-Infinity}',
        ):
            with self.subTest(text=text), self.assertRaises(JsonSafetyError):
                parse_json_text(text)

    def test_only_json_syntax_errors_have_a_distinct_fallback_type(self) -> None:
        with self.assertRaises(JsonSyntaxError):
            parse_json_text("{not-json")
        with self.assertRaises(JsonSafetyError) as duplicate:
            parse_json_text('{"token":"one","token":"two"}')
        self.assertNotIsInstance(duplicate.exception, JsonSyntaxError)

    def test_uv_text_compatibility_remains_for_syntax_errors_only(self) -> None:
        self.assertEqual(["ruff"], python._parse_uv("ruff v0.2.0\n"))

        unsafe_json = '{"tools":{"ruff":[],"ruff":["fixture-token-21"]}}'
        with self.assertRaises(JsonSafetyError):
            python._parse_uv(unsafe_json)

    def test_mise_text_compatibility_remains_for_syntax_errors_only(self) -> None:
        self.assertEqual(["python"], go_and_langs._parse_mise("python\n"))

        unsafe_json = '{"python":["3.12"],"python":["fixture-token-21"]}'
        with self.assertRaises(JsonSafetyError):
            go_and_langs._parse_mise(unsafe_json)

    def test_ide_json_settings_obey_the_shared_depth_limit(self) -> None:
        nested = "[" * 129 + "0" + "]" * 129
        entries = [{"path": "settings.json", "content": nested}]
        safe, rejected = ide_and_editors._sanitize_json_entries(
            entries,
            {"rules": {}},
            collecting=False,
        )
        self.assertEqual([], safe)
        self.assertTrue(rejected)


class BoundedCommandJsonModuleTests(unittest.TestCase):
    def test_python_unsafe_json_is_partial_without_raw_output(self) -> None:
        sentinel = "fixture_secret_value_21"
        raw = f'{{"tools":{{"ruff":[],"ruff":["{sentinel}"]}}}}'

        def runner(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(argv, 0, raw, "")

        with tempfile.TemporaryDirectory() as directory:
            payload, code, detail = python.collect(
                {"available_tools": ["uv"], "home": Path(directory) / "fixture-home", "run_command": runner}
            )

        self.assertEqual(20, code)
        self.assertEqual([], payload["uv_tools"])
        self.assertNotIn(sentinel, detail)
        self.assertNotIn(raw, detail)

    def test_python_depth_refusal_does_not_fall_back_to_text(self) -> None:
        raw = '{"tools":' + "[" * 129 + "0" + "]" * 129 + "}"

        def runner(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(argv, 0, raw, "")

        with tempfile.TemporaryDirectory() as directory:
            payload, code, detail = python.collect(
                {"available_tools": ["uv"], "home": Path(directory) / "fixture-home", "run_command": runner}
            )

        self.assertEqual(20, code)
        self.assertEqual([], payload["uv_tools"])
        self.assertNotIn(raw, detail)

    def test_mise_unsafe_json_is_partial_without_raw_output(self) -> None:
        sentinel = "fixture_secret_value_21"
        raw = f'{{"python":["3.12"],"python":["{sentinel}"]}}'

        def runner(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(argv, 0, raw, "")

        with tempfile.TemporaryDirectory() as directory:
            payload, code, detail = go_and_langs.collect(
                {"available_tools": ["mise"], "home": Path(directory) / "fixture-home", "run_command": runner}
            )

        self.assertEqual(20, code)
        self.assertEqual([], payload["mise_tools"])
        self.assertNotIn(sentinel, detail)
        self.assertNotIn(raw, detail)

    def test_dnf_duplicate_repository_json_is_partial_without_text_fallback(self) -> None:
        sentinel = "fixture_secret_value_21"
        raw = f'{{"repo_id":"fedora","repo_id":"{sentinel}"}}'
        calls: list[list[str]] = []

        def runner(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            calls.append(list(argv))
            if argv[1:2] == ["repoquery"]:
                return subprocess.CompletedProcess(argv, 0, "vim-enhanced\n", "")
            if argv[-1:] == ["--json"]:
                return subprocess.CompletedProcess(argv, 0, raw, "")
            return subprocess.CompletedProcess(argv, 0, "[rpmfusion-free]\n", "")

        payload, code, detail = dnf.collect({"dnf_command": "dnf5", "run_command": runner})

        self.assertEqual(20, code)
        self.assertEqual(["vim-enhanced"], payload["packages"])
        self.assertNotIn(sentinel, detail)
        self.assertNotIn(raw, detail)
        self.assertFalse(any(argv[1:3] == ["repo", "list"] and argv[-1:] != ["--json"] for argv in calls))

    def test_dnf_syntax_error_still_uses_text_repository_fallback(self) -> None:
        calls: list[list[str]] = []

        def runner(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            calls.append(list(argv))
            if argv[1:2] == ["repoquery"]:
                return subprocess.CompletedProcess(argv, 0, "vim-enhanced\n", "")
            if argv[-1:] == ["--json"]:
                return subprocess.CompletedProcess(argv, 0, "{invalid-json", "")
            return subprocess.CompletedProcess(argv, 0, "[rpmfusion-free]\n", "")

        payload, code, _detail = dnf.collect({"dnf_command": "dnf5", "run_command": runner})

        self.assertEqual(0, code)
        self.assertEqual(["rpmfusion-free"], payload["third_party_repository_ids"])
        self.assertTrue(any(argv[1:3] == ["repo", "list"] and argv[-1:] != ["--json"] for argv in calls))

    def test_npm_unsafe_json_is_partial_without_raw_output(self) -> None:
        sentinel = "fixture_secret_value_21"
        raw = f'{{"dependencies":{{"{sentinel}":{{}},"{sentinel}":{{"version":"2"}}}}}}'

        def runner(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(argv, 0, raw, "")

        with tempfile.TemporaryDirectory() as directory, patch.object(node.shutil, "which", return_value="/fake/npm"):
            payload, code, detail = node.collect(
                {"home": Path(directory) / "fixture-home", "run_command": runner}
            )

        self.assertEqual(20, code)
        self.assertEqual({"npm": []}, payload)
        self.assertNotIn(sentinel, detail)
        self.assertNotIn(raw, detail)


if __name__ == "__main__":
    unittest.main()
