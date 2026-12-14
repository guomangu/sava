from __future__ import annotations

import importlib
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Iterable
from unittest.mock import patch


PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

_RAW_DIRECTORY_LIMIT = 4096


class _FakeRunner:
    def __init__(self, handler: Any) -> None:
        self.handler = handler
        self.calls: list[list[str]] = []

    def __call__(self, argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        command = list(argv)
        self.calls.append(command)
        return self.handler(command)


class _Entry:
    def __init__(self, name: str, path: str, *, is_file: bool = True) -> None:
        self.name = name
        self.path = path
        self._is_file = is_file

    def is_file(self, *, follow_symlinks: bool = True) -> bool:
        return self._is_file

    def is_symlink(self) -> bool:
        return False


class _TrackedScandir:
    """Deterministic scandir substitute that exposes reads and close calls."""

    def __init__(self, entries: Iterable[_Entry]) -> None:
        self._entries = iter(entries)
        self.read_count = 0
        self.closed = False

    def __enter__(self) -> _TrackedScandir:
        return self

    def __exit__(self, _exc_type: object, _exc: object, _tb: object) -> None:
        self.close()

    def __iter__(self) -> _TrackedScandir:
        return self

    def __next__(self) -> _Entry:
        if self.closed:
            raise AssertionError("the scandir iterator was read after close")
        entry = next(self._entries)
        self.read_count += 1
        return entry

    def close(self) -> None:
        self.closed = True


def _section(*, go: bool = False, gems: bool = False) -> dict[str, Any]:
    return {
        "enabled": True,
        "collect_go_module_names": go,
        "collect_mise": False,
        "collect_asdf": False,
        "collect_sdkman_candidates": False,
        "collect_user_gems": gems,
        "collect_composer_global_packages": False,
    }


def _go_fixture(
    entries: list[_Entry],
) -> tuple[dict[str, Any], int, str, _TrackedScandir, list[list[str]]]:
    module = importlib.import_module("scripts.modules.go_and_langs")
    with tempfile.TemporaryDirectory() as temporary:
        home = Path(temporary) / "fixture-home"
        binary_dir = home / "gopath" / "bin"
        binary_dir.mkdir(parents=True)
        for entry in entries:
            entry.path = str(binary_dir / entry.name)

        def run(command: list[str]) -> subprocess.CompletedProcess[str]:
            if command[:3] == ["go", "env", "GOPATH"]:
                return subprocess.CompletedProcess(command, 0, str(binary_dir.parent), "")
            if command[:3] == ["go", "version", "-m"]:
                name = Path(command[3]).name
                return subprocess.CompletedProcess(
                    command,
                    0,
                    f"path github.com/fixture/{name}\n",
                    "",
                )
            return subprocess.CompletedProcess(command, 0, "", "")

        runner = _FakeRunner(run)
        context = {
            "home": home,
            "available_tools": ["go"],
            "run_command": runner,
            "dry_run": True,
        }
        scanner = _TrackedScandir(entries)
        with patch.object(module, "_section", return_value=_section(go=True)):
            with patch.object(module.os, "scandir", return_value=scanner):
                payload, code, detail = module.collect(context)
        return payload, code, detail, scanner, runner.calls


def _gem_fixture(
    entries: list[_Entry],
) -> tuple[dict[str, Any], int, str, _TrackedScandir, list[list[str]]]:
    module = importlib.import_module("scripts.modules.go_and_langs")
    with tempfile.TemporaryDirectory() as temporary:
        home = Path(temporary) / "fixture-home"
        specs_dir = home / "gemhome" / "specifications"
        specs_dir.mkdir(parents=True)
        for entry in entries:
            entry.path = str(specs_dir / entry.name)

        def run(command: list[str]) -> subprocess.CompletedProcess[str]:
            if command == ["gem", "--norc", "env", "user_gemhome"]:
                return subprocess.CompletedProcess(command, 0, str(specs_dir.parent), "")
            return subprocess.CompletedProcess(command, 0, "", "")

        runner = _FakeRunner(run)
        context = {
            "home": home,
            "available_tools": ["gem"],
            "run_command": runner,
            "dry_run": True,
        }
        scanner = _TrackedScandir(entries)
        with patch.object(module, "_section", return_value=_section(gems=True)):
            with patch.object(module.os, "scandir", return_value=scanner):
                payload, code, detail = module.collect(context)
        return payload, code, detail, scanner, runner.calls


def _go_entries(count: int, *, candidates: tuple[str, ...] = ("fixture-bin-000",)) -> list[_Entry]:
    names = [name for name in candidates]
    names.extend(f"fixture-noise-{index:04d}" for index in range(count - len(names)))
    return [_Entry(name, "", is_file=name in candidates) for name in names]


class BoundedScandirTests(unittest.TestCase):
    def test_go_exact_4096_raw_entries_are_accepted(self) -> None:
        payload, code, _detail, scanner, calls = _go_fixture(_go_entries(_RAW_DIRECTORY_LIMIT))

        self.assertEqual(code, 0)
        self.assertEqual(payload["go_modules"], ["github.com/fixture/fixture-bin-000"])
        self.assertEqual(sum(call[:3] == ["go", "version", "-m"] for call in calls), 1)
        self.assertEqual(scanner.read_count, _RAW_DIRECTORY_LIMIT)
        self.assertTrue(scanner.closed)

    def test_go_exact_4097_raw_entries_are_rejected_as_a_whole_directory(self) -> None:
        # There are exactly 4097 entries: the overflow-detection entry is the
        # last one, so this covers the threshold independently of early-stop.
        payload, code, detail, scanner, calls = _go_fixture(
            _go_entries(_RAW_DIRECTORY_LIMIT + 1)
        )

        self.assertEqual(code, 20, detail)
        self.assertEqual(payload["go_modules"], [])
        self.assertFalse(any(call[:3] == ["go", "version", "-m"] for call in calls))
        self.assertEqual(scanner.read_count, _RAW_DIRECTORY_LIMIT + 1)
        self.assertTrue(scanner.closed)

    def test_go_4097th_entry_omits_whole_directory_and_closes_iterator(self) -> None:
        # Leave another entry after the overflow marker so the test proves
        # the caller stops reading as soon as the 4097th is observed.
        entries = _go_entries(_RAW_DIRECTORY_LIMIT + 2)
        # Put the otherwise-valid binary first: accepting a prefix would leak
        # a partial, order-dependent result for this over-limit directory.
        payload, code, detail, scanner, calls = _go_fixture(entries)

        self.assertEqual(code, 20, detail)
        self.assertEqual(payload["go_modules"], [])
        self.assertFalse(any(call[:3] == ["go", "version", "-m"] for call in calls))
        self.assertEqual(scanner.read_count, _RAW_DIRECTORY_LIMIT + 1)
        self.assertTrue(scanner.closed)

    def test_go_over_limit_result_is_independent_of_entry_order(self) -> None:
        first = _go_entries(_RAW_DIRECTORY_LIMIT + 2)
        last = list(reversed(first))

        first_payload, first_code, _first_detail, first_scan, first_calls = _go_fixture(first)
        last_payload, last_code, _last_detail, last_scan, last_calls = _go_fixture(last)

        self.assertEqual(first_code, 20)
        self.assertEqual(last_code, 20)
        self.assertEqual(first_payload, last_payload)
        self.assertEqual(first_payload["go_modules"], [])
        for scanner, calls in ((first_scan, first_calls), (last_scan, last_calls)):
            self.assertEqual(scanner.read_count, _RAW_DIRECTORY_LIMIT + 1)
            self.assertTrue(scanner.closed)
            self.assertFalse(any(call[:3] == ["go", "version", "-m"] for call in calls))

    def test_gems_exact_4096_raw_entries_are_accepted(self) -> None:
        names = ["fixture-gem-1.0.gemspec"] + [
            f"ignored-{index:04d}.txt" for index in range(_RAW_DIRECTORY_LIMIT - 1)
        ]
        entries = [_Entry(name, "") for name in names]

        payload, code, _detail, scanner, calls = _gem_fixture(entries)

        self.assertEqual(code, 0)
        self.assertEqual(payload["gem_packages"], ["fixture-gem"])
        self.assertEqual(calls, [["gem", "--norc", "env", "user_gemhome"]])
        self.assertEqual(scanner.read_count, _RAW_DIRECTORY_LIMIT)
        self.assertTrue(scanner.closed)

    def test_gems_exact_4097_raw_entries_are_rejected_as_a_whole_directory(self) -> None:
        names = ["fixture-gem-1.0.gemspec"] + [
            f"ignored-{index:04d}.txt" for index in range(_RAW_DIRECTORY_LIMIT)
        ]
        entries = [_Entry(name, "") for name in names]

        payload, code, detail, scanner, calls = _gem_fixture(entries)

        self.assertEqual(code, 20, detail)
        self.assertEqual(payload["gem_packages"], [])
        self.assertEqual(calls, [["gem", "--norc", "env", "user_gemhome"]])
        self.assertEqual(scanner.read_count, _RAW_DIRECTORY_LIMIT + 1)
        self.assertTrue(scanner.closed)

    def test_gems_4097th_entry_omits_whole_directory_and_closes_iterator(self) -> None:
        names = ["fixture-gem-1.0.gemspec"] + [
            f"ignored-{index:04d}.txt" for index in range(_RAW_DIRECTORY_LIMIT + 1)
        ]
        entries = [_Entry(name, "") for name in names]

        payload, code, detail, scanner, calls = _gem_fixture(entries)

        self.assertEqual(code, 20, detail)
        self.assertEqual(payload["gem_packages"], [])
        self.assertEqual(calls, [["gem", "--norc", "env", "user_gemhome"]])
        self.assertEqual(scanner.read_count, _RAW_DIRECTORY_LIMIT + 1)
        self.assertTrue(scanner.closed)

    def test_gems_over_limit_result_is_independent_of_entry_order(self) -> None:
        names = ["fixture-gem-1.0.gemspec"] + [
            f"ignored-{index:04d}.txt" for index in range(_RAW_DIRECTORY_LIMIT + 1)
        ]
        first = [_Entry(name, "") for name in names]
        last = [_Entry(name, "") for name in reversed(names)]

        first_payload, first_code, _first_detail, first_scan, first_calls = _gem_fixture(first)
        last_payload, last_code, _last_detail, last_scan, last_calls = _gem_fixture(last)

        self.assertEqual(first_code, 20)
        self.assertEqual(last_code, 20)
        self.assertEqual(first_payload, last_payload)
        self.assertEqual(first_payload["gem_packages"], [])
        self.assertEqual(first_calls, [["gem", "--norc", "env", "user_gemhome"]])
        self.assertEqual(last_calls, [["gem", "--norc", "env", "user_gemhome"]])
        for scanner in (first_scan, last_scan):
            self.assertEqual(scanner.read_count, _RAW_DIRECTORY_LIMIT + 1)
            self.assertTrue(scanner.closed)

    def test_gems_under_cap_produce_same_payload_for_entry_permutations(self) -> None:
        first = [
            _Entry("gamma-3.0.gemspec", ""),
            _Entry("alpha-1.0.gemspec", ""),
            _Entry("beta-2.0.gemspec", ""),
        ]
        second = list(reversed([_Entry(entry.name, "") for entry in first]))

        first_payload, first_code, _first_detail, first_scan, _first_calls = _gem_fixture(first)
        last_payload, last_code, _last_detail, last_scan, _last_calls = _gem_fixture(second)

        self.assertEqual(first_code, 0)
        self.assertEqual(last_code, 0)
        self.assertEqual(first_payload, last_payload)
        self.assertEqual(first_payload["gem_packages"], ["alpha", "beta", "gamma"])
        self.assertEqual(first_scan.read_count, len(first))
        self.assertEqual(last_scan.read_count, len(second))
        self.assertTrue(first_scan.closed)
        self.assertTrue(last_scan.closed)

    def test_go_under_cap_produces_same_payload_for_entry_permutations(self) -> None:
        names = ("fixture-bin-c", "fixture-bin-a", "fixture-bin-b")
        first = _go_entries(len(names), candidates=names)
        last = list(reversed(_go_entries(len(names), candidates=names)))

        first_payload, first_code, _first_detail, first_scan, first_calls = _go_fixture(first)
        last_payload, last_code, _last_detail, last_scan, last_calls = _go_fixture(last)

        self.assertEqual(first_code, 0)
        self.assertEqual(last_code, 0)
        self.assertEqual(first_payload, last_payload)
        self.assertEqual(
            first_payload["go_modules"],
            [f"github.com/fixture/{name}" for name in sorted(names, key=str.casefold)],
        )
        for scanner, calls in ((first_scan, first_calls), (last_scan, last_calls)):
            self.assertEqual(scanner.read_count, len(names))
            self.assertTrue(scanner.closed)
            binaries = [call[3].rsplit("/", 1)[-1] for call in calls if call[:3] == ["go", "version", "-m"]]
            self.assertEqual(binaries, sorted(names, key=str.casefold))


if __name__ == "__main__":
    unittest.main()
