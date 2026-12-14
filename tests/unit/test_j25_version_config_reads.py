from __future__ import annotations

import importlib
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch


PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

MAX_CONFIG_BYTES = 1024 * 1024
MARKER = "PRIVATE_J25_CONFIG_SENTINEL"


class FakeRunner:
    def __init__(self) -> None:
        self.calls: list[list[str]] = []

    def __call__(self, argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        command = list(argv)
        self.calls.append(command)
        output = "{}" if command[:3] == ["mise", "ls", "--installed"] else ""
        return subprocess.CompletedProcess(command, 0, output, "")


def _module() -> Any:
    return importlib.import_module("scripts.modules.go_and_langs")


def _context(home: Path, runner: FakeRunner | None = None) -> dict[str, Any]:
    return {
        "home": home,
        "available_tools": ["asdf", "mise"],
        "run_command": runner or FakeRunner(),
        "dry_run": True,
    }


def _collect(home: Path) -> tuple[dict[str, Any], int, str]:
    return _module().collect(_context(home))


def _padded(data: bytes, size: int) -> bytes:
    if len(data) > size:
        raise ValueError("fixture content exceeds requested size")
    return data + b"#" * (size - len(data))


class VersionConfigNoFollowTests(unittest.TestCase):
    def assert_partial_without_leaks(self, home: Path, sentinel: str = MARKER) -> dict[str, Any]:
        payload, code, detail = _collect(home)
        self.assertEqual(code, 20, detail)
        rendered = repr(payload) + detail
        self.assertNotIn(str(home), rendered)
        self.assertNotIn(sentinel, rendered)
        return payload

    def test_valid_files_keep_j24_names_and_ordered_version_fields(self) -> None:
        module = _module()
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir) / "fixture-home"
            home.mkdir()
            (home / ".tool-versions").write_text(
                "nodejs 20.12.0 18.20.2 # preserved order\n",
                encoding="utf-8",
            )
            mise_path = home / ".config" / "mise" / "config.toml"
            mise_path.parent.mkdir(parents=True)
            mise_path.write_text(
                "[tools]\npython = ['3.13.1', '3.12.8']\n",
                encoding="utf-8",
            )

            payload, code, detail = module.collect(_context(home))

        self.assertEqual(code, 0, detail)
        self.assertEqual(payload["asdf_config_tools"], ["nodejs"])
        self.assertEqual(payload["asdf_config_versions"], {"nodejs": ["20.12.0", "18.20.2"]})
        self.assertEqual(payload["mise_config_tools"], ["python"])
        self.assertEqual(payload["mise_config_versions"], {"python": ["3.13.1", "3.12.8"]})

    def test_absent_optional_files_do_not_make_collection_partial(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir) / "fixture-home"
            home.mkdir()
            payload, code, detail = _collect(home)

        self.assertEqual(code, 0, detail)
        self.assertEqual(payload["asdf_config_tools"], [])
        self.assertEqual(payload["asdf_config_versions"], {})
        self.assertEqual(payload["mise_config_tools"], [])
        self.assertEqual(payload["mise_config_versions"], {})

    @unittest.skipUnless(hasattr(os, "symlink"), "requires symlink support")
    def test_symlinked_parent_components_are_rejected(self) -> None:
        module = _module()
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)

            external_home = root / "external-home"
            external_home.mkdir()
            (external_home / ".tool-versions").write_text(
                f"nodejs 20.12.0 # {MARKER}\n", encoding="utf-8"
            )
            linked_home = root / "home-link"
            try:
                linked_home.symlink_to(external_home, target_is_directory=True)
            except (OSError, NotImplementedError):
                self.skipTest("directory symlinks are unavailable")
            self.assert_partial_without_leaks(linked_home)

            home = root / "mise-config-home"
            home.mkdir()
            external_config = root / "external-config"
            (external_config / "mise").mkdir(parents=True)
            (external_config / "mise" / "config.toml").write_text(
                f"[tools]\npython = '3.13.1' # {MARKER}\n", encoding="utf-8"
            )
            config_link = home / ".config"
            try:
                config_link.symlink_to(external_config, target_is_directory=True)
            except (OSError, NotImplementedError):
                self.skipTest("directory symlinks are unavailable")
            with self.subTest(parent=".config"):
                self.assert_partial_without_leaks(home)

            config_link.unlink()
            config_link.mkdir()
            mise_target = root / "external-mise"
            mise_target.mkdir()
            (mise_target / "config.toml").write_text(
                f"[tools]\npython = '3.13.1' # {MARKER}\n", encoding="utf-8"
            )
            mise_link = config_link / "mise"
            try:
                mise_link.symlink_to(mise_target, target_is_directory=True)
            except (OSError, NotImplementedError):
                self.skipTest("directory symlinks are unavailable")
            with self.subTest(parent="mise"):
                self.assert_partial_without_leaks(home)

    @unittest.skipUnless(hasattr(os, "symlink"), "requires symlink support")
    def test_final_and_dangling_symlinks_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            home = root / "fixture-home"
            home.mkdir()
            (root / "real-tool-versions").write_text(
                f"nodejs 20.12.0 # {MARKER}\n", encoding="utf-8"
            )
            try:
                (home / ".tool-versions").symlink_to(root / "real-tool-versions")
                self.assert_partial_without_leaks(home)

                (home / ".tool-versions").unlink()
                (home / ".tool-versions").symlink_to(root / "missing-tool-versions")
            except (OSError, NotImplementedError):
                self.skipTest("file symlinks are unavailable")
            with self.subTest(path=".tool-versions dangling"):
                self.assert_partial_without_leaks(home)
            (home / ".tool-versions").unlink()

            mise_dir = home / ".config" / "mise"
            mise_dir.mkdir(parents=True)
            (root / "real-mise-config.toml").write_text(
                f"[tools]\npython = '3.13.1' # {MARKER}\n", encoding="utf-8"
            )
            config = mise_dir / "config.toml"
            try:
                config.symlink_to(root / "real-mise-config.toml")
            except (OSError, NotImplementedError):
                self.skipTest("file symlinks are unavailable")
            with self.subTest(path="mise config final"):
                self.assert_partial_without_leaks(home)
            config.unlink()
            config.symlink_to(root / "missing-mise-config.toml")
            with self.subTest(path="mise config dangling"):
                self.assert_partial_without_leaks(home)

    @unittest.skipUnless(hasattr(os, "mkfifo") and hasattr(os, "O_NONBLOCK"), "requires POSIX FIFO")
    def test_fifo_files_are_rejected_without_blocking(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            cases = (
                (root / "asdf-home", ".tool-versions"),
                (root / "mise-home", ".config/mise/config.toml"),
            )
            for home, relative in cases:
                with self.subTest(path=relative):
                    file_path = home / relative
                    file_path.parent.mkdir(parents=True)
                    os.mkfifo(file_path)
                    result: list[tuple[dict[str, Any], int, str]] = []
                    finished = threading.Event()

                    def collect() -> None:
                        try:
                            result.append(_collect(home))
                        finally:
                            finished.set()

                    reader = threading.Thread(target=collect, daemon=True)
                    reader.start()
                    reader.join(timeout=1.0)
                    if reader.is_alive():
                        # Unblock an unsafe blocking open so no test thread leaks.
                        try:
                            descriptor = os.open(file_path, os.O_WRONLY | os.O_NONBLOCK)
                        except OSError:
                            pass
                        else:
                            os.close(descriptor)
                        reader.join(timeout=1.0)

                    self.assertTrue(finished.is_set(), "version config reader blocked on FIFO")
                    self.assertEqual(len(result), 1)
                    payload, code, detail = result[0]
                    self.assertEqual(code, 20, detail)
                    self.assertNotIn(str(home), repr(payload) + detail)

    def test_directory_paths_are_rejected_as_non_regular_files(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir) / "fixture-home"
            home.mkdir()
            (home / ".tool-versions").mkdir()
            payload = self.assert_partial_without_leaks(home)
            self.assertEqual(payload["asdf_config_versions"], {})

            (home / ".tool-versions").rmdir()
            (home / ".config" / "mise").mkdir(parents=True)
            (home / ".config" / "mise" / "config.toml").mkdir()
            payload = self.assert_partial_without_leaks(home)
            self.assertEqual(payload["mise_config_versions"], {})

    def test_invalid_utf8_is_rejected_without_echoing_file_content(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir) / "fixture-home"
            home.mkdir()
            tool_versions = home / ".tool-versions"
            tool_versions.write_bytes(b"nodejs 20.12.0\n#" + MARKER.encode() + b"\xff\n")
            payload = self.assert_partial_without_leaks(home)
            self.assertEqual(payload["asdf_config_versions"], {})

            tool_versions.unlink()
            config = home / ".config" / "mise" / "config.toml"
            config.parent.mkdir(parents=True)
            config.write_bytes(b"[tools]\npython = '3.13.1'\n#" + MARKER.encode() + b"\xff\n")
            payload = self.assert_partial_without_leaks(home)
            self.assertEqual(payload["mise_config_versions"], {})

    def test_exact_byte_limit_and_one_byte_over_are_handled_for_both_formats(self) -> None:
        cases = (
            (".tool-versions", b"nodejs 20.12.0\n", "asdf_config_versions", {"nodejs": ["20.12.0"]}),
            (
                ".config/mise/config.toml",
                b"[tools]\npython = '3.13.1'\n",
                "mise_config_versions",
                {"python": ["3.13.1"]},
            ),
        )
        for relative, base, versions_field, expected in cases:
            with self.subTest(path=relative), tempfile.TemporaryDirectory() as temp_dir:
                home = Path(temp_dir) / "fixture-home"
                path = home / relative
                path.parent.mkdir(parents=True)
                path.write_bytes(_padded(base, MAX_CONFIG_BYTES))
                payload, code, detail = _collect(home)
                self.assertEqual(code, 0, detail)
                self.assertEqual(payload[versions_field], expected)

                path.write_bytes(_padded(base, MAX_CONFIG_BYTES + 1))
                payload, code, detail = _collect(home)
                self.assertEqual(code, 20, detail)
                self.assertEqual(payload[versions_field], {})
                self.assertNotIn(str(home), repr(payload) + detail)
                self.assertNotIn(MARKER, repr(payload) + detail)

    def test_required_no_follow_flags_missing_fails_closed(self) -> None:
        json_safety = importlib.import_module("scripts.lib.json_safety")
        module = _module()
        required_flags = ("O_NOFOLLOW", "O_DIRECTORY", "O_NONBLOCK")
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir) / "fixture-home"
            config = home / ".config" / "mise" / "config.toml"
            config.parent.mkdir(parents=True)
            config.write_text("[tools]\npython = '3.13.1'\n", encoding="utf-8")
            for flag in required_flags:
                safe_os = SimpleNamespace(
                    O_NOFOLLOW=getattr(os, "O_NOFOLLOW", 0),
                    O_DIRECTORY=getattr(os, "O_DIRECTORY", 0),
                    O_NONBLOCK=getattr(os, "O_NONBLOCK", 0),
                    supports_dir_fd=set(),
                    open=os.open,
                )
                setattr(safe_os, flag, 0)
                with (
                    self.subTest(flag=flag),
                    patch.object(json_safety, "os", safe_os),
                ):
                    payload, code, detail = module.collect(_context(home))
                    self.assertEqual(code, 20, detail)
                    self.assertNotIn(str(home), repr(payload) + detail)
                    self.assertEqual(payload["mise_config_versions"], {})

    def test_dir_fd_support_missing_fails_closed_without_fallback(self) -> None:
        json_safety = importlib.import_module("scripts.lib.json_safety")
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir) / "fixture-home"
            config = home / ".config" / "mise" / "config.toml"
            config.parent.mkdir(parents=True)
            config.write_text("[tools]\npython = '3.13.1'\n", encoding="utf-8")
            safe_os = SimpleNamespace(
                O_NOFOLLOW=getattr(os, "O_NOFOLLOW", 0),
                O_DIRECTORY=getattr(os, "O_DIRECTORY", 0),
                O_NONBLOCK=getattr(os, "O_NONBLOCK", 0),
                supports_dir_fd=set(),
                open=os.open,
            )
            with patch.object(json_safety, "os", safe_os):
                payload = self.assert_partial_without_leaks(home)

        self.assertEqual(payload["mise_config_versions"], {})

    def test_reader_missing_path_compatibility_is_opt_in(self) -> None:
        json_safety = importlib.import_module("scripts.lib.json_safety")
        with tempfile.TemporaryDirectory() as temp_dir:
            absent = Path(temp_dir) / "missing" / "config.toml"
            with self.assertRaises(json_safety.JsonSafetyError) as generic_error:
                json_safety.read_bounded_regular_file(absent, distinguish_missing=False)
            self.assertNotIn(str(absent), str(generic_error.exception))

            with self.assertRaises(FileNotFoundError):
                json_safety.read_bounded_regular_file(absent, distinguish_missing=True)


if __name__ == "__main__":
    unittest.main()
