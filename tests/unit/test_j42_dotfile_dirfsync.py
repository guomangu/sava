from __future__ import annotations

import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scripts.lib import dotfiles_engine  # noqa: E402


_TARGET = ".config/starship.toml"
_OLD_CONTENT = "add_newline = false\n"
_NEW_CONTENT = "add_newline = true\n"
_RAW_ERROR = "private-directory-fsync-fixture-error"


class DotfileDirectoryFsyncTests(unittest.TestCase):
    @staticmethod
    def _home(base: Path) -> Path:
        home = base / "fixture-home"
        home.mkdir(mode=0o700)
        return home

    @staticmethod
    def _entries() -> list[dict[str, object]]:
        return [{"path": _TARGET, "content": _NEW_CONTENT, "mode": 0o600}]

    def _apply(self, home: Path, *, dry_run: bool = False):
        entries = self._entries()
        return dotfiles_engine.apply_files(
            entries,
            home,
            allowlist=[_TARGET],
            dry_run=dry_run,
        )

    @staticmethod
    def _backups(home: Path) -> list[Path]:
        root = home / ".local" / "state" / "sava" / "backups"
        return list(root.rglob("starship.toml")) if root.exists() else []

    @staticmethod
    def _assert_no_staging(test: unittest.TestCase, home: Path) -> None:
        test.assertFalse(any(home.rglob(".sava-*")))

    def _existing_target(self, home: Path) -> Path:
        target = home / _TARGET
        target.parent.mkdir(parents=True)
        target.write_text(_OLD_CONTENT, encoding="utf-8")
        target.chmod(0o644)
        return target

    def test_directory_fsync_failure_after_replace_keeps_applied_result(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            home = self._home(Path(temp_dir))
            target = self._existing_target(home)
            real_replace = os.replace
            real_fsync = os.fsync
            published = False
            injected = False
            fsync_events: list[str] = []

            def trace_replace(src, dst, *args, **kwargs):
                nonlocal published
                result = real_replace(src, dst, *args, **kwargs)
                if dst == target.name:
                    published = True
                return result

            def fail_published_directory_fsync(fd: int) -> None:
                nonlocal injected
                is_directory = stat.S_ISDIR(os.fstat(fd).st_mode)
                fsync_events.append("directory" if is_directory else "file")
                if published and is_directory:
                    injected = True
                    raise OSError(_RAW_ERROR)
                real_fsync(fd)

            with (
                mock.patch.object(dotfiles_engine.os, "replace", side_effect=trace_replace),
                mock.patch.object(dotfiles_engine.os, "fsync", side_effect=fail_published_directory_fsync),
            ):
                results = self._apply(home)

            self.assertTrue(published, "target replace did not run")
            self.assertTrue(injected, "post-replace directory fsync failure was not injected")
            self.assertIn("file", fsync_events)
            self.assertIn("directory", fsync_events)
            self.assertEqual("APPLIED", results[0]["status"])
            self.assertEqual(_NEW_CONTENT, target.read_text(encoding="utf-8"))
            self.assertEqual(0o600, stat.S_IMODE(target.stat().st_mode))
            backups = self._backups(home)
            self.assertEqual(1, len(backups))
            self.assertEqual(_OLD_CONTENT, backups[0].read_text(encoding="utf-8"))
            self._assert_no_staging(self, home)
            self.assertNotIn(_RAW_ERROR, repr(results))
            self.assertNotIn(str(home), repr(results))

    def test_staging_file_fsync_failure_preserves_previous_target(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            home = self._home(Path(temp_dir))
            target = self._existing_target(home)
            real_fsync = os.fsync
            regular_fsyncs = 0
            injected = False
            replace_calls = 0
            real_replace = os.replace

            def fail_second_regular_file_fsync(fd: int) -> None:
                nonlocal regular_fsyncs, injected
                if not stat.S_ISDIR(os.fstat(fd).st_mode):
                    regular_fsyncs += 1
                    # The first regular-file fsync persists the backup. The
                    # next one is the staging file and must happen pre-replace.
                    if regular_fsyncs == 2:
                        injected = True
                        raise OSError(_RAW_ERROR)
                real_fsync(fd)

            def count_replace(*args, **kwargs):
                nonlocal replace_calls
                replace_calls += 1
                return real_replace(*args, **kwargs)

            with (
                mock.patch.object(dotfiles_engine.os, "fsync", side_effect=fail_second_regular_file_fsync),
                mock.patch.object(dotfiles_engine.os, "replace", side_effect=count_replace),
            ):
                results = self._apply(home)

            self.assertTrue(injected, "staging-file fsync failure was not injected")
            self.assertEqual(2, regular_fsyncs)
            self.assertEqual(0, replace_calls)
            self.assertEqual("FAILED", results[0]["status"])
            self.assertEqual("safe_write_failed", results[0]["reason"])
            self.assertEqual(_OLD_CONTENT, target.read_text(encoding="utf-8"))
            self.assertEqual(0o644, stat.S_IMODE(target.stat().st_mode))
            backups = self._backups(home)
            self.assertEqual(1, len(backups))
            self.assertEqual(_OLD_CONTENT, backups[0].read_text(encoding="utf-8"))
            self._assert_no_staging(self, home)
            self.assertNotIn(_RAW_ERROR, repr(results))
            self.assertNotIn(str(home), repr(results))
            self.assertNotIn(_OLD_CONTENT, repr(results))

    def test_dry_run_does_not_create_backup_or_staging_files(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            home = self._home(Path(temp_dir))
            target = self._existing_target(home)

            results = self._apply(home, dry_run=True)

            self.assertEqual("WOULD_REPLACE", results[0]["status"])
            self.assertEqual(_OLD_CONTENT, target.read_text(encoding="utf-8"))
            self.assertEqual(0o644, stat.S_IMODE(target.stat().st_mode))
            self.assertEqual([], self._backups(home))
            self._assert_no_staging(self, home)


if __name__ == "__main__":
    unittest.main()
