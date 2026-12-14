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
_INDEPENDENT = ".config/zed/settings.json"
_SAME_CONTENT = "add_newline = true\n"
_OLD_CONTENT = "add_newline = false\n"
_ERROR_MARKER = "private-mode-fixture-error"


class DotfileModeConvergenceTests(unittest.TestCase):
    @staticmethod
    def _home(base: Path) -> Path:
        home = base / "fixture-home"
        home.mkdir(mode=0o700)
        return home

    @staticmethod
    def _entries(*, mode: int = 0o600, content: str = _SAME_CONTENT, include_independent: bool = False):
        entries: list[dict[str, object]] = [{"path": _TARGET, "content": content, "mode": mode}]
        if include_independent:
            entries.append(
                {
                    "path": _INDEPENDENT,
                    "content": "{}\n",
                    "mode": 0o600,
                }
            )
        return entries

    def _apply(
        self,
        home: Path,
        *,
        mode: int = 0o600,
        content: str = _SAME_CONTENT,
        include_independent: bool = False,
        dry_run: bool = False,
    ):
        entries = self._entries(
            mode=mode,
            content=content,
            include_independent=include_independent,
        )
        return dotfiles_engine.apply_files(
            entries,
            home,
            allowlist=[entry["path"] for entry in entries],
            dry_run=dry_run,
        )

    @staticmethod
    def _backups(home: Path, basename: str = "starship.toml") -> list[Path]:
        root = home / ".local" / "state" / "sava" / "backups"
        return list(root.rglob(basename)) if root.exists() else []

    @staticmethod
    def _assert_effective_mode(test: unittest.TestCase, path: Path, expected: int) -> None:
        test.assertEqual(expected, stat.S_IMODE(path.stat().st_mode))

    @staticmethod
    def _assert_private_backup_mode(test: unittest.TestCase, path: Path) -> None:
        mode = stat.S_IMODE(path.stat().st_mode)
        # A stricter umask may remove requested bits, but must never add any.
        test.assertEqual(mode & ~0o600, 0)

    def test_file_signature_includes_permission_mode(self) -> None:
        fields = (12, 34, 1, 1000, 1000, 90, 1.0, 2.0, 3.0)
        mode_0600 = os.stat_result((stat.S_IFREG | 0o600, *fields))
        mode_0644 = os.stat_result((stat.S_IFREG | 0o644, *fields))

        self.assertEqual(mode_0600.st_dev, mode_0644.st_dev)
        self.assertEqual(mode_0600.st_ino, mode_0644.st_ino)
        self.assertEqual(mode_0600.st_size, mode_0644.st_size)
        self.assertEqual(mode_0600.st_mtime_ns, mode_0644.st_mtime_ns)
        self.assertEqual(mode_0600.st_ctime_ns, mode_0644.st_ctime_ns)
        self.assertNotEqual(
            dotfiles_engine._file_signature(mode_0600),
            dotfiles_engine._file_signature(mode_0644),
        )

    def test_equal_bytes_with_0644_converges_to_0600_then_stays_unchanged(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            home = self._home(Path(temp_dir))
            target = home / _TARGET
            target.parent.mkdir(parents=True)
            target.write_text(_SAME_CONTENT, encoding="utf-8")
            target.chmod(0o644)

            first = self._apply(home, mode=0o600)

            self.assertEqual("APPLIED", first[0]["status"])
            self.assertEqual(_SAME_CONTENT, target.read_text(encoding="utf-8"))
            self._assert_effective_mode(self, target, 0o600)
            backups = self._backups(home)
            self.assertEqual(1, len(backups))
            self.assertEqual(_SAME_CONTENT, backups[0].read_text(encoding="utf-8"))
            self._assert_private_backup_mode(self, backups[0])

            second = self._apply(home, mode=0o600)

            self.assertEqual("UNCHANGED", second[0]["status"])
            self.assertEqual([backups[0]], self._backups(home))

    def test_equal_bytes_with_setuid_bit_converges_to_safe_mode_then_stays_unchanged(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            home = self._home(Path(temp_dir))
            target = home / _TARGET
            target.parent.mkdir(parents=True)
            target.write_text(_SAME_CONTENT, encoding="utf-8")
            target.chmod(0o4600)

            if not (target.stat().st_mode & stat.S_ISUID):
                self.skipTest("fixture filesystem does not preserve the set-user-ID bit")

            real_replace = os.replace
            backups_at_replace: list[list[Path]] = []

            def observe_replace(source, destination, **kwargs):
                backups_at_replace.append(self._backups(home))
                return real_replace(source, destination, **kwargs)

            with mock.patch.object(dotfiles_engine.os, "replace", side_effect=observe_replace):
                first = self._apply(home, mode=0o600)

            self.assertEqual("APPLIED", first[0]["status"])
            self.assertEqual(_SAME_CONTENT, target.read_text(encoding="utf-8"))
            self._assert_effective_mode(self, target, 0o600)
            backups = self._backups(home)
            self.assertEqual(1, len(backups))
            self.assertEqual([backups], backups_at_replace)
            self.assertEqual(_SAME_CONTENT, backups[0].read_text(encoding="utf-8"))
            self._assert_private_backup_mode(self, backups[0])

            second = self._apply(home, mode=0o600)

            self.assertEqual("UNCHANGED", second[0]["status"])
            self.assertEqual([backups[0]], self._backups(home))

    def test_equal_bytes_with_0600_converges_to_declared_0644(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            home = self._home(Path(temp_dir))
            target = home / _TARGET
            target.parent.mkdir(parents=True)
            target.write_text(_SAME_CONTENT, encoding="utf-8")
            target.chmod(0o600)

            results = self._apply(home, mode=0o644)

            self.assertEqual("APPLIED", results[0]["status"])
            self.assertEqual(_SAME_CONTENT, target.read_text(encoding="utf-8"))
            self._assert_effective_mode(self, target, 0o644)
            backups = self._backups(home)
            self.assertEqual(1, len(backups))
            self.assertEqual(_SAME_CONTENT, backups[0].read_text(encoding="utf-8"))
            self._assert_private_backup_mode(self, backups[0])

    def test_different_content_keeps_backup_before_replacement(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            home = self._home(Path(temp_dir))
            target = home / _TARGET
            target.parent.mkdir(parents=True)
            target.write_text(_OLD_CONTENT, encoding="utf-8")
            target.chmod(0o644)

            results = self._apply(home, mode=0o600, content=_SAME_CONTENT)

            self.assertEqual("APPLIED", results[0]["status"])
            self.assertEqual(_SAME_CONTENT, target.read_text(encoding="utf-8"))
            self._assert_effective_mode(self, target, 0o600)
            backups = self._backups(home)
            self.assertEqual(1, len(backups))
            self.assertEqual(_OLD_CONTENT, backups[0].read_text(encoding="utf-8"))

    def test_staging_fchmod_failure_preserves_target_and_continues(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            home = self._home(Path(temp_dir))
            target = home / _TARGET
            target.parent.mkdir(parents=True)
            target.write_text(_OLD_CONTENT, encoding="utf-8")
            target.chmod(0o644)
            real_fchmod = os.fchmod
            calls = 0

            def fail_first_fchmod(fd: int, mode: int) -> None:
                nonlocal calls
                calls += 1
                if calls == 1:
                    raise OSError(_ERROR_MARKER)
                real_fchmod(fd, mode)

            with mock.patch.object(dotfiles_engine.os, "fchmod", side_effect=fail_first_fchmod):
                results = self._apply(home, include_independent=True)

            self.assertEqual(2, calls)
            by_path = {item.get("path"): item for item in results if item.get("path")}
            self.assertEqual("FAILED", by_path[_TARGET]["status"])
            self.assertEqual("safe_write_failed", by_path[_TARGET]["reason"])
            self.assertEqual("APPLIED", by_path[_INDEPENDENT]["status"])
            self.assertEqual(_OLD_CONTENT, target.read_text(encoding="utf-8"))
            self._assert_effective_mode(self, target, 0o644)
            backups = self._backups(home)
            self.assertEqual(1, len(backups))
            self.assertEqual(_OLD_CONTENT, backups[0].read_text(encoding="utf-8"))
            self.assertEqual("{}\n", (home / _INDEPENDENT).read_text(encoding="utf-8"))
            self.assertFalse(any(home.rglob(".sava-*")))
            self.assertNotIn(_ERROR_MARKER, repr(results))
            self.assertNotIn(str(home), repr(results))
            self.assertNotIn(_OLD_CONTENT, repr(results))

    def test_symlink_target_is_refused_without_touching_sentinel(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            base = Path(temp_dir)
            home = self._home(base)
            target = home / _TARGET
            target.parent.mkdir(parents=True)
            sentinel = base / "external-sentinel.toml"
            sentinel.write_text(_SAME_CONTENT, encoding="utf-8")
            sentinel.chmod(0o644)
            target.symlink_to(sentinel)

            with self.assertRaises(dotfiles_engine.DotfileEngineError) as error:
                self._apply(home, mode=0o600)

            self.assertNotIn(str(sentinel), str(error.exception))
            self.assertNotIn(_SAME_CONTENT, str(error.exception))
            self.assertNotIn(str(home), str(error.exception))
            self.assertEqual(_SAME_CONTENT, sentinel.read_text(encoding="utf-8"))
            self._assert_effective_mode(self, sentinel, 0o644)
            self.assertEqual([], self._backups(home))

    def test_dry_run_does_not_converge_modes_or_create_backups_or_staging(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            home = self._home(Path(temp_dir))
            target = home / _TARGET
            target.parent.mkdir(parents=True)
            target.write_text(_SAME_CONTENT, encoding="utf-8")
            target.chmod(0o644)

            results = self._apply(home, mode=0o600, dry_run=True)

            self.assertEqual("WOULD_REPLACE", results[0]["status"])
            self.assertEqual(_SAME_CONTENT, target.read_text(encoding="utf-8"))
            self._assert_effective_mode(self, target, 0o644)
            self.assertEqual([], self._backups(home))
            self.assertFalse(any(home.rglob(".sava-*")))


if __name__ == "__main__":
    unittest.main()
