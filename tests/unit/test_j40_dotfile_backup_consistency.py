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


_SOURCE_PATH = ".config/starship.toml"
_INDEPENDENT_PATH = ".config/alacritty/alacritty.toml"
_OLD_CONTENT = "add_newline = false\n"
_NEW_CONTENT = "add_newline = true\n"
_REWRITE_CONTENT = "add_newline = true\n"
_SENTINEL = "replacement-sentinel\n"
_RAW_ERROR = "private-backup-fixture-error"


class _ReadMutator:
    """Proxy a source stream and mutate its path after the first short read."""

    def __init__(self, stream, mutate) -> None:
        self._stream = stream
        self._mutate = mutate
        self._called = False

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        return self._stream.__exit__(*exc_info)

    def read(self, size: int = -1):
        result = self._stream.read(min(size, 4096) if size >= 0 else 4096)
        if not self._called:
            self._called = True
            self._mutate()
        return result

    def __getattr__(self, name: str):
        return getattr(self._stream, name)


class DotfileBackupConsistencyTests(unittest.TestCase):
    def _home(self, base: Path) -> Path:
        home = base / "fixture-home"
        home.mkdir(mode=0o700)
        return home

    @staticmethod
    def _backup_files(home: Path, basename: str = "starship.toml") -> list[Path]:
        root = home / ".local" / "state" / "sava" / "backups"
        return list(root.rglob(basename)) if root.exists() else []

    @staticmethod
    def _entries(*, include_independent: bool = False) -> list[dict[str, object]]:
        entries: list[dict[str, object]] = [
            {"path": _SOURCE_PATH, "content": _NEW_CONTENT, "mode": 0o600}
        ]
        if include_independent:
            entries.append(
                {"path": _INDEPENDENT_PATH, "content": "font_size = 12\n", "mode": 0o600}
            )
        return entries

    def _apply(self, home: Path, *, include_independent: bool = False, dry_run: bool = False):
        entries = self._entries(include_independent=include_independent)
        return dotfiles_engine.apply_files(
            entries,
            home,
            allowlist=[entry["path"] for entry in entries],
            dry_run=dry_run,
        )

    @staticmethod
    def _results_by_path(results):
        return {result.get("path"): result for result in results if result.get("path")}

    @staticmethod
    def _assert_private_mode(test: unittest.TestCase, path: Path) -> None:
        mode = stat.S_IMODE(path.stat().st_mode)
        # Creation requests 0600; a stricter process umask may remove bits.
        test.assertEqual(mode & ~0o600, 0)

    def test_stable_source_is_backed_up_exactly_before_replacement(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            home = self._home(Path(temp_dir))
            target = home / _SOURCE_PATH
            target.parent.mkdir(parents=True)
            target.write_text(_OLD_CONTENT, encoding="utf-8")

            results = self._apply(home)

            self.assertEqual("APPLIED", results[0]["status"])
            self.assertEqual(_NEW_CONTENT, target.read_text(encoding="utf-8"))
            backups = self._backup_files(home)
            self.assertEqual(1, len(backups))
            self.assertEqual(_OLD_CONTENT, backups[0].read_text(encoding="utf-8"))
            self._assert_private_mode(self, backups[0])

    def _mutating_copy_reader(self, mutation):
        real_fdopen = os.fdopen
        read_streams = 0
        triggered = False

        def fdopen_hook(fd, *args, **kwargs):
            nonlocal read_streams, triggered
            stream = real_fdopen(fd, *args, **kwargs)
            mode = args[0] if args else kwargs.get("mode", "r")
            if mode != "rb":
                return stream
            read_streams += 1
            # The first rb stream is apply_files' pre-backup comparison. The
            # second is the source descriptor used by the backup copy itself.
            if read_streams == 2:
                def mutate_once():
                    nonlocal triggered
                    if not triggered:
                        mutation()
                        triggered = True

                return _ReadMutator(stream, mutate_once)
            return stream

        return fdopen_hook, lambda: triggered

    def _assert_mutation_failure_continues(self, home: Path, expected_source: str) -> None:
        target = home / _SOURCE_PATH
        independent = home / _INDEPENDENT_PATH
        results = self._results_by_path(self._apply(home, include_independent=True))

        self.assertEqual("FAILED", results[_SOURCE_PATH]["status"])
        self.assertEqual("safe_write_failed", results[_SOURCE_PATH]["reason"])
        self.assertEqual("APPLIED", results[_INDEPENDENT_PATH]["status"])
        self.assertEqual(expected_source, target.read_text(encoding="utf-8"))
        self.assertEqual("font_size = 12\n", independent.read_text(encoding="utf-8"))
        self.assertEqual([], self._backup_files(home))
        self.assertNotIn(_RAW_ERROR, repr(results))
        self.assertNotIn("fixture-home", repr(results))
        self.assertNotIn(_OLD_CONTENT, repr(results))

    def test_truncation_during_backup_copy_never_publishes_partial_target(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            home = self._home(Path(temp_dir))
            target = home / _SOURCE_PATH
            target.parent.mkdir(parents=True)
            initial = ("x = 1\n" * 20_000)
            target.write_text(initial, encoding="utf-8")

            def truncate_source() -> None:
                target.write_text("x = 1\n", encoding="utf-8")

            fdopen_hook, triggered = self._mutating_copy_reader(truncate_source)
            with mock.patch.object(dotfiles_engine.os, "fdopen", side_effect=fdopen_hook):
                self._assert_mutation_failure_continues(home, "x = 1\n")

            self.assertTrue(triggered(), "source truncation did not occur during the copy read")

    def test_same_size_rewrite_during_copy_is_detected_by_signature(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            home = self._home(Path(temp_dir))
            target = home / _SOURCE_PATH
            target.parent.mkdir(parents=True)
            initial = "first = true\n" * 500
            rewritten = "other = true\n" * 500
            self.assertEqual(len(initial), len(rewritten))
            target.write_text(initial, encoding="utf-8")
            before = target.stat()

            def rewrite_same_size() -> None:
                target.write_text(rewritten, encoding="utf-8")
                os.utime(
                    target,
                    ns=(before.st_atime_ns, before.st_mtime_ns + 2_000_000_000),
                )

            fdopen_hook, triggered = self._mutating_copy_reader(rewrite_same_size)
            with mock.patch.object(dotfiles_engine.os, "fdopen", side_effect=fdopen_hook):
                self._assert_mutation_failure_continues(home, rewritten)

            self.assertTrue(triggered(), "same-size rewrite did not occur during the copy read")

    def test_destination_change_after_backup_is_detected_before_replace(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            home = self._home(Path(temp_dir))
            target = home / _SOURCE_PATH
            target.parent.mkdir(parents=True)
            target.write_text(_OLD_CONTENT, encoding="utf-8")
            real_copy = dotfiles_engine._copy_existing_to_backup_at
            original_stat = target.stat()
            mutated = False

            def copy_then_modify_target(*args, **kwargs):
                nonlocal mutated
                signature = real_copy(*args, **kwargs)
                target.write_text(_REWRITE_CONTENT, encoding="utf-8")
                os.utime(
                    target,
                    ns=(original_stat.st_atime_ns, original_stat.st_mtime_ns + 2_000_000_000),
                )
                mutated = True
                return signature

            with mock.patch.object(
                dotfiles_engine,
                "_copy_existing_to_backup_at",
                side_effect=copy_then_modify_target,
            ):
                results = self._results_by_path(self._apply(home))

            self.assertTrue(mutated)
            self.assertEqual("FAILED", results[_SOURCE_PATH]["status"])
            self.assertEqual("safe_write_failed", results[_SOURCE_PATH]["reason"])
            self.assertEqual(_REWRITE_CONTENT, target.read_text(encoding="utf-8"))
            backups = self._backup_files(home)
            self.assertEqual(1, len(backups))
            self.assertEqual(_OLD_CONTENT, backups[0].read_text(encoding="utf-8"))
            self.assertNotIn(_RAW_ERROR, repr(results))
            self.assertNotIn(str(home), repr(results))

    def test_destination_inode_replacement_after_backup_is_detected(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            home = self._home(Path(temp_dir))
            target = home / _SOURCE_PATH
            target.parent.mkdir(parents=True)
            target.write_text(_OLD_CONTENT, encoding="utf-8")
            detached = target.with_name(target.name + ".detached")
            real_copy = dotfiles_engine._copy_existing_to_backup_at
            replaced = False

            def copy_then_replace_target(*args, **kwargs):
                nonlocal replaced
                signature = real_copy(*args, **kwargs)
                os.replace(target, detached)
                target.write_text(_SENTINEL, encoding="utf-8")
                replaced = True
                return signature

            with mock.patch.object(
                dotfiles_engine,
                "_copy_existing_to_backup_at",
                side_effect=copy_then_replace_target,
            ):
                results = self._results_by_path(self._apply(home))

            self.assertTrue(replaced)
            self.assertEqual("FAILED", results[_SOURCE_PATH]["status"])
            self.assertEqual("safe_write_failed", results[_SOURCE_PATH]["reason"])
            self.assertEqual(_SENTINEL, target.read_text(encoding="utf-8"))
            self.assertEqual(_OLD_CONTENT, detached.read_text(encoding="utf-8"))
            backups = self._backup_files(home)
            self.assertEqual(1, len(backups))
            self.assertEqual(_OLD_CONTENT, backups[0].read_text(encoding="utf-8"))
            self.assertNotIn(_RAW_ERROR, repr(results))
            self.assertNotIn(str(home), repr(results))

    def test_cleanup_never_unlinks_a_backup_name_replaced_by_another_inode(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            home = self._home(Path(temp_dir))
            target = home / _SOURCE_PATH
            target.parent.mkdir(parents=True)
            target.write_text(_OLD_CONTENT, encoding="utf-8")
            real_open = os.open
            real_fsync = os.fsync
            backup_fds: set[int] = set()
            replaced = False

            def open_hook(path, flags, mode=0o777, *, dir_fd=None):
                fd = real_open(path, flags, mode, dir_fd=dir_fd) if dir_fd is not None else real_open(path, flags, mode)
                if path == target.name and flags & os.O_CREAT and flags & os.O_EXCL:
                    backup_fds.add(fd)
                return fd

            def fsync_hook(fd: int) -> None:
                nonlocal replaced
                if fd in backup_fds and not replaced:
                    candidates = self._backup_files(home)
                    self.assertEqual(1, len(candidates))
                    backup_path = candidates[0]
                    detached = backup_path.with_name(backup_path.name + ".detached")
                    os.rename(backup_path, detached)
                    backup_path.write_text(_SENTINEL, encoding="utf-8")
                    replaced = True
                    raise OSError(_RAW_ERROR)
                real_fsync(fd)

            supported_dir_fd = set(os.supports_dir_fd)
            with mock.patch.object(dotfiles_engine.os, "open", side_effect=open_hook) as open_mock:
                supported_dir_fd.add(open_mock)
                with mock.patch.object(dotfiles_engine.os, "supports_dir_fd", supported_dir_fd):
                    with mock.patch.object(dotfiles_engine.os, "fsync", side_effect=fsync_hook):
                        results = self._results_by_path(self._apply(home, include_independent=True))

            self.assertTrue(replaced)
            self.assertEqual("FAILED", results[_SOURCE_PATH]["status"])
            self.assertEqual("APPLIED", results[_INDEPENDENT_PATH]["status"])
            self.assertEqual(_OLD_CONTENT, target.read_text(encoding="utf-8"))
            preserved = self._backup_files(home)
            self.assertEqual(1, len(preserved))
            self.assertEqual(_SENTINEL, preserved[0].read_text(encoding="utf-8"))
            self.assertNotIn(_RAW_ERROR, repr(results))
            self.assertNotIn(str(home), repr(results))

    def test_backup_fstat_failure_is_closed_and_does_not_unlink_unknown_inode(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            home = self._home(Path(temp_dir))
            target = home / _SOURCE_PATH
            target.parent.mkdir(parents=True)
            target.write_text(_OLD_CONTENT, encoding="utf-8")
            real_open = os.open
            real_fstat = os.fstat
            backup_fds: set[int] = set()

            def open_hook(path, flags, mode=0o777, *, dir_fd=None):
                fd = real_open(path, flags, mode, dir_fd=dir_fd) if dir_fd is not None else real_open(path, flags, mode)
                if path == target.name and flags & os.O_CREAT and flags & os.O_EXCL:
                    backup_fds.add(fd)
                return fd

            def fstat_hook(fd: int):
                if fd in backup_fds:
                    raise OSError(_RAW_ERROR)
                return real_fstat(fd)

            supported_dir_fd = set(os.supports_dir_fd)
            with mock.patch.object(dotfiles_engine.os, "open", side_effect=open_hook) as open_mock:
                supported_dir_fd.add(open_mock)
                with mock.patch.object(dotfiles_engine.os, "supports_dir_fd", supported_dir_fd):
                    with mock.patch.object(dotfiles_engine.os, "fstat", side_effect=fstat_hook):
                        results = self._results_by_path(self._apply(home, include_independent=True))

            self.assertEqual("FAILED", results[_SOURCE_PATH]["status"])
            self.assertEqual("APPLIED", results[_INDEPENDENT_PATH]["status"])
            self.assertEqual(_OLD_CONTENT, target.read_text(encoding="utf-8"))
            self.assertEqual("font_size = 12\n", (home / _INDEPENDENT_PATH).read_text(encoding="utf-8"))
            backups = self._backup_files(home)
            self.assertLessEqual(len(backups), 1)
            if backups:
                self.assertEqual(0, backups[0].stat().st_size)
                self._assert_private_mode(self, backups[0])
            self.assertNotIn(_RAW_ERROR, repr(results))
            self.assertNotIn(str(home), repr(results))

    def test_dry_run_creates_no_backup_or_destination(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            home = self._home(Path(temp_dir))
            target = home / _SOURCE_PATH
            target.parent.mkdir(parents=True)
            target.write_text(_OLD_CONTENT, encoding="utf-8")

            results = self._results_by_path(
                self._apply(home, include_independent=True, dry_run=True)
            )

            self.assertEqual("WOULD_REPLACE", results[_SOURCE_PATH]["status"])
            self.assertEqual("WOULD_CREATE", results[_INDEPENDENT_PATH]["status"])
            self.assertEqual(_OLD_CONTENT, target.read_text(encoding="utf-8"))
            self.assertEqual([], self._backup_files(home))
            self.assertFalse((home / _INDEPENDENT_PATH).exists())
            self.assertFalse((home / ".local" / "state" / "sava" / "backups").exists())
            self.assertEqual([], list(home.rglob(".sava-*")))


if __name__ == "__main__":
    unittest.main()
