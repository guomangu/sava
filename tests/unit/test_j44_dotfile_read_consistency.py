from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scripts.lib import dotfiles_engine  # noqa: E402


_TARGET = ".config/starship.toml"
_SECOND_TARGET = ".config/alacritty/alacritty.toml"
_ORIGINAL = 'color = "blue"\n'
_SAME_SIZE_REWRITE = 'color = "gold"\n'
_TRUNCATED = "short\n"
_SECOND_CONTENT = 'window.opacity = 0.9\n'
_RENAMED_CONTENT = 'color = "green"\n'
_RAW_FAILURE = "private-read-consistency-44-sentinel"


class DotfileReadConsistencyTests(unittest.TestCase):
    @staticmethod
    def _target(home: Path, relative: str, content: str, mode: int = 0o600) -> Path:
        path = home / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        path.chmod(mode)
        return path

    @staticmethod
    def _collect(home: Path, paths: list[str] | None = None):
        skips: list[tuple[str, str]] = []
        entries = dotfiles_engine.collect_allowed_files(
            home,
            allowlist=paths or [_TARGET],
            on_skip=lambda path, reason: skips.append((path, reason)),
        )
        return entries, skips

    @staticmethod
    def _assert_generic_skip(
        test: unittest.TestCase,
        home: Path,
        skips: list[tuple[str, str]],
        secrets: tuple[str, ...],
    ) -> None:
        test.assertEqual([(_TARGET, "unreadable_or_oversized")], skips)
        rendered = repr(skips)
        test.assertNotIn(str(home), rendered)
        for secret in secrets:
            test.assertNotIn(secret, rendered)

    def _track_fstat_for_inode(self, path: Path):
        identity = path.stat()
        expected = (identity.st_dev, identity.st_ino)
        real_fstat = os.fstat
        observed: list[tuple[int, tuple[int, int, int, int, int, int]]] = []

        def record(fd: int):
            metadata = real_fstat(fd)
            if (metadata.st_dev, metadata.st_ino) == expected:
                observed.append((fd, dotfiles_engine._file_signature(metadata)))
            return metadata

        return record, observed, expected

    def test_same_size_in_place_change_is_omitted_and_other_files_continue(self) -> None:
        self.assertEqual(len(_ORIGINAL), len(_SAME_SIZE_REWRITE))
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir) / "fixture-home"
            target = self._target(home, _TARGET, _ORIGINAL)
            second = self._target(home, _SECOND_TARGET, _SECOND_CONTENT, 0o644)
            fstat_hook, observed, identity = self._track_fstat_for_inode(target)
            real_fdopen = os.fdopen
            real_fstat = os.fstat
            changed = False

            def rewrite_same_inode(fd: int, mode: str, *args, **kwargs):
                nonlocal changed
                metadata = real_fstat(fd)
                stream = real_fdopen(fd, mode, *args, **kwargs)
                if (metadata.st_dev, metadata.st_ino) == identity and not changed:
                    before = target.stat()
                    target.write_text(_SAME_SIZE_REWRITE, encoding="utf-8")
                    os.utime(
                        target,
                        ns=(before.st_atime_ns, before.st_mtime_ns + 2_000_000_000),
                    )
                    changed = True
                return stream

            with (
                mock.patch.object(dotfiles_engine.os, "fstat", side_effect=fstat_hook),
                mock.patch.object(dotfiles_engine.os, "fdopen", side_effect=rewrite_same_inode),
            ):
                entries, skips = self._collect(home, [_TARGET, _SECOND_TARGET])

            self.assertTrue(changed, "fixture did not rewrite the open source inode")
            self.assertGreaterEqual(len(observed), 2, "source fd was not checked before and after read")
            self.assertEqual(1, len({fd for fd, _signature in observed}))
            self.assertNotEqual(observed[0][1], observed[-1][1])
            self.assertEqual([_SECOND_TARGET], [entry["path"] for entry in entries])
            self.assertEqual(_SECOND_CONTENT, entries[0]["content"])
            self.assertEqual(0o644, entries[0]["mode"])
            self._assert_generic_skip(
                self,
                home,
                skips,
                (_ORIGINAL, _SAME_SIZE_REWRITE, _RAW_FAILURE),
            )
            self.assertNotIn(_ORIGINAL, repr(entries))
            self.assertNotIn(_SAME_SIZE_REWRITE, repr(entries))
            self.assertNotIn(str(second), repr(skips))

    def test_truncation_during_read_is_omitted_without_partial_content(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir) / "fixture-home"
            target = self._target(home, _TARGET, _ORIGINAL)
            fstat_hook, observed, identity = self._track_fstat_for_inode(target)
            real_fdopen = os.fdopen
            real_fstat = os.fstat
            truncated = False

            def truncate_open_inode(fd: int, mode: str, *args, **kwargs):
                nonlocal truncated
                metadata = real_fstat(fd)
                stream = real_fdopen(fd, mode, *args, **kwargs)
                if (metadata.st_dev, metadata.st_ino) == identity and not truncated:
                    target.write_text(_TRUNCATED, encoding="utf-8")
                    truncated = True
                return stream

            with (
                mock.patch.object(dotfiles_engine.os, "fstat", side_effect=fstat_hook),
                mock.patch.object(dotfiles_engine.os, "fdopen", side_effect=truncate_open_inode),
            ):
                entries, skips = self._collect(home)

            self.assertTrue(truncated, "fixture did not truncate the open source inode")
            # The exact-length check rejects this before a post-read fstat.
            self.assertEqual(1, len(observed))
            self.assertEqual([], entries)
            self._assert_generic_skip(
                self,
                home,
                skips,
                (_ORIGINAL, _TRUNCATED, _RAW_FAILURE),
            )
            self.assertNotIn(_TRUNCATED, repr(entries))

    def test_stable_file_is_collected_with_its_safe_mode(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir) / "fixture-home"
            self._target(home, _TARGET, _ORIGINAL, 0o644)

            entries, skips = self._collect(home)

            self.assertEqual([], skips)
            self.assertEqual(1, len(entries))
            self.assertEqual(_TARGET, entries[0]["path"])
            self.assertEqual(_ORIGINAL, entries[0]["content"])
            self.assertEqual(0o644, entries[0]["mode"])

    def test_real_rename_accepts_old_inode_only_when_signature_stays_stable(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir) / "fixture-home"
            target = self._target(home, _TARGET, _ORIGINAL, 0o600)
            replacement = self._target(home, ".config/replacement.toml", _RENAMED_CONTENT, 0o644)
            retired = target.with_name("starship.retired.toml")
            fstat_hook, observed, identity = self._track_fstat_for_inode(target)
            real_fdopen = os.fdopen
            real_fstat = os.fstat
            renamed = False

            def replace_name_after_open(fd: int, mode: str, *args, **kwargs):
                nonlocal renamed
                metadata = real_fstat(fd)
                stream = real_fdopen(fd, mode, *args, **kwargs)
                if (metadata.st_dev, metadata.st_ino) == identity and not renamed:
                    target.rename(retired)
                    replacement.rename(target)
                    renamed = True
                return stream

            with (
                mock.patch.object(dotfiles_engine.os, "fstat", side_effect=fstat_hook),
                mock.patch.object(dotfiles_engine.os, "fdopen", side_effect=replace_name_after_open),
            ):
                entries, skips = self._collect(home)

            self.assertTrue(renamed, "fixture did not replace the path after opening the inode")
            self.assertGreaterEqual(len(observed), 2)
            self.assertEqual(1, len({fd for fd, _signature in observed}))
            if observed[0][1] == observed[-1][1]:
                self.assertEqual([], skips)
                self.assertEqual(1, len(entries))
                self.assertEqual(_ORIGINAL, entries[0]["content"])
                self.assertEqual(0o600, entries[0]["mode"])
            else:
                self.assertEqual([], entries)
                self._assert_generic_skip(
                    self,
                    home,
                    skips,
                    (_ORIGINAL, _RENAMED_CONTENT, _RAW_FAILURE),
                )
            self.assertEqual(_RENAMED_CONTENT, target.read_text(encoding="utf-8"))

    def test_rename_with_synthetic_stable_signature_returns_old_inode(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir) / "fixture-home"
            target = self._target(home, _TARGET, _ORIGINAL, 0o600)
            replacement = self._target(home, ".config/replacement.toml", _RENAMED_CONTENT, 0o644)
            retired = target.with_name("starship.retired.toml")
            initial = target.stat()
            identity = (initial.st_dev, initial.st_ino)
            real_fdopen = os.fdopen
            real_fstat = os.fstat
            observed: list[tuple[int, tuple[int, int, int, int, int, int]]] = []
            renamed = False

            def stable_signature_fstat(fd: int):
                metadata = real_fstat(fd)
                if (metadata.st_dev, metadata.st_ino) != identity:
                    return metadata
                # Model a filesystem that keeps the signature fields stable
                # across this rename while preserving the descriptor's inode.
                stable_metadata = SimpleNamespace(
                    st_dev=metadata.st_dev,
                    st_ino=metadata.st_ino,
                    st_size=metadata.st_size,
                    st_mode=metadata.st_mode,
                    st_mtime_ns=metadata.st_mtime_ns,
                    st_ctime_ns=initial.st_ctime_ns,
                )
                observed.append((fd, dotfiles_engine._file_signature(stable_metadata)))
                return stable_metadata

            def replace_name_after_open(fd: int, mode: str, *args, **kwargs):
                nonlocal renamed
                metadata = real_fstat(fd)
                stream = real_fdopen(fd, mode, *args, **kwargs)
                if (metadata.st_dev, metadata.st_ino) == identity and not renamed:
                    target.rename(retired)
                    replacement.rename(target)
                    renamed = True
                return stream

            with (
                mock.patch.object(dotfiles_engine.os, "fstat", side_effect=stable_signature_fstat),
                mock.patch.object(dotfiles_engine.os, "fdopen", side_effect=replace_name_after_open),
            ):
                entries, skips = self._collect(home)

            self.assertTrue(renamed, "fixture did not replace the path after opening the inode")
            self.assertEqual(2, len(observed))
            self.assertEqual(1, len({fd for fd, _signature in observed}))
            self.assertEqual(observed[0][1], observed[-1][1])
            self.assertEqual([], skips)
            self.assertEqual(1, len(entries))
            self.assertEqual(_ORIGINAL, entries[0]["content"])
            self.assertEqual(0o600, entries[0]["mode"])
            self.assertEqual(_RENAMED_CONTENT, target.read_text(encoding="utf-8"))

    def test_missing_file_remains_omitted_without_skip(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir) / "fixture-home"
            home.mkdir()

            entries, skips = self._collect(home)

            self.assertEqual([], entries)
            self.assertEqual([], skips)


if __name__ == "__main__":
    unittest.main()
