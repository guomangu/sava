from __future__ import annotations

import errno
import os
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
_SAFE_CONTENT = "add_newline = false\n"
_OUTSIDE_CONTENT = "outside_sentinel_43f2 = true\n"
_RAW_FAILURE = "private_fixture_open_failure_43f2"


class DotfileCollectionDirfdTests(unittest.TestCase):
    @staticmethod
    def _collect(home: Path, skips: list[tuple[str, str]] | None = None):
        return dotfiles_engine.collect_allowed_files(
            home,
            allowlist=[_TARGET],
            on_skip=(lambda path, reason: skips.append((path, reason)))
            if skips is not None
            else None,
        )

    def test_reads_a_regular_allowlisted_file(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir) / "fixture-home"
            target = home / _TARGET
            target.parent.mkdir(parents=True)
            target.write_text(_SAFE_CONTENT, encoding="utf-8")
            target.chmod(0o644)

            entries = self._collect(home)

            self.assertEqual(1, len(entries))
            self.assertEqual(_TARGET, entries[0]["path"])
            self.assertEqual(_SAFE_CONTENT, entries[0]["content"])
            self.assertEqual(0o644, entries[0]["mode"])

    def test_parent_swapped_after_home_resolution_never_reads_outside_sentinel(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            base = Path(temp_dir)
            parent = base / "home-parent"
            home = parent / "fixture-home"
            inside = home / _TARGET
            inside.parent.mkdir(parents=True)
            inside.write_text(_SAFE_CONTENT, encoding="utf-8")

            outside_parent = base / "outside-parent"
            outside_home = outside_parent / "fixture-home"
            outside_target = outside_home / _TARGET
            outside_target.parent.mkdir(parents=True)
            outside_target.write_text(_OUTSIDE_CONTENT, encoding="utf-8")
            outside_identity = outside_target.stat()
            outside_inode = (outside_identity.st_dev, outside_identity.st_ino)

            moved_parent = base / "home-parent-detached"
            swapped = False
            concrete_path_type = type(home)
            real_is_dir = concrete_path_type.is_dir

            def is_dir_then_swap(path: Path, *args, **kwargs) -> bool:
                nonlocal swapped
                result = real_is_dir(path, *args, **kwargs)
                if Path(path) == home and not swapped:
                    # _home_root has completed resolve(strict=True). Replace
                    # the resolved parent before the selected file is opened.
                    os.rename(parent, moved_parent)
                    parent.symlink_to(outside_parent, target_is_directory=True)
                    swapped = True
                return result

            real_open = os.open
            opened_outside_sentinel: list[object] = []

            def track_sentinel_open(path, flags, mode=0o777, *, dir_fd=None):
                if dir_fd is None:
                    descriptor = real_open(path, flags, mode)
                else:
                    descriptor = real_open(path, flags, mode, dir_fd=dir_fd)
                metadata = os.fstat(descriptor)
                if (metadata.st_dev, metadata.st_ino) == outside_inode:
                    opened_outside_sentinel.append(path)
                return descriptor

            skips: list[tuple[str, str]] = []
            supported_dir_fd = set(os.supports_dir_fd)
            with (
                mock.patch.object(
                    concrete_path_type,
                    "is_dir",
                    autospec=True,
                    side_effect=is_dir_then_swap,
                ),
                mock.patch.object(
                    dotfiles_engine.os,
                    "open",
                    side_effect=track_sentinel_open,
                ) as open_mock,
                mock.patch.object(dotfiles_engine.os, "supports_dir_fd", supported_dir_fd),
            ):
                supported_dir_fd.add(open_mock)
                entries = self._collect(home, skips)

            self.assertTrue(swapped, "fixture did not replace the parent after HOME resolution")
            self.assertEqual([], opened_outside_sentinel)
            self.assertEqual([], entries)
            self.assertTrue(skips)
            self.assertEqual([_TARGET], [path for path, _reason in skips])
            self.assertTrue(
                all(
                    reason in {"symlink_or_nonfile", "unreadable_or_oversized"}
                    for _, reason in skips
                )
            )
            self.assertEqual(_OUTSIDE_CONTENT, outside_target.read_text(encoding="utf-8"))
            self.assertNotIn(_OUTSIDE_CONTENT, repr(entries))
            self.assertNotIn(_OUTSIDE_CONTENT, repr(skips))
            self.assertNotIn(str(outside_parent), repr(entries))
            self.assertNotIn(str(outside_parent), repr(skips))

    def test_selected_file_symlink_is_skipped_without_leaking_target(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            base = Path(temp_dir)
            home = base / "fixture-home"
            target = home / _TARGET
            target.parent.mkdir(parents=True)
            outside = base / "outside.toml"
            outside.write_text(_OUTSIDE_CONTENT, encoding="utf-8")
            target.symlink_to(outside)
            skips: list[tuple[str, str]] = []

            entries = self._collect(home, skips)

            self.assertEqual([], entries)
            self.assertEqual([(_TARGET, "symlink_or_nonfile")], skips)
            self.assertEqual(_OUTSIDE_CONTENT, outside.read_text(encoding="utf-8"))
            self.assertNotIn(_OUTSIDE_CONTENT, repr(entries))
            self.assertNotIn(_OUTSIDE_CONTENT, repr(skips))
            self.assertNotIn(str(outside), repr(skips))

    def test_missing_allowlisted_file_is_silently_omitted(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir) / "fixture-home"
            home.mkdir()
            skips: list[tuple[str, str]] = []

            entries = self._collect(home, skips)

            self.assertEqual([], entries)
            self.assertEqual([], skips)

    def test_open_error_is_converted_to_a_generic_skip_reason(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir) / "fixture-home"
            target = home / _TARGET
            target.parent.mkdir(parents=True)
            target.write_text(_SAFE_CONTENT, encoding="utf-8")
            real_open = os.open

            def fail_selected_file(path, flags, mode=0o777, *, dir_fd=None):
                if path == "starship.toml" and dir_fd is not None:
                    raise OSError(errno.EIO, _RAW_FAILURE, _TARGET)
                if dir_fd is None:
                    return real_open(path, flags, mode)
                return real_open(path, flags, mode, dir_fd=dir_fd)

            skips: list[tuple[str, str]] = []
            supported_dir_fd = set(os.supports_dir_fd)
            with (
                mock.patch.object(
                    dotfiles_engine.os,
                    "open",
                    side_effect=fail_selected_file,
                ) as open_mock,
                mock.patch.object(dotfiles_engine.os, "supports_dir_fd", supported_dir_fd),
            ):
                supported_dir_fd.add(open_mock)
                entries = self._collect(home, skips)

            self.assertEqual([], entries)
            self.assertEqual([(_TARGET, "unreadable_or_oversized")], skips)
            self.assertNotIn(_RAW_FAILURE, repr(entries))
            self.assertNotIn(_RAW_FAILURE, repr(skips))
            self.assertNotIn(str(home), repr(skips))


if __name__ == "__main__":
    unittest.main()
