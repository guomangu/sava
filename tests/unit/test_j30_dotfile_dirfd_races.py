from __future__ import annotations

import os
import sys
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest import mock

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scripts.lib import dotfiles_engine  # noqa: E402


class DotfileDirfdRaceTests(unittest.TestCase):
    """Deterministic symlink swaps at directory-descriptor handoff points."""

    @staticmethod
    def _entries() -> list[dict[str, object]]:
        return [
            {
                "path": ".config/starship.toml",
                "content": "new_setting = true\n",
                "mode": 0o600,
            }
        ]

    @staticmethod
    def _swap_directory(home: Path, components: tuple[str, ...], outside: Path) -> None:
        selected = home.joinpath(*components)
        moved = selected.with_name(selected.name + ".detached")
        os.rename(selected, moved)
        selected.symlink_to(outside, target_is_directory=True)

    def _swap_target_parent_after_open(
        self,
        home: Path,
        outside: Path,
        *,
        only_once: bool = True,
    ):
        original = dotfiles_engine._open_parent_directory
        triggered = False

        def open_then_swap(root_fd: int, components, *, create: bool) -> int:
            nonlocal triggered
            descriptor = original(root_fd, components, create=create)
            parts = tuple(components)
            if parts == (".config",) and (not only_once or not triggered):
                self._swap_directory(home, parts, outside)
                triggered = True
            return descriptor

        return original, open_then_swap, lambda: triggered

    @staticmethod
    def _audit_external_path_calls(outside: Path):
        real_open = os.open
        real_replace = os.replace
        calls: list[str] = []

        def under_outside(value) -> bool:
            try:
                candidate = Path(os.fsdecode(value))
                candidate.relative_to(outside)
                return candidate.is_absolute()
            except (TypeError, ValueError):
                return False

        def audited_open(path, flags, mode=0o777, *, dir_fd=None):
            if dir_fd is None and under_outside(path):
                calls.append("open")
            if dir_fd is None:
                return real_open(path, flags, mode)
            return real_open(path, flags, mode, dir_fd=dir_fd)

        def audited_replace(src, dst, *, src_dir_fd=None, dst_dir_fd=None):
            if (src_dir_fd is None and under_outside(src)) or (
                dst_dir_fd is None and under_outside(dst)
            ):
                calls.append("replace")
            return real_replace(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

        return audited_open, audited_replace, calls

    def test_concurrent_creation_is_never_overwritten(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir)
            target = home / ".config/starship.toml"
            publish = dotfiles_engine._atomic_write_at

            def concurrent_write(*args, **kwargs):
                target.write_bytes(b"concurrent")
                return publish(*args, **kwargs)

            with mock.patch.object(dotfiles_engine, "_atomic_write_at", concurrent_write):
                result = dotfiles_engine.apply_files(
                    self._entries(), home, allowlist=[".config/starship.toml"]
                )
            self.assertEqual(b"concurrent", target.read_bytes())
            self.assertEqual("FAILED", result[0]["status"])
            self.assertFalse(any(target.parent.glob(".sava-*")))

    def test_existing_target_read_backup_and_write_stay_on_open_directory(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            base = Path(temp_dir)
            home = base / "home"
            config = home / ".config"
            config.mkdir(parents=True)
            outside = base / "outside"
            outside.mkdir()
            (config / "starship.toml").write_text("old_local = true\n", encoding="utf-8")
            outside_target = outside / "starship.toml"
            outside_target.write_text("outside_only_sentinel\n", encoding="utf-8")

            original, open_then_swap, triggered = self._swap_target_parent_after_open(
                home, outside
            )
            audited_open, audited_replace, external_calls = self._audit_external_path_calls(outside)
            supported_dir_fd = set(os.supports_dir_fd)
            with ExitStack() as stack:
                stack.enter_context(
                    mock.patch.object(
                        dotfiles_engine,
                        "_open_parent_directory",
                        side_effect=open_then_swap,
                    )
                )
                open_mock = stack.enter_context(
                    mock.patch.object(dotfiles_engine.os, "open", side_effect=audited_open)
                )
                supported_dir_fd.add(open_mock)
                stack.enter_context(
                    mock.patch.object(dotfiles_engine.os, "supports_dir_fd", supported_dir_fd)
                )
                stack.enter_context(
                    mock.patch.object(
                        dotfiles_engine.os,
                        "replace",
                        side_effect=audited_replace,
                    )
                )
                try:
                    result = dotfiles_engine.apply_files(
                        self._entries(),
                        home,
                        allowlist=[".config/starship.toml"],
                    )
                except dotfiles_engine.DotfileEngineError as exc:
                    result = {"error": str(exc)}

            self.assertTrue(triggered())
            self.assertEqual([], external_calls)
            self.assertEqual("outside_only_sentinel\n", outside_target.read_text(encoding="utf-8"))
            self.assertNotIn(str(outside), repr(result))
            self.assertNotIn("outside_only_sentinel", repr(result))

            # If the implementation fell back to resolving the destination by
            # pathname after the swap, it would copy this sentinel into the
            # private backup directory or overwrite the outside file.
            backups = list((home / ".local/state/sava/backups").rglob("starship.toml"))
            backup_contents = [p.read_text(encoding="utf-8") for p in backups]
            self.assertNotIn("outside_only_sentinel\n", backup_contents)
            self.assertIn(backup_contents, ([], ["old_local = true\n"]))
            self.assertEqual(original, dotfiles_engine._open_parent_directory)

    def test_new_target_is_not_created_through_a_swapped_parent_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            base = Path(temp_dir)
            home = base / "home"
            config = home / ".config"
            config.mkdir(parents=True)
            outside = base / "outside"
            outside.mkdir()

            _original, open_then_swap, triggered = self._swap_target_parent_after_open(
                home, outside
            )
            audited_open, audited_replace, external_calls = self._audit_external_path_calls(outside)
            supported_dir_fd = set(os.supports_dir_fd)
            with ExitStack() as stack:
                stack.enter_context(
                    mock.patch.object(
                        dotfiles_engine,
                        "_open_parent_directory",
                        side_effect=open_then_swap,
                    )
                )
                open_mock = stack.enter_context(
                    mock.patch.object(dotfiles_engine.os, "open", side_effect=audited_open)
                )
                supported_dir_fd.add(open_mock)
                stack.enter_context(
                    mock.patch.object(dotfiles_engine.os, "supports_dir_fd", supported_dir_fd)
                )
                stack.enter_context(
                    mock.patch.object(
                        dotfiles_engine.os,
                        "replace",
                        side_effect=audited_replace,
                    )
                )
                try:
                    result = dotfiles_engine.apply_files(
                        self._entries(),
                        home,
                        allowlist=[".config/starship.toml"],
                    )
                except dotfiles_engine.DotfileEngineError as exc:
                    result = {"error": str(exc)}

            self.assertTrue(triggered())
            self.assertEqual([], external_calls)
            self.assertFalse((outside / "starship.toml").exists())
            self.assertFalse(any(outside.glob(".sava-*")))
            self.assertNotIn(str(outside), repr(result))

    def test_backup_is_not_created_through_a_swapped_backup_parent_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            base = Path(temp_dir)
            home = base / "home"
            config = home / ".config"
            config.mkdir(parents=True)
            target = config / "starship.toml"
            target.write_text("old_local = true\n", encoding="utf-8")
            outside_backup = base / "outside-backups"
            outside_backup.mkdir()

            home_identity: tuple[int, int] | None = None
            original_open_home = dotfiles_engine._open_home_directory_fd
            original_open_parent = dotfiles_engine._open_parent_directory
            triggered = False

            def open_home_then_record(root: Path) -> int:
                nonlocal home_identity
                descriptor = original_open_home(root)
                metadata = os.fstat(descriptor)
                home_identity = (metadata.st_dev, metadata.st_ino)
                return descriptor

            def open_then_swap_backup_parent(root_fd: int, components, *, create: bool) -> int:
                nonlocal triggered
                descriptor = original_open_parent(root_fd, components, create=create)
                metadata = os.fstat(root_fd)
                parts = tuple(components)
                if (
                    not triggered
                    and parts == (".config",)
                    and home_identity is not None
                    and (metadata.st_dev, metadata.st_ino) != home_identity
                ):
                    # The backend holds an fd to this backup parent. Move the
                    # directory within the fixture HOME, then expose an outside
                    # directory at its former pathname before copying the file.
                    selected = Path(os.readlink(f"/proc/self/fd/{root_fd}")) / ".config"
                    moved = selected.with_name(selected.name + ".detached")
                    os.rename(selected, moved)
                    selected.symlink_to(outside_backup, target_is_directory=True)
                    triggered = True
                return descriptor

            audited_open, audited_replace, external_calls = self._audit_external_path_calls(
                outside_backup
            )
            supported_dir_fd = set(os.supports_dir_fd)
            with ExitStack() as stack:
                stack.enter_context(mock.patch.object(
                    dotfiles_engine,
                    "_open_home_directory_fd",
                    side_effect=open_home_then_record,
                ))
                stack.enter_context(mock.patch.object(
                    dotfiles_engine,
                    "_open_parent_directory",
                    side_effect=open_then_swap_backup_parent,
                ))
                open_mock = stack.enter_context(
                    mock.patch.object(dotfiles_engine.os, "open", side_effect=audited_open)
                )
                supported_dir_fd.add(open_mock)
                stack.enter_context(
                    mock.patch.object(dotfiles_engine.os, "supports_dir_fd", supported_dir_fd)
                )
                stack.enter_context(mock.patch.object(
                    dotfiles_engine.os,
                    "replace",
                    side_effect=audited_replace,
                ))
                try:
                    result = dotfiles_engine.apply_files(
                        self._entries(),
                        home,
                        allowlist=[".config/starship.toml"],
                    )
                except dotfiles_engine.DotfileEngineError as exc:
                    result = {"error": str(exc)}

            self.assertTrue(triggered)
            self.assertEqual([], external_calls)
            self.assertEqual([], list(outside_backup.iterdir()))
            target_content = target.read_text(encoding="utf-8")
            if target_content == "new_setting = true\n":
                # If apply continued through the already-open backup fd, the
                # old contents must still be backed up inside the moved HOME
                # directory before the target changes.
                home_contents = [
                    path.read_text(encoding="utf-8")
                    for path in home.rglob("starship.toml")
                    if path != target
                ]
                self.assertIn("old_local = true\n", home_contents)
            else:
                self.assertEqual("old_local = true\n", target_content)
            self.assertNotIn(str(outside_backup), repr(result))

    def test_missing_dir_fd_capability_fails_without_writing(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir) / "home"
            home.mkdir()

            with mock.patch.object(dotfiles_engine.os, "supports_dir_fd", set()):
                with self.assertRaises(dotfiles_engine.DotfileEngineError) as raised:
                    dotfiles_engine.apply_files(
                        self._entries(),
                        home,
                        allowlist=[".config/starship.toml"],
                    )

            self.assertFalse((home / ".config/starship.toml").exists())
            self.assertFalse((home / ".local/state/sava/backups").exists())
            self.assertNotIn(str(home), str(raised.exception))
            self.assertNotIn("new_setting", str(raised.exception))


if __name__ == "__main__":
    unittest.main()
