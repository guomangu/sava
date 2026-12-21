from __future__ import annotations

import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scripts.modules import gnome  # noqa: E402


_DUMP = "[desktop/interface]\ncolor-scheme='default'\n"
_PAYLOAD = {
    "dconf": "[desktop/interface]\ncolor-scheme='prefer-dark'\n",
    "extensions": [{"uuid": "test-extension@example.invalid", "enabled": True}],
}
_ERROR_MARKER = "private-filesystem-error-marker"


class GnomeBackupDirfdTests(unittest.TestCase):
    def _runner(self, calls: list[list[str]]):
        def run(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            calls.append(list(argv))
            if argv == ["gnome-extensions", "list", "--active"]:
                return subprocess.CompletedProcess(argv, 0, "test-extension@example.invalid\n", "")
            if argv[:2] == ["dconf", "dump"]:
                return subprocess.CompletedProcess(argv, 0, _DUMP, "")
            if argv[:2] == ["gnome-shell", "--version"]:
                return subprocess.CompletedProcess(argv, 0, "GNOME Shell 50.6\n", "")
            if argv[:2] == ["dconf", "write"]:
                return subprocess.CompletedProcess(argv, 0, "", "")
            return subprocess.CompletedProcess(argv, 0, "", "")

        return run

    @staticmethod
    def _backup_files(home: Path) -> list[Path]:
        return list(home.rglob("dconf-before-*.ini"))

    def _apply(self, home: Path, calls: list[list[str]], *, backup_root: Path | None = None):
        context: dict[str, object] = {
            "home": home,
            "has_gui": True,
            "dry_run": False,
            "run_command": self._runner(calls),
            "target_username": "fixture-user",
            "target_hostname": "fixture-host",
        }
        if backup_root is not None:
            context["backup_root"] = backup_root
        return gnome.apply(_PAYLOAD, context)

    def _install_mock(self):
        return mock.patch.object(gnome, "install_extension", return_value=(0, "installed"))

    def test_backup_uses_private_modes_before_apply(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir) / "fixture-home"
            home.mkdir(mode=0o700)
            calls: list[list[str]] = []
            install_calls: list[tuple[object, ...]] = []

            def install(*args: object, **_kwargs: object) -> tuple[int, str]:
                backups = self._backup_files(home)
                self.assertEqual(len(backups), 1)
                self.assertEqual(backups[0].read_text(encoding="utf-8"), _DUMP)
                install_calls.append(args)
                return 0, "installed"

            with mock.patch.object(gnome, "install_extension", side_effect=install):
                code, detail = self._apply(home, calls)

            self.assertEqual(code, 0, detail)
            self.assertEqual(len(install_calls), 1)
            self.assertIn(["dconf", "write", "/org/gnome/desktop/interface/color-scheme", "'prefer-dark'"], calls)
            backups = self._backup_files(home)
            self.assertEqual(len(backups), 1)
            self.assertEqual(stat.S_IMODE(backups[0].stat().st_mode), 0o600)
            self.assertEqual(backups[0].read_text(encoding="utf-8"), _DUMP)
            for directory in (
                home / ".local",
                home / ".local" / "state",
                home / ".local" / "state" / "sava",
                home / ".local" / "state" / "sava" / "backups",
                home / ".local" / "state" / "sava" / "backups" / "gnome",
            ):
                self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o700, directory)

    def test_initial_symlinked_parent_refuses_backup_and_all_mutations(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            home = root / "fixture-home"
            home.mkdir(mode=0o700)
            outside = root / "outside"
            outside.mkdir(mode=0o700)
            sentinel = outside / "sentinel.txt"
            sentinel.write_text("untouched", encoding="utf-8")
            (home / ".local").symlink_to(outside, target_is_directory=True)
            calls: list[list[str]] = []

            with self._install_mock() as install:
                code, detail = self._apply(home, calls)

            self.assertEqual(code, 20)
            self.assertNotIn(_ERROR_MARKER, detail)
            self.assertNotIn("outside", detail)
            self.assertEqual(install.call_count, 0)
            self.assertFalse(any(argv[:2] == ["dconf", "write"] for argv in calls))
            self.assertEqual(self._backup_files(home), [])
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "untouched")
            self.assertEqual(list(outside.iterdir()), [sentinel])

    def test_open_directory_swap_keeps_write_anchored_to_open_fd(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            home = root / "fixture-home"
            home.mkdir(mode=0o700)
            backup_root = home / ".local" / "state" / "sava" / "backups"
            backup_root.mkdir(mode=0o700, parents=True)
            target_dir = backup_root / "gnome"
            target_dir.mkdir(mode=0o700)
            moved_dir = root / "opened-directory"
            outside = root / "outside"
            outside.mkdir(mode=0o700)
            sentinel = outside / "sentinel.txt"
            sentinel.write_text("untouched", encoding="utf-8")
            real_open = os.open
            swapped = False

            def swapping_open(path: object, flags: int, mode: int = 0o777, *, dir_fd: int | None = None) -> int:
                nonlocal swapped
                fd = real_open(path, flags, mode, dir_fd=dir_fd)
                if path == "gnome" and dir_fd is not None and flags & getattr(os, "O_DIRECTORY", 0):
                    target_dir.rename(moved_dir)
                    target_dir.symlink_to(outside, target_is_directory=True)
                    swapped = True
                return fd

            calls: list[list[str]] = []
            supported_dir_fd = set(os.supports_dir_fd)
            supported_dir_fd.add(swapping_open)
            with mock.patch.object(gnome.os, "supports_dir_fd", supported_dir_fd):
                with mock.patch.object(gnome.os, "open", new=swapping_open):
                    with self._install_mock() as install:
                        code, detail = self._apply(home, calls, backup_root=backup_root)

            self.assertTrue(swapped, "fixture did not observe opening the gnome directory fd")
            self.assertEqual(code, 0, detail)
            self.assertEqual(install.call_count, 1)
            backups = list(moved_dir.glob("dconf-before-*.ini"))
            self.assertEqual(len(backups), 1)
            self.assertEqual(backups[0].read_text(encoding="utf-8"), _DUMP)
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "untouched")
            self.assertEqual(list(outside.iterdir()), [sentinel])

    def _assert_apply_failure_is_partial_and_has_no_partial_backup(
        self, home: Path, calls: list[list[str]], detail: str
    ) -> None:
        self.assertEqual(self._backup_files(home), [])
        self.assertFalse(any(argv[:2] == ["dconf", "write"] for argv in calls))
        self.assertNotIn(_ERROR_MARKER, detail)
        self.assertNotIn(str(home), detail)

    def test_mkdir_open_write_and_file_fsync_fail_closed_without_partial_backup(self) -> None:
        failures = ("mkdir", "open", "fchmod", "write", "file fsync")
        for failure in failures:
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as temp_dir:
                home = Path(temp_dir) / "fixture-home"
                home.mkdir(mode=0o700)
                calls: list[list[str]] = []
                patches: list[mock._patch] = []

                if failure == "mkdir":
                    real_mkdir = os.mkdir

                    def fail_mkdir(path: object, mode: int = 0o777, *, dir_fd: int | None = None) -> None:
                        if dir_fd is not None:
                            raise OSError(_ERROR_MARKER)
                        real_mkdir(path, mode, dir_fd=dir_fd)

                    patches.append(mock.patch.object(gnome.os, "mkdir", side_effect=fail_mkdir))
                elif failure == "open":
                    real_open = os.open

                    def fail_file_open(path: object, flags: int, mode: int = 0o777, *, dir_fd: int | None = None) -> int:
                        if isinstance(path, str) and path.startswith("dconf-before-"):
                            raise OSError(_ERROR_MARKER)
                        return real_open(path, flags, mode, dir_fd=dir_fd)

                    supported_dir_fd = set(os.supports_dir_fd)
                    supported_dir_fd.add(fail_file_open)
                    patches.extend(
                        [
                            mock.patch.object(gnome.os, "supports_dir_fd", supported_dir_fd),
                            mock.patch.object(gnome.os, "open", new=fail_file_open),
                        ]
                    )
                elif failure == "write":
                    patches.append(mock.patch.object(gnome.os, "write", side_effect=OSError(_ERROR_MARKER)))
                elif failure == "fchmod":
                    real_fchmod = os.fchmod

                    def fail_file_fchmod(fd: int, mode: int) -> None:
                        if stat.S_ISREG(os.fstat(fd).st_mode):
                            raise OSError(_ERROR_MARKER)
                        real_fchmod(fd, mode)

                    patches.append(mock.patch.object(gnome.os, "fchmod", side_effect=fail_file_fchmod))
                else:
                    patches.append(mock.patch.object(gnome.os, "fsync", side_effect=OSError(_ERROR_MARKER)))

                with self._install_mock() as install:
                    for patcher in patches:
                        patcher.start()
                    try:
                        code, detail = self._apply(home, calls)
                    finally:
                        for patcher in reversed(patches):
                            patcher.stop()

                self.assertEqual(code, 20, detail)
                self.assertIn("GNOME restore incomplete", detail)
                self._assert_apply_failure_is_partial_and_has_no_partial_backup(home, calls, detail)
                self.assertEqual(install.call_count, 0)

    def test_directory_fsync_is_best_effort_after_durable_file_write(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir) / "fixture-home"
            home.mkdir(mode=0o700)
            calls: list[list[str]] = []
            fsynced_kinds: list[str] = []
            real_fsync = os.fsync

            def fail_directory_fsync(fd: int) -> None:
                kind = "directory" if stat.S_ISDIR(os.fstat(fd).st_mode) else "file"
                fsynced_kinds.append(kind)
                if kind == "directory":
                    raise OSError(_ERROR_MARKER)
                real_fsync(fd)

            with mock.patch.object(gnome.os, "fsync", side_effect=fail_directory_fsync):
                with self._install_mock() as install:
                    code, detail = self._apply(home, calls)

            self.assertEqual(code, 0, detail)
            self.assertGreaterEqual(len(fsynced_kinds), 2)
            self.assertEqual(fsynced_kinds[0], "file")
            self.assertIn("file", fsynced_kinds)
            self.assertIn("directory", fsynced_kinds)
            backups = self._backup_files(home)
            self.assertEqual(len(backups), 1)
            self.assertEqual(stat.S_IMODE(backups[0].stat().st_mode), 0o600)
            self.assertEqual(backups[0].read_text(encoding="utf-8"), _DUMP)
            self.assertTrue(any(argv[:2] == ["dconf", "write"] for argv in calls))
            self.assertEqual(install.call_count, 1)

    def test_file_fstat_failure_blocks_import_and_leaves_no_partial_contents(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir) / "fixture-home"
            home.mkdir(mode=0o700)
            calls: list[list[str]] = []
            original_parse = gnome._parse_dconf_payload
            real_fstat = os.fstat
            parse_finished = False
            post_parse_fstat_calls: list[int] = []

            def parse_then_arm(payload: object, context: object) -> list[tuple[str, str]]:
                nonlocal parse_finished
                parsed = original_parse(payload, context)
                parse_finished = True
                return parsed

            def fail_backup_fstat(fd: int) -> os.stat_result:
                if parse_finished:
                    post_parse_fstat_calls.append(fd)
                    raise OSError(_ERROR_MARKER)
                return real_fstat(fd)

            with mock.patch.object(gnome, "_parse_dconf_payload", side_effect=parse_then_arm):
                with mock.patch.object(gnome.os, "fstat", side_effect=fail_backup_fstat):
                    with self._install_mock() as install:
                        code, detail = self._apply(home, calls)

            self.assertTrue(parse_finished)
            self.assertEqual(len(post_parse_fstat_calls), 1)
            self.assertNotIn(_ERROR_MARKER, detail)
            self.assertEqual(code, 20, detail)
            self.assertIn("GNOME restore incomplete", detail)
            self.assertFalse(any(argv[:2] == ["dconf", "write"] for argv in calls))
            self.assertEqual(install.call_count, 0)

            backups = self._backup_files(home)
            self.assertLessEqual(len(backups), 1)
            if backups:
                self.assertEqual(backups[0].stat().st_size, 0)
                mode = stat.S_IMODE(backups[0].stat().st_mode)
                self.assertEqual(mode & ~0o600, 0)

    def test_missing_dir_fd_capability_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir) / "fixture-home"
            home.mkdir(mode=0o700)
            calls: list[list[str]] = []
            with mock.patch.object(gnome.os, "supports_dir_fd", set()):
                with self._install_mock() as install:
                    code, detail = self._apply(home, calls)

            self.assertEqual(code, 20)
            self.assertNotIn(_ERROR_MARKER, detail)
            self.assertEqual(install.call_count, 0)
            self.assertFalse(any(argv[:2] == ["dconf", "write"] for argv in calls))
            self.assertEqual(self._backup_files(home), [])
            self.assertEqual(list(home.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
