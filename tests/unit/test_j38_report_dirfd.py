from __future__ import annotations

import io
import os
import shutil
import stat
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest import mock

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scripts.lib import orchestrator  # noqa: E402


class RestoreReportDirfdTests(unittest.TestCase):
    report_text = "# Restore report fixture\n\n| node | OK |\n"
    old_report = b"previous report fixture\n"

    def _write(self, path: Path, text: str | None = None) -> None:
        orchestrator._atomic_write_report(path, self.report_text if text is None else text)

    def _assert_generic_write_error(
        self,
        error: orchestrator.OrchestratorError,
        path: Path,
    ) -> None:
        message = str(error)
        self.assertIn(
            message,
            {
                "safe restore report publication is unavailable",
                "restore report could not be written safely",
                "restore report destination is not a regular file",
            },
        )
        self.assertNotIn(str(path), message)
        self.assertNotIn("fixture", message)
        self.assertNotIn("sentinel", message)

    def _assert_only_entry(self, parent: Path, expected_name: str) -> None:
        self.assertEqual({entry.name for entry in parent.iterdir()}, {expected_name})

    def test_parent_symlink_is_refused_before_any_report_mutation(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            actual_parent = root / "actual-parent"
            project = actual_parent / "portable"
            project.mkdir(parents=True)
            target = project / "RESTORE_REPORT.md"
            target.write_bytes(self.old_report)
            target.chmod(0o600)
            sentinel = actual_parent / "parent-sentinel"
            sentinel.write_bytes(b"parent sentinel fixture\n")
            symlinked_parent = root / "symlinked-parent"
            symlinked_parent.symlink_to(actual_parent, target_is_directory=True)
            aliased_target = symlinked_parent / "portable" / "RESTORE_REPORT.md"

            with self.assertRaises(orchestrator.OrchestratorError) as raised:
                self._write(aliased_target)

            self._assert_generic_write_error(raised.exception, aliased_target)
            self.assertTrue(symlinked_parent.is_symlink())
            self.assertEqual(target.read_bytes(), self.old_report)
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
            self.assertEqual(sentinel.read_bytes(), b"parent sentinel fixture\n")
            self._assert_only_entry(project, target.name)

    def test_missing_dirfd_support_fails_closed_before_parent_creation(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            missing_parent = root / "missing" / "nested"
            target = missing_parent / "RESTORE_REPORT.md"
            sentinel = root / "sentinel"
            sentinel.write_bytes(b"outside sentinel fixture\n")
            real_mkdir = orchestrator.os.mkdir
            mkdir_calls: list[object] = []

            def tracked_mkdir(path, mode=0o777, *, dir_fd=None):
                mkdir_calls.append(path)
                return real_mkdir(path, mode, dir_fd=dir_fd)

            with mock.patch.object(
                orchestrator.os, "mkdir", side_effect=tracked_mkdir
            ), mock.patch.object(orchestrator.os, "supports_dir_fd", set()):
                with self.assertRaises(orchestrator.OrchestratorError) as raised:
                    self._write(target)

            self._assert_generic_write_error(raised.exception, target)
            self.assertEqual(mkdir_calls, [])
            self.assertFalse(missing_parent.exists())
            self.assertEqual(sentinel.read_bytes(), b"outside sentinel fixture\n")
            self._assert_only_entry(root, sentinel.name)

    def test_project_path_swap_after_open_does_not_redirect_report(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            project = root / "portable"
            project.mkdir()
            moved_project = root / "portable.detached"
            outside = root / "outside"
            outside.mkdir()
            outside_report = outside / "RESTORE_REPORT.md"
            outside_report.write_bytes(b"outside sentinel fixture\n")
            target = project / "RESTORE_REPORT.md"

            real_replace = orchestrator.os.replace
            replace_dirfds: list[tuple[int | None, int | None]] = []
            swapped = False

            def swap_then_replace(source, destination, *args, **kwargs):
                nonlocal swapped
                replace_dirfds.append(
                    (kwargs.get("src_dir_fd"), kwargs.get("dst_dir_fd"))
                )
                if not swapped:
                    os.rename(project, moved_project)
                    project.symlink_to(outside, target_is_directory=True)
                    swapped = True
                return real_replace(source, destination, *args, **kwargs)

            with mock.patch.object(
                orchestrator.os, "replace", side_effect=swap_then_replace
            ):
                self._write(target)

            self.assertTrue(swapped)
            self.assertTrue(project.is_symlink())
            self.assertEqual(outside_report.read_bytes(), b"outside sentinel fixture\n")
            published = moved_project / "RESTORE_REPORT.md"
            self.assertEqual(published.read_text(encoding="utf-8"), self.report_text)
            self.assertEqual(stat.S_IMODE(published.stat().st_mode), 0o600)
            self._assert_only_entry(moved_project, published.name)
            self._assert_only_entry(outside, outside_report.name)
            self.assertEqual(len(replace_dirfds), 1)
            self.assertIsNotNone(replace_dirfds[0][0])
            self.assertIsNotNone(replace_dirfds[0][1])

    def test_symlink_and_directory_destinations_are_refused(self) -> None:
        for destination_kind in ("symlink", "directory"):
            with self.subTest(destination_kind=destination_kind), tempfile.TemporaryDirectory() as temp_dir:
                root = Path(temp_dir)
                project = root / "portable"
                project.mkdir()
                target = project / "RESTORE_REPORT.md"
                outside = root / "outside-sentinel"
                outside.write_bytes(b"outside sentinel fixture\n")
                if destination_kind == "symlink":
                    target.symlink_to(outside)
                else:
                    target.mkdir()

                with self.assertRaises(orchestrator.OrchestratorError) as raised:
                    self._write(target)

                self._assert_generic_write_error(raised.exception, target)
                self.assertEqual(outside.read_bytes(), b"outside sentinel fixture\n")
                self._assert_only_entry(project, target.name)
                if destination_kind == "symlink":
                    self.assertTrue(target.is_symlink())
                else:
                    self.assertTrue(target.is_dir())
                    self.assertEqual(list(target.iterdir()), [])

    def test_creation_and_replacement_publish_private_report(self) -> None:
        for existing in (False, True):
            with self.subTest(existing=existing), tempfile.TemporaryDirectory() as temp_dir:
                project = Path(temp_dir) / "portable"
                project.mkdir()
                target = project / "RESTORE_REPORT.md"
                if existing:
                    target.write_bytes(self.old_report)
                    target.chmod(0o640)

                self._write(target)

                self.assertEqual(target.read_text(encoding="utf-8"), self.report_text)
                self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
                self._assert_only_entry(project, target.name)

    def test_missing_parent_is_created_and_report_is_private(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            target = Path(temp_dir) / "missing" / "nested" / "RESTORE_REPORT.md"

            self._write(target)

            self.assertTrue(target.parent.is_dir())
            self.assertEqual(target.read_text(encoding="utf-8"), self.report_text)
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
            self._assert_only_entry(target.parent, target.name)

    def test_write_failure_is_generic_and_preserves_existing_report(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            project = Path(temp_dir) / "portable"
            project.mkdir()
            target = project / "RESTORE_REPORT.md"
            target.write_bytes(self.old_report)
            target.chmod(0o640)
            replace = orchestrator.os.replace

            with mock.patch.object(
                orchestrator.os,
                "write",
                side_effect=OSError("private fixture failure during write"),
            ), mock.patch.object(orchestrator.os, "replace", wraps=replace) as replace_mock:
                with self.assertRaises(orchestrator.OrchestratorError) as raised:
                    self._write(target)

            self._assert_generic_write_error(raised.exception, target)
            self.assertEqual(replace_mock.call_count, 0)
            self.assertEqual(target.read_bytes(), self.old_report)
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o640)
            self._assert_only_entry(project, target.name)

    def test_file_fsync_failure_is_generic_and_preserves_existing_report(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            project = Path(temp_dir) / "portable"
            project.mkdir()
            target = project / "RESTORE_REPORT.md"
            target.write_bytes(self.old_report)
            target.chmod(0o640)
            real_fstat = orchestrator.os.fstat
            real_replace = orchestrator.os.replace
            fsync_file_types: list[bool] = []

            def fail_file_fsync(descriptor: int) -> None:
                fsync_file_types.append(stat.S_ISREG(real_fstat(descriptor).st_mode))
                raise OSError("private fixture failure during file fsync")

            with mock.patch.object(
                orchestrator.os, "fsync", side_effect=fail_file_fsync
            ), mock.patch.object(
                orchestrator.os, "replace", wraps=real_replace
            ) as replace_mock:
                with self.assertRaises(orchestrator.OrchestratorError) as raised:
                    self._write(target)

            self._assert_generic_write_error(raised.exception, target)
            self.assertEqual(fsync_file_types, [True])
            self.assertEqual(replace_mock.call_count, 0)
            self.assertEqual(target.read_bytes(), self.old_report)
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o640)
            self._assert_only_entry(project, target.name)

    def test_replace_failure_is_generic_and_cleans_private_temporary_file(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            project = Path(temp_dir) / "portable"
            project.mkdir()
            target = project / "RESTORE_REPORT.md"
            target.write_bytes(self.old_report)
            target.chmod(0o640)

            with mock.patch.object(
                orchestrator.os,
                "replace",
                side_effect=OSError("private fixture failure during replace"),
            ):
                with self.assertRaises(orchestrator.OrchestratorError) as raised:
                    self._write(target)

            self._assert_generic_write_error(raised.exception, target)
            self.assertEqual(target.read_bytes(), self.old_report)
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o640)
            self._assert_only_entry(project, target.name)

    def test_directory_fsync_failure_after_replace_keeps_import_success(self) -> None:
        class Node:
            @staticmethod
            def apply(_payload: object, _context: object) -> tuple[int, str]:
                return 0, "fixture apply completed"

        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            project = root / "portable"
            project.mkdir()
            shutil.copytree(PROJECT_ROOT / "config", project / "config")
            home = root / "fixture-home"
            home.mkdir()
            manifest_path = project / "sava-manifest.json"
            report_path = project / "RESTORE_REPORT.md"
            manifest = {
                "schema_version": 1,
                "source": {
                    "os_family": "Fedora",
                    "fedora_release": "45",
                    "arch": "x86_64",
                },
                "modules": {"node": {"npm": ["typescript"]}},
                "dotfiles": [],
            }
            manifest_path.write_text(
                orchestrator.canonical_json(manifest),
                encoding="utf-8",
            )

            real_fstat = orchestrator.os.fstat
            real_fsync = orchestrator.os.fsync
            real_replace = orchestrator.os.replace
            events: list[str] = []
            replace_dirfds: list[tuple[int | None, int | None]] = []

            def fsync_file_then_fail_directory(descriptor: int) -> None:
                mode = real_fstat(descriptor).st_mode
                if stat.S_ISREG(mode):
                    real_fsync(descriptor)
                    events.append("file-fsync-succeeded")
                    return
                if stat.S_ISDIR(mode):
                    events.append("directory-fsync-failed")
                    raise OSError("private fixture failure during directory fsync")
                self.fail("unexpected fsync descriptor type")

            def replace_with_event(source, destination, *args, **kwargs):
                events.append("replace")
                replace_dirfds.append(
                    (kwargs.get("src_dir_fd"), kwargs.get("dst_dir_fd"))
                )
                return real_replace(source, destination, *args, **kwargs)

            stderr = io.StringIO()
            with mock.patch.object(
                orchestrator.os, "fsync", side_effect=fsync_file_then_fail_directory
            ), mock.patch.object(
                orchestrator.os, "replace", side_effect=replace_with_event
            ), redirect_stderr(stderr):
                status = orchestrator.run_import(
                    project_root=project,
                    manifest_path=manifest_path,
                    report_path=report_path,
                    home=home,
                    only=["node"],
                    no_sudo=True,
                    module_registry={"node": Node},
                    target_fedora_version="45",
                    target_username="fixture-user",
                    target_hostname="fixture-host",
                )

            self.assertEqual(status, 0)
            self.assertEqual(events, ["file-fsync-succeeded", "replace", "directory-fsync-failed"])
            self.assertEqual(len(replace_dirfds), 1)
            self.assertIsNotNone(replace_dirfds[0][0])
            self.assertIsNotNone(replace_dirfds[0][1])
            self.assertNotIn("private fixture failure", stderr.getvalue())
            self.assertTrue(report_path.is_file())
            report = report_path.read_text(encoding="utf-8")
            self.assertTrue(report.startswith("# Rapport de restauration Sava\n"))
            self.assertIn("| Module | État | Éléments | Détail expurgé |", report)
            self.assertIn("| node | OK |", report)
            self.assertIn("fixture apply completed", report)
            self.assertIn("Les identifiants, secrets et données privées ne sont pas inclus", report)
            self.assertEqual(stat.S_IMODE(report_path.stat().st_mode), 0o600)
            self.assertEqual(
                {entry.name for entry in project.iterdir()},
                {"config", manifest_path.name, report_path.name},
            )


if __name__ == "__main__":
    unittest.main()
