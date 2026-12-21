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


class _FixtureNode:
    @staticmethod
    def collect(_context: object) -> tuple[dict[str, list[str]], int, str]:
        return {"npm": ["typescript"]}, 0, "fixture collection"


class ManifestDirfdPublicationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.sync, cls.rules = orchestrator._load_configuration(PROJECT_ROOT)

    @staticmethod
    def _manifest() -> dict[str, object]:
        return {
            "schema_version": 1,
            "source": {"os_family": "Fedora", "fedora_release": "44", "arch": "x86_64"},
            "modules": {},
            "dotfiles": [],
        }

    def _publish(self, target: Path) -> None:
        orchestrator._atomic_publish_manifest(
            self._manifest(),
            target,
            sync=self.sync,
            rules=self.rules,
            source_username="fixture-user",
            source_hostname="fixture-host",
        )

    def _fixture_export_paths(self, root: Path) -> tuple[Path, Path, Path]:
        project = root / "portable"
        project.mkdir()
        shutil.copytree(PROJECT_ROOT / "config", project / "config")
        home = root / "fixture-home"
        home.mkdir()
        return project, home, project / "sava-manifest.json"

    def _run_fixture_export(self, project: Path, home: Path, target: Path) -> tuple[int, str]:
        stderr = io.StringIO()
        with redirect_stderr(stderr), mock.patch.object(
            orchestrator, "_load_identity", return_value=("fixture-user", "fixture-host")
        ):
            status = orchestrator.run_export(
                project_root=project,
                home=home,
                manifest_path=target,
                only=["node"],
                module_registry={"node": _FixtureNode},
                source_username="fixture-user",
                source_hostname="fixture-host",
                source_fedora_version="44",
                source_arch="x86_64",
                source_os_family="Fedora",
            )
        return status, stderr.getvalue()

    def test_publication_creates_or_atomically_replaces_private_manifest(self) -> None:
        for existing in (False, True):
            with self.subTest(existing=existing), tempfile.TemporaryDirectory() as temp_dir:
                project = Path(temp_dir) / "portable"
                project.mkdir()
                target = project / "sava-manifest.json"
                if existing:
                    target.write_text("previous fixture", encoding="utf-8")

                self._publish(target)

                document = orchestrator._parse_manifest(target.read_bytes())
                self.assertEqual(document, self._manifest())
                self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
                self.assertEqual(list(project.glob(".sava-stage-*")), [])

    def test_symlink_and_non_regular_destinations_are_refused(self) -> None:
        for destination_kind in ("symlink", "directory"):
            with self.subTest(destination_kind=destination_kind), tempfile.TemporaryDirectory() as temp_dir:
                root = Path(temp_dir)
                project = root / "portable"
                project.mkdir()
                target = project / "sava-manifest.json"
                outside = root / "outside-sentinel"
                outside.write_text("outside fixture", encoding="utf-8")
                if destination_kind == "symlink":
                    target.symlink_to(outside)
                else:
                    target.mkdir()

                with self.assertRaises(orchestrator.OrchestratorError):
                    self._publish(target)

                self.assertEqual(outside.read_text(encoding="utf-8"), "outside fixture")
                self.assertEqual(list(project.glob(".sava-stage-*")), [])

    def test_missing_dirfd_support_fails_closed_before_mutation(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            project = Path(temp_dir) / "portable"
            project.mkdir()
            target = project / "sava-manifest.json"
            target.write_text("previous fixture", encoding="utf-8")

            with mock.patch.object(orchestrator.os, "supports_dir_fd", set()):
                with self.assertRaises(orchestrator.OrchestratorError) as raised:
                    self._publish(target)

            self.assertNotIn(str(project), str(raised.exception))
            self.assertEqual(target.read_text(encoding="utf-8"), "previous fixture")
            self.assertEqual(list(project.glob(".sava-stage-*")), [])

    def test_staging_failure_preserves_previous_manifest_and_leaves_no_stage(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            project = Path(temp_dir) / "portable"
            project.mkdir()
            target = project / "sava-manifest.json"
            target.write_text("previous fixture", encoding="utf-8")

            supported = set(orchestrator.os.supports_dir_fd)
            with mock.patch.object(
                orchestrator.os, "mkdir", side_effect=PermissionError("private path fixture")
            ) as mkdir_mock:
                supported.add(mkdir_mock)
                with mock.patch.object(orchestrator.os, "supports_dir_fd", supported):
                    with self.assertRaises(orchestrator.OrchestratorError) as raised:
                        self._publish(target)

            self.assertNotIn("private path fixture", str(raised.exception))
            self.assertEqual(target.read_text(encoding="utf-8"), "previous fixture")
            self.assertEqual(list(project.glob(".sava-stage-*")), [])

    def test_replace_failure_preserves_previous_manifest_and_cleans_stage(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            project = Path(temp_dir) / "portable"
            project.mkdir()
            target = project / "sava-manifest.json"
            target.write_text("previous fixture", encoding="utf-8")

            with mock.patch.object(
                orchestrator.os,
                "replace",
                side_effect=PermissionError("private path fixture"),
            ):
                with self.assertRaises(orchestrator.OrchestratorError) as raised:
                    self._publish(target)

            self.assertNotIn("private path fixture", str(raised.exception))
            self.assertEqual(target.read_text(encoding="utf-8"), "previous fixture")
            self.assertEqual(list(project.glob(".sava-stage-*")), [])

    def test_project_path_swap_after_staging_does_not_redirect_publication(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            project = root / "portable"
            project.mkdir()
            moved_project = root / "portable.detached"
            outside = root / "outside"
            outside.mkdir()
            outside_target = outside / "sava-manifest.json"
            outside_target.write_text("outside sentinel", encoding="utf-8")
            target = project / "sava-manifest.json"

            real_mkdir = orchestrator.os.mkdir
            real_replace = orchestrator.os.replace
            real_fchmod = orchestrator.os.fchmod
            swapped = False
            mkdir_modes: list[tuple[int, int | None]] = []
            replace_dirfds: list[tuple[int | None, int | None]] = []
            fchmod_modes: list[tuple[int, int]] = []

            def mkdir_then_swap(path, mode=0o777, *, dir_fd=None):
                nonlocal swapped
                real_mkdir(path, mode, dir_fd=dir_fd)
                name = os.fsdecode(path)
                if name.startswith(".sava-stage-") and dir_fd is not None and not swapped:
                    mkdir_modes.append((mode, dir_fd))
                    os.rename(project, moved_project)
                    project.symlink_to(outside, target_is_directory=True)
                    swapped = True

            def replace_with_dirfds(source, destination, *, src_dir_fd=None, dst_dir_fd=None):
                replace_dirfds.append((src_dir_fd, dst_dir_fd))
                return real_replace(
                    source,
                    destination,
                    src_dir_fd=src_dir_fd,
                    dst_dir_fd=dst_dir_fd,
                )

            def tracked_fchmod(descriptor: int, mode: int) -> None:
                real_fchmod(descriptor, mode)
                actual_mode = stat.S_IMODE(os.fstat(descriptor).st_mode)
                fchmod_modes.append((mode, actual_mode))

            supported = set(orchestrator.os.supports_dir_fd)
            with mock.patch.object(
                orchestrator.os, "mkdir", side_effect=mkdir_then_swap
            ) as mkdir_mock, mock.patch.object(
                orchestrator.os, "replace", side_effect=replace_with_dirfds
            ), mock.patch.object(
                orchestrator.os, "fchmod", side_effect=tracked_fchmod
            ):
                supported.add(mkdir_mock)
                with mock.patch.object(orchestrator.os, "supports_dir_fd", supported):
                    self._publish(target)

            self.assertTrue(swapped)
            self.assertTrue(project.is_symlink())
            self.assertEqual(outside_target.read_text(encoding="utf-8"), "outside sentinel")
            published = moved_project / "sava-manifest.json"
            self.assertEqual(orchestrator._parse_manifest(published.read_bytes()), self._manifest())
            self.assertEqual(stat.S_IMODE(published.stat().st_mode), 0o600)
            self.assertEqual(list(moved_project.glob(".sava-stage-*")), [])
            self.assertEqual(len(mkdir_modes), 1)
            self.assertEqual(mkdir_modes[0][0], 0o700)
            self.assertIsNotNone(mkdir_modes[0][1])
            self.assertEqual(len(replace_dirfds), 1)
            self.assertIsNotNone(replace_dirfds[0][0])
            self.assertIsNotNone(replace_dirfds[0][1])
            self.assertIn((0o700, 0o700), fchmod_modes)
            self.assertIn((0o600, 0o600), fchmod_modes)

    def test_symlinked_parent_component_is_refused_before_staging(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            actual_parent = root / "actual-parent"
            project = actual_parent / "portable"
            project.mkdir(parents=True)
            target = project / "sava-manifest.json"
            target.write_bytes(b"previous manifest fixture\n")
            target.chmod(0o600)
            parent_sentinel = actual_parent / "parent-sentinel"
            parent_sentinel.write_bytes(b"parent sentinel fixture\n")
            symlinked_parent = root / "symlinked-parent"
            symlinked_parent.symlink_to(actual_parent, target_is_directory=True)
            aliased_target = symlinked_parent / "portable" / "sava-manifest.json"
            original_manifest = target.read_bytes()
            original_mode = stat.S_IMODE(target.stat().st_mode)

            real_mkdir = orchestrator.os.mkdir
            mkdir_calls: list[tuple[str, int | None]] = []

            def tracked_mkdir(path, mode=0o777, *, dir_fd=None):
                mkdir_calls.append((os.fsdecode(path), dir_fd))
                return real_mkdir(path, mode, dir_fd=dir_fd)

            supported = set(orchestrator.os.supports_dir_fd)
            with mock.patch.object(
                orchestrator.os, "mkdir", side_effect=tracked_mkdir
            ) as mkdir_mock:
                supported.add(mkdir_mock)
                with mock.patch.object(orchestrator.os, "supports_dir_fd", supported):
                    with self.assertRaises(orchestrator.OrchestratorError) as raised:
                        self._publish(aliased_target)

            self.assertNotIn(str(actual_parent), str(raised.exception))
            self.assertTrue(symlinked_parent.is_symlink())
            self.assertEqual(mkdir_calls, [])
            self.assertEqual(target.read_bytes(), original_manifest)
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), original_mode)
            self.assertEqual(parent_sentinel.read_bytes(), b"parent sentinel fixture\n")
            self.assertEqual(list(project.glob(".sava-stage-*")), [])

    def test_file_fsync_failure_returns_generic_error_and_preserves_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            project, home, target = self._fixture_export_paths(Path(temp_dir))
            target.write_bytes(b"previous manifest fixture\n")
            target.chmod(0o600)
            original_manifest = target.read_bytes()
            original_fstat = orchestrator.os.fstat
            fsync_file_types: list[bool] = []

            def fail_file_fsync(descriptor: int) -> None:
                fsync_file_types.append(stat.S_ISREG(original_fstat(descriptor).st_mode))
                raise OSError("private file fsync fixture failure")

            with mock.patch.object(
                orchestrator.os, "fsync", side_effect=fail_file_fsync
            ), mock.patch.object(
                orchestrator.os, "replace", wraps=orchestrator.os.replace
            ) as replace_mock:
                status, diagnostic = self._run_fixture_export(project, home, target)

            self.assertEqual(status, 1)
            self.assertEqual(fsync_file_types, [True])
            self.assertIn("manifest could not be staged or published safely", diagnostic)
            self.assertNotIn("private file fsync fixture failure", diagnostic)
            self.assertNotIn(str(project), diagnostic)
            self.assertEqual(replace_mock.call_count, 0)
            self.assertEqual(target.read_bytes(), original_manifest)
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
            self.assertEqual(list(project.glob(".sava-stage-*")), [])

    def test_backup_directory_fsync_failure_preserves_previous_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            project, home, target = self._fixture_export_paths(Path(temp_dir))
            target.write_bytes(b"previous manifest")
            original = orchestrator.os.fsync

            def fail_backup(fd: int) -> None:
                if stat.S_ISDIR(os.fstat(fd).st_mode):
                    raise OSError("archive failure")
                original(fd)

            with mock.patch.object(orchestrator.os, "fsync", side_effect=fail_backup):
                status, _ = self._run_fixture_export(project, home, target)
            self.assertEqual(status, 1)
            self.assertEqual(target.read_bytes(), b"previous manifest")
            self.assertEqual(list(project.glob(".sava-stage-*")), [])

    def test_directory_fsync_failure_keeps_successful_publication(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            project, home, target = self._fixture_export_paths(Path(temp_dir))
            target.write_bytes(b"previous manifest fixture\n")
            target.chmod(0o600)
            original_fsync = orchestrator.os.fsync
            original_fstat = orchestrator.os.fstat
            fsync_descriptor_types: list[str] = []

            def fail_directory_fsync(descriptor: int) -> None:
                mode = original_fstat(descriptor).st_mode
                if stat.S_ISDIR(mode):
                    if not os.path.samestat(original_fstat(descriptor), project.stat()):
                        fsync_descriptor_types.append("archive")
                        return original_fsync(descriptor)
                    fsync_descriptor_types.append("directory")
                    raise OSError("private directory fsync fixture failure")
                fsync_descriptor_types.append("file")
                original_fsync(descriptor)

            with mock.patch.object(orchestrator.os, "fsync", side_effect=fail_directory_fsync):
                status, diagnostic = self._run_fixture_export(project, home, target)

            self.assertEqual(status, 0)
            self.assertEqual(fsync_descriptor_types, ["file", "file", "archive", "directory"])
            self.assertNotIn("private directory fsync fixture failure", diagnostic)
            self.assertIn("Export terminé.", diagnostic)
            manifest = orchestrator._parse_manifest(target.read_bytes())
            self.assertEqual(manifest["modules"]["node"], {"npm": ["typescript"]})
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
            self.assertEqual(list(project.glob(".sava-stage-*")), [])


if __name__ == "__main__":
    unittest.main()
