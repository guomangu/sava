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

from scripts.lib import orchestrator  # noqa: E402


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


if __name__ == "__main__":
    unittest.main()
