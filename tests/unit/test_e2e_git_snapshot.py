from __future__ import annotations

import subprocess
import io
import os
import shutil
import tarfile
import tempfile
import unittest
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[2]
SNAPSHOT_CHECK = PROJECT_ROOT / "tests" / "e2e" / "git_snapshot.sh"


def _git(root: Path, *arguments: str) -> str:
    return subprocess.check_output(
        ["git", "-C", str(root), *arguments],
        text=True,
        stderr=subprocess.DEVNULL,
    ).strip()


class E2EGitSnapshotTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.root = Path(self.temp_dir.name) / "fixture"
        self.root.mkdir()
        _git(self.root, "init", "--quiet")
        _git(self.root, "config", "user.name", "Sava test")
        _git(self.root, "config", "user.email", "sava-test@example.invalid")
        (self.root / ".gitignore").write_text(
            "/sava-manifest.json\n/RESTORE_REPORT.md\n__pycache__/\n*.py[cod]\n",
            encoding="utf-8",
        )
        (self.root / ".gitattributes").write_text(
            "/sava-manifest.json export-ignore\n/RESTORE_REPORT.md export-ignore\n",
            encoding="utf-8",
        )
        (self.root / "tracked.txt").write_text("committed fixture\n", encoding="utf-8")
        _git(self.root, "add", ".gitignore", ".gitattributes", "tracked.txt")
        _git(self.root, "commit", "--quiet", "-m", "fixture")

    def _check(self) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [str(SNAPSHOT_CHECK), str(self.root)],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )

    def test_clean_tree_ignores_manifest_and_returns_full_commit(self) -> None:
        (self.root / "sava-manifest.json").write_text("private fixture\n", encoding="utf-8")
        expected = _git(self.root, "rev-parse", "HEAD")

        result = self._check()

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), expected)
        self.assertEqual(len(result.stdout.strip()), len(expected))

    def test_refuses_unstaged_tracked_changes_without_echoing_paths(self) -> None:
        path = self.root / "tracked.txt"
        path.write_text("uncommitted fixture\n", encoding="utf-8")

        result = self._check()

        self.assertEqual(result.returncode, 1)
        self.assertIn("uncommitted changes", result.stderr)
        self.assertNotIn("tracked.txt", result.stderr)

    def test_refuses_staged_changes_without_echoing_paths(self) -> None:
        path = self.root / "tracked.txt"
        path.write_text("staged fixture\n", encoding="utf-8")
        _git(self.root, "add", "tracked.txt")

        result = self._check()

        self.assertEqual(result.returncode, 1)
        self.assertIn("uncommitted changes", result.stderr)
        self.assertNotIn("tracked.txt", result.stderr)

    def test_refuses_untracked_files_without_echoing_paths(self) -> None:
        path = self.root / "private-fixture-name.txt"
        path.write_text("untracked fixture\n", encoding="utf-8")

        result = self._check()

        self.assertEqual(result.returncode, 1)
        self.assertIn("uncommitted changes", result.stderr)
        self.assertNotIn(path.name, result.stderr)

    def test_runner_stops_before_podman_when_dirty_and_accepts_ignored_artifacts(self) -> None:
        e2e_dir = self.root / "tests" / "e2e"
        e2e_dir.mkdir(parents=True)
        for source in (PROJECT_ROOT / "tests" / "e2e" / "run_e2e.sh", SNAPSHOT_CHECK):
            target = e2e_dir / source.name
            shutil.copy2(source, target)
        _git(self.root, "add", "tests/e2e/run_e2e.sh", "tests/e2e/git_snapshot.sh")
        _git(self.root, "commit", "--quiet", "-m", "fixture E2E runner")
        runner = e2e_dir / "run_e2e.sh"

        outside = Path(self.temp_dir.name)
        fake_bin = outside / "fake-bin"
        fake_bin.mkdir()
        trace = outside / "podman-calls.log"
        e2e_tmp = outside / "e2e-tmp"
        e2e_tmp.mkdir()
        fake_podman = fake_bin / "podman"
        fake_podman.write_text(
            "#!/bin/sh\n"
            "printf '%s\\n' \"$*\" >> \"$SAVA_PODMAN_TRACE\"\n"
            "if [ \"$1\" = info ]; then printf 'true\\n'; exit 0; fi\n"
            "if [ \"$1\" = unshare ]; then printf 'fake namespace error\\n' >&2; exit \"${SAVA_PODMAN_UNSHARE_STATUS:-0}\"; fi\n"
            "if [ \"$1\" = container ] && [ \"$2\" = exists ]; then exit 1; fi\n"
            "if [ \"$1\" = image ] && [ \"$2\" = exists ]; then exit 1; fi\n"
            "if [ \"$1\" = pull ]; then exit 42; fi\n"
            "exit 0\n",
            encoding="utf-8",
        )
        fake_podman.chmod(0o700)
        environment = os.environ.copy()
        environment.update(
            {
                "PATH": str(fake_bin) + os.pathsep + os.defpath,
                "SAVA_PODMAN_TRACE": str(trace),
                "TMPDIR": str(e2e_tmp),
            }
        )

        untracked = self.root / "private-fixture-name.txt"
        untracked.write_text("untracked\n", encoding="utf-8")
        dirty_result = subprocess.run(
            [str(runner)],
            cwd=self.root,
            env=environment,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(dirty_result.returncode, 1)
        self.assertIn("uncommitted changes", dirty_result.stderr)
        self.assertNotIn(untracked.name, dirty_result.stderr)
        self.assertFalse(trace.exists(), "dirty runner invoked Podman before refusing")
        untracked.unlink()

        # A Podman binary can report rootless mode while user-namespace
        # creation still fails. Treat this as a prerequisite skip before any
        # image pull/build/run, and do not echo Podman's raw diagnostic.
        environment["SAVA_PODMAN_UNSHARE_STATUS"] = "1"
        namespace_result = subprocess.run(
            [str(runner)],
            cwd=self.root,
            env=environment,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(namespace_result.returncode, 77, namespace_result.stderr)
        self.assertIn("E2E SKIPPED: Rootless Podman cannot create a user namespace.", namespace_result.stderr)
        self.assertNotIn("fake namespace error", namespace_result.stderr)
        namespace_calls = trace.read_text(encoding="utf-8").splitlines()
        self.assertEqual(
            namespace_calls,
            ["info --format {{.Host.Security.Rootless}}", "unshare true"],
        )
        self.assertEqual(list(e2e_tmp.iterdir()), [], "preflight created E2E temp data before skipping")
        trace.unlink()
        environment.pop("SAVA_PODMAN_UNSHARE_STATUS")

        # Ordinary generated artifacts remain ignored and do not make a clean
        # source tree fail the guard.
        manifest = self.root / "sava-manifest.json"
        report = self.root / "RESTORE_REPORT.md"
        manifest.write_text("private manifest fixture\n", encoding="utf-8")
        report.write_text("fixture report\n", encoding="utf-8")
        clean_result = subprocess.run(
            [str(runner)],
            cwd=self.root,
            env=environment,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(clean_result.returncode, 42, clean_result.stderr)
        calls = trace.read_text(encoding="utf-8").splitlines()
        self.assertEqual(calls[0], "info --format {{.Host.Security.Rootless}}")
        self.assertEqual(calls[1], "unshare true")
        self.assertEqual(calls[2], "pull registry.fedoraproject.org/fedora:44")

        # A forced-added artifact exercises the archive exclusion even though
        # normal generated files should stay ignored and untracked.
        _git(self.root, "add", "-f", "sava-manifest.json", "RESTORE_REPORT.md")
        _git(self.root, "commit", "--quiet", "-m", "fixture generated artifacts")
        commit = _git(self.root, "rev-parse", "HEAD")
        archive = subprocess.check_output(
            ["git", "-C", str(self.root), "archive", "--format=tar", commit]
        )
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:") as tar:
            names = set(tar.getnames())
        self.assertNotIn("sava-manifest.json", names)
        self.assertNotIn("RESTORE_REPORT.md", names)

    def test_runner_cleans_tmp_when_chmod_fails_before_fixture_names_exist(self) -> None:
        e2e_dir = self.root / "tests" / "e2e"
        e2e_dir.mkdir(parents=True)
        for source in (PROJECT_ROOT / "tests" / "e2e" / "run_e2e.sh", SNAPSHOT_CHECK):
            target = e2e_dir / source.name
            shutil.copy2(source, target)
        _git(self.root, "add", "tests/e2e/run_e2e.sh", "tests/e2e/git_snapshot.sh")
        _git(self.root, "commit", "--quiet", "-m", "fixture E2E runner")
        runner = e2e_dir / "run_e2e.sh"

        outside = Path(self.temp_dir.name)
        fake_bin = outside / "fake-bin"
        fake_bin.mkdir()
        podman_trace = outside / "podman-calls.log"
        chmod_trace = outside / "chmod-target.log"
        e2e_tmp = outside / "private-tmp-parent"
        e2e_tmp.mkdir()

        fake_podman = fake_bin / "podman"
        fake_podman.write_text(
            "#!/bin/sh\n"
            "printf '%s\\n' \"$*\" >> \"$SAVA_PODMAN_TRACE\"\n"
            "if [ \"$1\" = info ]; then printf 'true\\n'; exit 0; fi\n"
            "if [ \"$1\" = unshare ]; then exit 0; fi\n"
            "exit 91\n",
            encoding="utf-8",
        )
        fake_podman.chmod(0o700)

        fake_chmod = fake_bin / "chmod"
        fake_chmod.write_text(
            "#!/bin/sh\n"
            "printf '%s\\n' \"$2\" > \"$SAVA_CHMOD_TRACE\"\n"
            "exit 73\n",
            encoding="utf-8",
        )
        fake_chmod.chmod(0o700)

        environment = os.environ.copy()
        environment.update(
            {
                "PATH": str(fake_bin) + os.pathsep + os.defpath,
                "SAVA_PODMAN_TRACE": str(podman_trace),
                "SAVA_CHMOD_TRACE": str(chmod_trace),
                "TMPDIR": str(e2e_tmp),
            }
        )
        result = subprocess.run(
            [str(runner)],
            cwd=self.root,
            env=environment,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )

        self.assertEqual(result.returncode, 73, result.stderr)
        self.assertNotIn("E2E PASS", result.stdout + result.stderr)
        self.assertNotIn(str(e2e_tmp), result.stdout + result.stderr)
        created_tmp = Path(chmod_trace.read_text(encoding="utf-8").strip())
        self.assertTrue(created_tmp.is_relative_to(e2e_tmp))
        self.assertFalse(created_tmp.exists(), "EXIT cleanup left the chmod-failure temp directory")
        self.assertEqual(list(e2e_tmp.iterdir()), [])
        self.assertEqual(
            podman_trace.read_text(encoding="utf-8").splitlines(),
            ["info --format {{.Host.Security.Rootless}}", "unshare true"],
            "cleanup must skip Podman probes while fixture names are still empty",
        )

    def test_runner_cleans_partial_context_when_mkdir_fails(self) -> None:
        e2e_dir = self.root / "tests" / "e2e"
        e2e_dir.mkdir(parents=True)
        for source in (PROJECT_ROOT / "tests" / "e2e" / "run_e2e.sh", SNAPSHOT_CHECK):
            target = e2e_dir / source.name
            shutil.copy2(source, target)
        _git(self.root, "add", "tests/e2e/run_e2e.sh", "tests/e2e/git_snapshot.sh")
        _git(self.root, "commit", "--quiet", "-m", "fixture E2E runner")
        runner = e2e_dir / "run_e2e.sh"

        outside = Path(self.temp_dir.name)
        fake_bin = outside / "fake-bin"
        fake_bin.mkdir()
        podman_trace = outside / "podman-calls.log"
        mkdir_trace = outside / "mkdir-path.log"
        e2e_tmp = outside / "private-tmp-parent"
        e2e_tmp.mkdir()

        fake_podman = fake_bin / "podman"
        fake_podman.write_text(
            "#!/bin/sh\n"
            "printf '%s\\n' \"$*\" >> \"$SAVA_PODMAN_TRACE\"\n"
            "if [ \"$1\" = info ]; then printf 'true\\n'; exit 0; fi\n"
            "if [ \"$1\" = unshare ]; then exit 0; fi\n"
            "if [ \"$1\" = container ] && [ \"$2\" = exists ]; then exit 1; fi\n"
            "if [ \"$1\" = image ] && [ \"$2\" = exists ]; then exit 1; fi\n"
            "exit 91\n",
            encoding="utf-8",
        )
        fake_podman.chmod(0o700)

        fake_mkdir = fake_bin / "mkdir"
        fake_mkdir.write_text(
            "#!/bin/sh\n"
            "if [ \"$1\" = -p ] && [ -n \"${2:-}\" ] && [ -n \"${3:-}\" ]; then\n"
            "  /usr/bin/mkdir -p -- \"$2\"\n"
            "  printf '%s\\n' \"$2\" > \"$SAVA_MKDIR_TRACE\"\n"
            "  printf 'Synthetic mkdir fixture failure after creating the first path.\\n' >&2\n"
            "  exit 73\n"
            "fi\n"
            "exit 74\n",
            encoding="utf-8",
        )
        fake_mkdir.chmod(0o700)

        environment = os.environ.copy()
        environment.update(
            {
                "PATH": str(fake_bin) + os.pathsep + os.defpath,
                "SAVA_PODMAN_TRACE": str(podman_trace),
                "SAVA_MKDIR_TRACE": str(mkdir_trace),
                "TMPDIR": str(e2e_tmp),
            }
        )
        result = subprocess.run(
            [str(runner)],
            cwd=self.root,
            env=environment,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )

        output = result.stdout + result.stderr
        self.assertEqual(result.returncode, 73, result.stderr)
        self.assertIn("Synthetic mkdir fixture failure", output)
        self.assertNotIn("E2E PASS", output)
        self.assertNotIn(str(e2e_tmp), output)

        created_context = Path(mkdir_trace.read_text(encoding="utf-8").strip())
        self.assertEqual(created_context.name, "context")
        temp_root = created_context.parent
        self.assertTrue(temp_root.is_relative_to(e2e_tmp))
        self.assertFalse(created_context.exists(), "EXIT cleanup left the partial context directory")
        self.assertFalse((temp_root / "transfer").exists(), "fixture should fail before transfer creation")
        self.assertFalse(temp_root.exists(), "EXIT cleanup left the E2E temporary root")
        self.assertEqual(list(e2e_tmp.iterdir()), [], "EXIT cleanup left temporary artifacts")

        podman_calls = podman_trace.read_text(encoding="utf-8").splitlines()
        self.assertEqual(podman_calls[:2], ["info --format {{.Host.Security.Rootless}}", "unshare true"])
        self.assertFalse(
            any(line.startswith(("pull ", "build ", "run ")) for line in podman_calls),
            "runner invoked container operations after mkdir failed",
        )

    def _assert_runner_redacts_build_failure(self, failing_release: str) -> None:
        e2e_dir = self.root / "tests" / "e2e"
        e2e_dir.mkdir(parents=True)
        for source in (PROJECT_ROOT / "tests" / "e2e" / "run_e2e.sh", SNAPSHOT_CHECK):
            target = e2e_dir / source.name
            shutil.copy2(source, target)
        _git(self.root, "add", "tests/e2e/run_e2e.sh", "tests/e2e/git_snapshot.sh")
        _git(self.root, "commit", "--quiet", "-m", "fixture E2E runner")
        runner = e2e_dir / "run_e2e.sh"

        outside = Path(self.temp_dir.name)
        fake_bin = outside / "fake-bin"
        fake_bin.mkdir()
        trace = outside / "podman-calls.log"
        root_trace = outside / "tmp-roots.log"
        state = outside / "podman-state"
        images = state / "images"
        images.mkdir(parents=True)

        real_tmp_parent = outside / "physical-tmp-root"
        real_tmp_parent.mkdir()
        alias_tmp_parent = outside / "logical-[x]-tmp-root"
        alias_tmp_parent.symlink_to(real_tmp_parent, target_is_directory=True)

        fake_podman = fake_bin / "podman"
        fake_podman.write_text(
            "#!/bin/sh\n"
            "set -eu\n"
            "printf '%s\\n' \"$*\" >> \"$SAVA_PODMAN_TRACE\"\n"
            "if [ \"$1\" = info ]; then printf 'true\\n'; exit 0; fi\n"
            "if [ \"$1\" = unshare ]; then exit 0; fi\n"
            "if [ \"$1\" = pull ]; then exit 0; fi\n"
            "if [ \"$1\" = container ] && [ \"$2\" = exists ]; then exit 1; fi\n"
            "if [ \"$1\" = image ] && [ \"$2\" = exists ]; then\n"
            "  marker=$(printf '%s' \"$3\" | tr '/:' '__')\n"
            "  [ -f \"$SAVA_PODMAN_STATE/images/$marker\" ]\n"
            "  exit $?\n"
            "fi\n"
            "if [ \"$1\" = image ] && [ \"$2\" = rm ]; then\n"
            "  marker=$(printf '%s' \"$4\" | tr '/:' '__')\n"
            "  rm -f -- \"$SAVA_PODMAN_STATE/images/$marker\"\n"
            "  exit 0\n"
            "fi\n"
            "if [ \"$1\" = build ]; then\n"
            "  tag=; previous=; context=\n"
            "  for arg do\n"
            "    if [ \"$previous\" = tag ]; then tag=$arg; previous=; continue; fi\n"
            "    if [ \"$arg\" = --tag ]; then previous=tag; fi\n"
            "    context=$arg\n"
            "  done\n"
            "  marker=$(printf '%s' \"$tag\" | tr '/:' '__')\n"
            "  : > \"$SAVA_PODMAN_STATE/images/$marker\"\n"
            "  case \"$tag\" in *:f44) image=f44 ;; *:f45) image=f45 ;; *) image=unknown ;; esac\n"
            "  tmp_root=${context%/context}\n"
            "  resolved_root=$(readlink -f -- \"$tmp_root\")\n"
            "  printf '%s\\n%s\\n' \"$tmp_root\" \"$resolved_root\" >> \"$SAVA_TMP_ROOT_TRACE\"\n"
            "  if [ \"$SAVA_BUILD_FAIL\" = \"$image\" ]; then\n"
            "    printf 'Synthetic diagnostic: Fedora %s build failed for fixture-package.\\n' \"$image\" >&2\n"
            "    printf 'temporary build context %s resolves to %s\\n' \"$tmp_root\" \"$resolved_root\" >&2\n"
            "    exit 42\n"
            "  fi\n"
            "  exit 0\n"
            "fi\n"
            "exit 91\n",
            encoding="utf-8",
        )
        fake_podman.chmod(0o700)

        environment = os.environ.copy()
        environment.update(
            {
                "PATH": str(fake_bin) + os.pathsep + os.defpath,
                "SAVA_PODMAN_TRACE": str(trace),
                "SAVA_PODMAN_STATE": str(state),
                "SAVA_TMP_ROOT_TRACE": str(root_trace),
                "SAVA_BUILD_FAIL": failing_release,
                "TMPDIR": str(alias_tmp_parent),
            }
        )
        result = subprocess.run(
            [str(runner)],
            cwd=self.root,
            env=environment,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )

        self.assertEqual(result.returncode, 1, result.stderr)
        output = result.stdout + result.stderr
        self.assertIn(f"Synthetic diagnostic: Fedora {failing_release} build failed for fixture-package.", output)
        self.assertIn("temporary build context <TMP_ROOT> resolves to <TMP_ROOT>", output)
        self.assertIn(f"Could not build the Fedora {failing_release[-2:]} fixture image.", output)
        self.assertNotIn("E2E PASS", output)

        traced_roots = root_trace.read_text(encoding="utf-8").splitlines()
        self.assertGreaterEqual(len(traced_roots), 2)
        logical_root, resolved_root = traced_roots[-2:]
        self.assertTrue(logical_root.startswith(str(alias_tmp_parent)))
        self.assertNotEqual(logical_root, resolved_root, "fixture should exercise a symlinked TMPDIR")
        self.assertNotIn(str(alias_tmp_parent), output)
        self.assertNotIn(str(real_tmp_parent), output)
        self.assertNotIn(logical_root, output)
        self.assertNotIn(resolved_root, output)
        self.assertFalse(Path(logical_root).exists(), "EXIT cleanup left the logical TMP root")
        self.assertFalse(Path(resolved_root).exists(), "EXIT cleanup left the resolved TMP root")
        self.assertEqual(list(real_tmp_parent.iterdir()), [], "EXIT cleanup left E2E temp data")
        self.assertEqual(list(images.iterdir()), [], "EXIT cleanup left a temporary build image tag")

        podman_calls = trace.read_text(encoding="utf-8").splitlines()
        build_calls = [line for line in podman_calls if line.startswith("build ")]
        expected_builds = 1 if failing_release == "f44" else 2
        self.assertEqual(len(build_calls), expected_builds)
        self.assertFalse(any(line.startswith("run ") for line in podman_calls))
        self.assertTrue(any(line == "pull registry.fedoraproject.org/fedora:44" for line in podman_calls))
        self.assertTrue(any(line == "pull registry.fedoraproject.org/fedora:45" for line in podman_calls))

    def test_runner_redacts_tmp_roots_on_fedora_44_build_failure(self) -> None:
        self._assert_runner_redacts_build_failure("f44")

    def test_runner_redacts_tmp_roots_on_fedora_45_build_failure(self) -> None:
        self._assert_runner_redacts_build_failure("f45")


if __name__ == "__main__":
    unittest.main()
