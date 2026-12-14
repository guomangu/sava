from __future__ import annotations

import contextlib
import io
import json
import os
import runpy
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

PROJECT_ROOT = Path(__file__).resolve().parents[2]
CLI_PATH = PROJECT_ROOT / "scripts" / "lib" / "dotfiles_engine.py"
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scripts.lib import orchestrator  # noqa: E402

MAX_MANIFEST_BYTES = 16 * 1024 * 1024
GENERIC_FAILURE = "sava: dotfile operation could not be completed safely"
TARGET_RELATIVE = ".config/sava-test.conf"


class DotfilesCliManifestTests(unittest.TestCase):
    """Exercise the standalone CLI using only temporary manifests and HOME."""

    def _fixture(self):
        temporary = tempfile.TemporaryDirectory()
        base = Path(temporary.name)
        home = base / "home"
        home.mkdir()
        sync_path = base / "sync.toml"
        sync_path.write_text(
            '[dotfiles]\n'
            f'allow = ["{TARGET_RELATIVE}"]\n'
            'deny = []\n'
            'max_file_bytes = 1048576\n'
            '[paths]\n'
            'backup_root = "{{HOME}}/.local/state/sava/backups"\n',
            encoding="utf-8",
        )
        rules_path = base / "sanitize-rules.toml"
        rules_path.write_text(
            '[identity]\n'
            'normalize_home_paths = true\n'
            'exclude_source_username = false\n'
            'exclude_source_hostname = false\n'
            'exclude_git_email = false\n',
            encoding="utf-8",
        )
        return temporary, base, home, sync_path, rules_path

    @staticmethod
    def _environment(home: Path) -> dict[str, str]:
        # Use a minimal environment so the CLI cannot consult the real user's
        # HOME or configuration. Fedora detection is supplied explicitly.
        return {
            "HOME": str(home),
            "USER": "sava-test",
            "TARGET_FEDORA_VERSION": "45",
            "LC_ALL": "C.UTF-8",
        }

    def _run_cli(
        self,
        base: Path,
        home: Path,
        sync_path: Path,
        rules_path: Path,
        manifest: Path,
        *,
        dry_run: bool = True,
        timeout: float = 5,
        environment: dict[str, str] | None = None,
    ):
        command = [
            sys.executable,
            str(CLI_PATH),
            "--apply",
            str(manifest),
            "--home",
            str(home),
            "--sync",
            str(sync_path),
            "--rules",
            str(rules_path),
        ]
        if dry_run:
            command.append("--dry-run")
        process_environment = self._environment(home)
        if environment:
            process_environment.update(environment)
        return subprocess.run(
            command,
            cwd=base,
            env=process_environment,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )

    @staticmethod
    def _manifest(path: Path, value: object) -> None:
        path.write_text(json.dumps(value, separators=(",", ":")), encoding="utf-8")

    @staticmethod
    def _seed_destination(home: Path) -> tuple[Path, bytes]:
        destination = home / TARGET_RELATIVE
        destination.parent.mkdir(parents=True)
        original = b"old = true\n"
        destination.write_bytes(original)
        return destination, original

    def _assert_generic_refusal(
        self,
        result,
        *,
        base: Path,
        home: Path,
        destination: Path,
        original: bytes,
    ) -> None:
        self.assertEqual(2, result.returncode)
        self.assertEqual("", result.stdout)
        self.assertEqual(f"{GENERIC_FAILURE}\n", result.stderr)
        self.assertNotIn(str(base), result.stderr)
        self.assertEqual(original, destination.read_bytes())
        self.assertFalse((home / ".local/state/sava/backups").exists())
        self.assertEqual([], list(base.rglob("RESTORE_REPORT.md")))

    def test_exact_16_mib_manifest_is_accepted_in_dry_run(self) -> None:
        temporary, base, home, sync_path, rules_path = self._fixture()
        with temporary:
            manifest = base / "manifest.json"
            contents = b"[]" + b" " * (MAX_MANIFEST_BYTES - 2)
            self.assertEqual(MAX_MANIFEST_BYTES, len(contents))
            manifest.write_bytes(contents)

            result = self._run_cli(base, home, sync_path, rules_path, manifest)

            self.assertEqual(0, result.returncode, result.stderr)
            self.assertEqual("[]\n", result.stdout)
            self.assertEqual("", result.stderr)
            self.assertFalse((home / TARGET_RELATIVE).exists())
            self.assertFalse((home / ".local/state/sava/backups").exists())

    def test_16_mib_plus_one_is_rejected_before_json_parser_runs(self) -> None:
        temporary, base, home, sync_path, rules_path = self._fixture()
        with temporary:
            destination, original = self._seed_destination(home)
            manifest = base / "manifest.json"
            # Invalid JSON makes the parser-spy meaningful: the size guard must
            # reject the file before any attempt to decode its contents.
            manifest.write_bytes(b"!" + b" " * MAX_MANIFEST_BYTES)
            self.assertEqual(MAX_MANIFEST_BYTES + 1, manifest.stat().st_size)
            arguments = [
                str(CLI_PATH),
                "--apply",
                str(manifest),
                "--home",
                str(home),
                "--sync",
                str(sync_path),
                "--rules",
                str(rules_path),
                "--dry-run",
            ]
            stdout = io.StringIO()
            stderr = io.StringIO()
            script_dir = str(CLI_PATH.parent)
            sys.path.insert(0, script_dir)
            try:
                with mock.patch.object(sys, "argv", arguments):
                    with mock.patch("json.loads", side_effect=AssertionError("JSON parser called")) as loads:
                        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                            with self.assertRaises(SystemExit) as raised:
                                runpy.run_path(str(CLI_PATH), run_name="__main__")
                        self.assertEqual(2, raised.exception.code)
                        loads.assert_not_called()
            finally:
                sys.path.remove(script_dir)
            self._assert_generic_refusal(
                type("Result", (), {
                    "returncode": raised.exception.code,
                    "stdout": stdout.getvalue(),
                    "stderr": stderr.getvalue(),
                })(),
                base=base,
                home=home,
                destination=destination,
                original=original,
            )

    def test_depth_128_is_accepted_and_129_is_rejected(self) -> None:
        temporary, base, home, sync_path, rules_path = self._fixture()
        with temporary:
            entry = {"path": TARGET_RELATIVE, "content": "value = true\n"}
            accepted_nested: object = None
            for _ in range(127):
                accepted_nested = [accepted_nested]
            accepted = base / "depth-128.json"
            self._manifest(accepted, {"dotfiles": [entry], "extra": accepted_nested})

            accepted_result = self._run_cli(base, home, sync_path, rules_path, accepted)

            self.assertEqual(0, accepted_result.returncode, accepted_result.stderr)
            self.assertIn('"status": "WOULD_CREATE"', accepted_result.stdout)
            self.assertFalse((home / TARGET_RELATIVE).exists())

            destination, original = self._seed_destination(home)
            rejected_nested: object = None
            for _ in range(128):
                rejected_nested = [rejected_nested]
            rejected = base / "depth-129.json"
            self._manifest(rejected, {"dotfiles": [entry], "extra": rejected_nested})

            rejected_result = self._run_cli(base, home, sync_path, rules_path, rejected)

            self._assert_generic_refusal(
                rejected_result,
                base=base,
                home=home,
                destination=destination,
                original=original,
            )

    def test_duplicate_json_keys_are_rejected_without_effects(self) -> None:
        temporary, base, home, sync_path, rules_path = self._fixture()
        with temporary:
            destination, original = self._seed_destination(home)
            manifest = base / "duplicate.json"
            manifest.write_text(
                '{"dotfiles":[{"path":".config/sava-test.conf",'
                '"content":"new = true\\n"}],"dotfiles":[]}',
                encoding="utf-8",
            )

            result = self._run_cli(base, home, sync_path, rules_path, manifest)

            self._assert_generic_refusal(
                result,
                base=base,
                home=home,
                destination=destination,
                original=original,
            )

    def test_invalid_utf8_is_rejected_without_effects(self) -> None:
        temporary, base, home, sync_path, rules_path = self._fixture()
        with temporary:
            destination, original = self._seed_destination(home)
            manifest = base / "invalid-utf8.json"
            manifest.write_bytes(b'{"dotfiles":[]}\xff')

            result = self._run_cli(base, home, sync_path, rules_path, manifest)

            self._assert_generic_refusal(
                result,
                base=base,
                home=home,
                destination=destination,
                original=original,
            )

    def test_fifo_manifest_is_rejected_without_blocking_or_effects(self) -> None:
        temporary, base, home, sync_path, rules_path = self._fixture()
        with temporary:
            destination, original = self._seed_destination(home)
            manifest = base / "manifest.fifo"
            if not hasattr(os, "mkfifo"):
                self.skipTest("FIFO fixtures are not supported on this platform")
            os.mkfifo(manifest)

            result = self._run_cli(base, home, sync_path, rules_path, manifest)

            self._assert_generic_refusal(
                result,
                base=base,
                home=home,
                destination=destination,
                original=original,
            )

    def test_final_symlink_manifest_is_rejected_without_effects(self) -> None:
        temporary, base, home, sync_path, rules_path = self._fixture()
        with temporary:
            destination, original = self._seed_destination(home)
            actual = base / "actual.json"
            self._manifest(actual, [])
            manifest = base / "linked.json"
            manifest.symlink_to(actual)

            result = self._run_cli(base, home, sync_path, rules_path, manifest)

            self._assert_generic_refusal(
                result,
                base=base,
                home=home,
                destination=destination,
                original=original,
            )

    def test_parent_symlink_manifest_is_rejected_without_effects(self) -> None:
        temporary, base, home, sync_path, rules_path = self._fixture()
        with temporary:
            destination, original = self._seed_destination(home)
            actual_dir = base / "actual-dir"
            actual_dir.mkdir()
            actual = actual_dir / "manifest.json"
            self._manifest(actual, [])
            parent_link = base / "linked-dir"
            parent_link.symlink_to(actual_dir, target_is_directory=True)
            manifest = parent_link / "manifest.json"

            result = self._run_cli(base, home, sync_path, rules_path, manifest)

            self._assert_generic_refusal(
                result,
                base=base,
                home=home,
                destination=destination,
                original=original,
            )

    def test_missing_o_nofollow_is_a_generic_refusal(self) -> None:
        temporary, base, home, sync_path, rules_path = self._fixture()
        with temporary:
            destination, original = self._seed_destination(home)
            manifest = base / "manifest.json"
            self._manifest(manifest, [])
            shim_directory = base / "python-shim"
            shim_directory.mkdir()
            (shim_directory / "sitecustomize.py").write_text(
                "import argparse, datetime, errno, fnmatch, json, os, pathlib, shutil, socket, stat, tempfile, typing\n"
                "os.O_NOFOLLOW = None\n",
                encoding="utf-8",
            )
            result = self._run_cli(
                base,
                home,
                sync_path,
                rules_path,
                manifest,
                environment={"PYTHONPATH": str(shim_directory)},
            )

            self._assert_generic_refusal(
                result,
                base=base,
                home=home,
                destination=destination,
                original=original,
            )

    def test_import_limit_override_cannot_exceed_16_mib(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            manifest = Path(temp_dir) / "manifest.json"
            prefix = b'{"schema_version":1,"source":{},"modules":{},"dotfiles":[]}'
            contents = prefix + b" " * (MAX_MANIFEST_BYTES + 1 - len(prefix))
            self.assertEqual(MAX_MANIFEST_BYTES + 1, len(contents))
            manifest.write_bytes(contents)
            sync = {"runtime": {"max_manifest_bytes": MAX_MANIFEST_BYTES + 1024}}

            with mock.patch("scripts.lib.orchestrator.parse_json_bytes") as parse_json:
                with self.assertRaises(orchestrator.OrchestratorError) as raised:
                    orchestrator._load_manifest_file(manifest, sync, {})

            parse_json.assert_not_called()
            self.assertNotIn(str(manifest), str(raised.exception))

    def test_successful_apply_uses_only_the_temporary_home(self) -> None:
        temporary, base, home, sync_path, rules_path = self._fixture()
        with temporary:
            destination, _original = self._seed_destination(home)
            manifest = base / "apply.json"
            self._manifest(
                manifest,
                [{"path": TARGET_RELATIVE, "content": "value = true\n", "mode": 0o600}],
            )

            result = self._run_cli(
                base,
                home,
                sync_path,
                rules_path,
                manifest,
                dry_run=False,
            )

            self.assertEqual(0, result.returncode, result.stderr)
            self.assertIn('"status": "APPLIED"', result.stdout)
            self.assertEqual(b"value = true\n", destination.read_bytes())
            backup_root = home / ".local/state/sava/backups"
            backups = list(backup_root.rglob(TARGET_RELATIVE.split("/")[-1]))
            self.assertEqual(1, len(backups))
            self.assertEqual(b"old = true\n", backups[0].read_bytes())
            self.assertTrue(home.is_relative_to(base))


if __name__ == "__main__":
    unittest.main()
