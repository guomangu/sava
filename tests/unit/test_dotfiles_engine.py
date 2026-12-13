from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scripts.lib.dotfiles_engine import (  # noqa: E402
    DotfileEngineError,
    apply_files,
    collect_allowed_files,
)


class DotfilesEngineTests(unittest.TestCase):
    def test_collects_only_allowlisted_text_files(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir) / "home"
            (home / ".config").mkdir(parents=True)
            allowed = home / ".config" / "starship.toml"
            denied = home / ".config" / "unknown.toml"
            allowed.write_text("add_newline = false\n", encoding="utf-8")
            denied.write_text("private = true\n", encoding="utf-8")

            entries = collect_allowed_files(home, allowlist=[".config/starship.toml"])

            self.assertEqual(1, len(entries))
            self.assertEqual(".config/starship.toml", entries[0]["path"])
            self.assertEqual("add_newline = false\n", entries[0]["content"])
            self.assertNotIn("unknown.toml", repr(entries))

    def test_denylist_wins_even_if_the_path_was_explicitly_allowlisted(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            base = Path(temp_dir)
            home = base / "home"
            ssh_dir = home / ".ssh"
            ssh_dir.mkdir(parents=True)
            (ssh_dir / "id_ed25519").write_text("synthetic private key", encoding="utf-8")
            sync_path = base / "sync.toml"
            sync_path.write_text(
                '[dotfiles]\nallow = [".ssh/id_ed25519"]\ndeny = []\nmax_file_bytes = 1048576\n',
                encoding="utf-8",
            )
            skips: list[tuple[str, str]] = []

            entries = collect_allowed_files(
                home,
                allowlist=[".ssh/id_ed25519"],
                sync_path=sync_path,
                on_skip=lambda path, reason: skips.append((path, reason)),
            )

            self.assertEqual([], entries)
            self.assertTrue(skips)
            self.assertNotIn("synthetic private key", repr(skips))

    def test_skips_symlinks_binary_files_and_oversized_files(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            base = Path(temp_dir)
            home = base / "home"
            (home / ".config").mkdir(parents=True)
            outside = base / "outside.conf"
            outside.write_text("outside", encoding="utf-8")
            (home / ".config" / "starship.toml").symlink_to(outside)
            kitty = home / ".config" / "kitty"
            kitty.mkdir()
            (kitty / "kitty.conf").write_bytes(b"valid\x00binary")
            alacritty = home / ".config" / "alacritty"
            alacritty.mkdir()
            (alacritty / "alacritty.toml").write_text("x" * (1_048_576 + 1), encoding="utf-8")
            skips: list[tuple[str, str]] = []

            entries = collect_allowed_files(
                home,
                allowlist=[
                    ".config/starship.toml",
                    ".config/kitty/kitty.conf",
                    ".config/alacritty/alacritty.toml",
                ],
                on_skip=lambda path, reason: skips.append((path, reason)),
            )

            self.assertEqual([], entries)
            self.assertEqual(3, len(skips))
            self.assertNotIn("outside", repr(skips))

    def test_sensitive_content_is_skipped_without_leaking_value_to_warning(self) -> None:
        fake_token = "ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir) / "home"
            (home / ".config").mkdir(parents=True)
            (home / ".config" / "starship.toml").write_text(
                f"token={fake_token}\n", encoding="utf-8"
            )
            skips: list[tuple[str, str]] = []

            entries = collect_allowed_files(
                home,
                allowlist=[".config/starship.toml"],
                on_skip=lambda path, reason: skips.append((path, reason)),
            )

            self.assertNotIn(fake_token, repr(entries))
            self.assertTrue(skips)
            self.assertNotIn(fake_token, repr(skips))

    def test_apply_renders_home_and_backs_up_before_replacing(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            base = Path(temp_dir)
            home = base / "target-home"
            home.mkdir()
            destination = home / ".config" / "starship.toml"
            destination.parent.mkdir(parents=True)
            destination.write_text("old = true\n", encoding="utf-8")
            backup_root = home / ".local" / "state" / "sava" / "backups"
            entries = [
                {
                    "path": ".config/starship.toml",
                    "content": 'data_dir = "{{HOME}}/.local/share/app"\n',
                    "mode": 0o600,
                }
            ]

            result = apply_files(
                entries,
                home,
                backup_root=backup_root,
                allowlist=[".config/starship.toml"],
            )

            self.assertIn(str(home), destination.read_text(encoding="utf-8"))
            self.assertNotIn("{{HOME}}", destination.read_text(encoding="utf-8"))
            backups = list(backup_root.rglob("starship.toml"))
            self.assertTrue(backups)
            self.assertEqual("old = true\n", backups[0].read_text(encoding="utf-8"))
            self.assertTrue(result)

    def test_dry_run_does_not_create_destination_or_backup(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            base = Path(temp_dir)
            home = base / "target-home"
            home.mkdir()
            backup_root = base / "backups"
            entries = [{"path": ".config/starship.toml", "content": "ok = true\n"}]

            result = apply_files(
                entries,
                home,
                backup_root=backup_root,
                dry_run=True,
                allowlist=[".config/starship.toml"],
            )

            self.assertTrue(result)
            self.assertFalse((home / ".config/starship.toml").exists())
            self.assertFalse(backup_root.exists())

    def test_invalid_entry_rejects_batch_before_any_write(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir) / "target-home"
            home.mkdir()
            good = {"path": ".config/starship.toml", "content": "new = true\n"}
            traversal = {"path": "../outside.conf", "content": "escaped = true\n"}

            with self.assertRaises(DotfileEngineError):
                apply_files(
                    [good, traversal],
                    home,
                    allowlist=[".config/starship.toml"],
                )

            self.assertFalse((home / ".config/starship.toml").exists())
            self.assertFalse((home.parent / "outside.conf").exists())

    def test_target_symlink_cannot_escape_home(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            base = Path(temp_dir)
            home = base / "target-home"
            home.mkdir()
            outside = base / "outside"
            outside.mkdir()
            (home / ".config").symlink_to(outside, target_is_directory=True)

            with self.assertRaises(DotfileEngineError):
                apply_files(
                    [{"path": ".config/starship.toml", "content": "escaped = true\n"}],
                    home,
                    allowlist=[".config/starship.toml"],
                )

            self.assertFalse((outside / "starship.toml").exists())


if __name__ == "__main__":
    unittest.main()
