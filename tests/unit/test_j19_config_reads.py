from __future__ import annotations

import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scripts.lib.policy_config import (  # noqa: E402
    MAX_CONFIG_FILE_BYTES,
    PolicyConfigError,
    load_policy_toml,
    load_sync_config,
)
from scripts.lib.sanitizer import SanitizationError, load_rules  # noqa: E402
from scripts.modules.go_and_langs import _mise_config_tools  # noqa: E402


def _padded_toml(base: bytes, size: int) -> bytes:
    if len(base) > size:
        raise ValueError("base document exceeds fixture size")
    return base + b"#" * (size - len(base))


class BoundedPolicyConfigReadTests(unittest.TestCase):
    def test_exact_byte_limit_is_accepted(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "policy.toml"
            path.write_bytes(_padded_toml(b"value = 7\n", 32))

            self.assertEqual(load_policy_toml(path, max_bytes=32), {"value": 7})

    def test_oversize_document_is_rejected_before_toml_parser(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "policy.toml"
            path.write_bytes(_padded_toml(b"value = 7\n", 33))

            with patch("scripts.lib.policy_config.parse_toml_bytes") as parse_toml:
                with self.assertRaises(PolicyConfigError) as raised:
                    load_policy_toml(path, max_bytes=32)

            parse_toml.assert_not_called()
            self.assertNotIn(str(path), str(raised.exception))

    def test_symlink_is_rejected_without_disclosing_target(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            target = root / "target.toml"
            link = root / "policy.toml"
            target.write_text("value = 7\n", encoding="utf-8")
            link.symlink_to(target)

            with self.assertRaises(PolicyConfigError) as raised:
                load_policy_toml(link)

            self.assertNotIn(str(target), str(raised.exception))

    @unittest.skipUnless(hasattr(os, "symlink"), "requires symlink support")
    def test_symlinked_parent_directory_is_rejected_before_toml_parse(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            external_dir = root / "external"
            external_dir.mkdir()
            (external_dir / "sync.toml").write_text(
                "[runtime]\nmax_config_file_bytes = 1048576\n",
                encoding="utf-8",
            )
            linked_parent = root / "config-link"
            try:
                linked_parent.symlink_to(external_dir, target_is_directory=True)
            except (OSError, NotImplementedError):
                self.skipTest("directory symlinks are unavailable")

            with patch("scripts.lib.policy_config.parse_toml_bytes") as parse_toml:
                with self.assertRaises(PolicyConfigError):
                    load_sync_config(linked_parent / "sync.toml")

            parse_toml.assert_not_called()

    def test_directory_is_rejected_as_non_regular_file(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            with self.assertRaises(PolicyConfigError):
                load_policy_toml(Path(temp_dir))

    @unittest.skipUnless(hasattr(os, "mkfifo") and hasattr(os, "O_NONBLOCK"), "requires POSIX FIFO")
    def test_fifo_is_rejected_without_blocking(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            fifo = Path(temp_dir) / "policy.toml"
            os.mkfifo(fifo)
            failures: list[BaseException] = []
            finished = threading.Event()

            def read_fifo() -> None:
                try:
                    load_policy_toml(fifo)
                except BaseException as exc:  # captured for assertion in the test thread
                    failures.append(exc)
                finally:
                    finished.set()

            reader = threading.Thread(target=read_fifo, daemon=True)
            reader.start()
            reader.join(timeout=1.0)
            if reader.is_alive():
                # Release a buggy blocking open so the test process cannot leak a thread.
                try:
                    descriptor = os.open(fifo, os.O_WRONLY | os.O_NONBLOCK)
                except OSError:
                    pass
                else:
                    os.close(descriptor)
                reader.join(timeout=1.0)

            self.assertTrue(finished.is_set(), "opening a FIFO policy file must not block")
            self.assertEqual(len(failures), 1)
            self.assertIsInstance(failures[0], PolicyConfigError)

    def test_sync_config_bootstrap_and_declared_limit_are_enforced_for_rules(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            sync_path = root / "sync.toml"
            rules_path = root / "sanitize-rules.toml"
            sync_content = "[runtime]\nmax_config_file_bytes = 64\n"
            sync_path.write_text(sync_content, encoding="utf-8")
            rules_path.write_bytes(_padded_toml(b"[identity]\nhome_token = 'X'\n", 65))

            self.assertEqual(load_sync_config(sync_path)["runtime"]["max_config_file_bytes"], 64)
            with self.assertRaises(SanitizationError):
                load_rules(rules_path)

    def test_default_hard_limit_is_exposed_as_one_mib(self) -> None:
        self.assertEqual(MAX_CONFIG_FILE_BYTES, 1024 * 1024)

    def test_mise_user_config_reader_remains_independently_bounded(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            fake_home = Path(temp_dir)
            mise_config = fake_home / ".config" / "mise" / "config.toml"
            mise_config.parent.mkdir(parents=True)
            mise_config.write_text('[tools]\nrust = "stable"\n', encoding="utf-8")

            tools, malformed, present = _mise_config_tools(fake_home)

            self.assertEqual(tools, {"rust"})
            self.assertFalse(malformed)
            self.assertTrue(present)


if __name__ == "__main__":
    unittest.main()
