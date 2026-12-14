from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scripts.lib.policy_config import (  # noqa: E402
    MAX_CONFIG_FILE_BYTES,
    PolicyConfigError,
    load_sync_config,
    validate_config_file_limit,
)


class ConfigFileLimitContractTests(unittest.TestCase):
    def test_limit_accepts_positive_integers_through_the_hard_cap(self) -> None:
        self.assertEqual(1, validate_config_file_limit(1))
        self.assertEqual(MAX_CONFIG_FILE_BYTES, validate_config_file_limit(MAX_CONFIG_FILE_BYTES))

    def test_limit_rejects_boolean_and_non_integer_values(self) -> None:
        for value in (True, False, None, "1024", 1.0):
            with self.subTest(value=repr(value)), self.assertRaises(PolicyConfigError):
                validate_config_file_limit(value)

    def test_limit_rejects_non_positive_and_above_hard_cap_values(self) -> None:
        for value in (0, -1, MAX_CONFIG_FILE_BYTES + 1):
            with self.subTest(value=value), self.assertRaises(PolicyConfigError):
                validate_config_file_limit(value)

    def test_sync_loader_accepts_and_applies_a_valid_lower_limit(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            sync_path = Path(temp_dir) / "sync.toml"
            sync_path.write_text("[runtime]\nmax_config_file_bytes = 512\n", encoding="utf-8")

            loaded = load_sync_config(sync_path)

        self.assertEqual(512, loaded["runtime"]["max_config_file_bytes"])

    def test_sync_loader_rejects_lower_limit_smaller_than_its_own_file(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            sync_path = Path(temp_dir) / "sync.toml"
            sync_path.write_text("[runtime]\nmax_config_file_bytes = 1\n", encoding="utf-8")

            with self.assertRaises(PolicyConfigError):
                load_sync_config(sync_path)

    def test_sync_loader_rejects_invalid_limit_values(self) -> None:
        invalid_values = ("true", "0", "-1", str(MAX_CONFIG_FILE_BYTES + 1))
        for raw_value in invalid_values:
            with self.subTest(raw_value=raw_value), tempfile.TemporaryDirectory() as temp_dir:
                sync_path = Path(temp_dir) / "sync.toml"
                sync_path.write_text(
                    f"[runtime]\nmax_config_file_bytes = {raw_value}\n",
                    encoding="utf-8",
                )

                with self.assertRaises(PolicyConfigError):
                    load_sync_config(sync_path)


if __name__ == "__main__":
    unittest.main()
