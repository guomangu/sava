from __future__ import annotations

import sys
import tomllib
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


class ConfigurationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        with (PROJECT_ROOT / "config" / "sync.toml").open("rb") as stream:
            cls.sync = tomllib.load(stream)
        with (PROJECT_ROOT / "config" / "sanitize-rules.toml").open("rb") as stream:
            cls.rules = tomllib.load(stream)

    def test_runtime_uses_only_standard_library_and_noninteractive_commands(self) -> None:
        runtime = self.sync["runtime"]
        self.assertEqual([], runtime["python_dependencies"])
        self.assertTrue(runtime["non_interactive"])
        self.assertTrue(runtime["stdin_closed_for_commands"])
        self.assertTrue(runtime["sudo_non_interactive"])
        self.assertTrue(self.sync["policy"]["no_user_confirmation_prompts"])

    def test_all_fourteen_modules_have_explicit_settings(self) -> None:
        modules = self.sync["modules"]
        order = modules["order"]
        self.assertEqual(14, len(order))
        self.assertEqual(14, len(set(order)))
        for name in order:
            with self.subTest(module=name):
                self.assertIn(name, modules)
                self.assertIn("enabled", modules[name])

    def test_dotfile_allowlist_is_relative_and_denied_data_is_explicit(self) -> None:
        dotfiles = self.sync["dotfiles"]
        self.assertTrue(dotfiles["allow"])
        self.assertTrue(dotfiles["deny"])
        for path in dotfiles["allow"]:
            self.assertFalse(Path(path).is_absolute(), path)
            self.assertNotIn("..", Path(path).parts, path)
        for path in (".ssh", ".gnupg", ".var/app", ".npmrc", "Videos", "Music"):
            self.assertIn(path, dotfiles["deny"])

    def test_secret_rules_cover_common_credentials_and_sensitive_sources(self) -> None:
        names = {rule["name"] for rule in self.rules["secret_patterns"]}
        self.assertTrue(
            {
                "github_token",
                "gitlab_token",
                "aws_access_key",
                "private_key",
                "jwt",
                "npm_token",
                "url_userinfo",
                "source_home_path",
            }.issubset(names)
        )
        self.assertIn(".ssh", self.rules["denylist"]["directories"])
        self.assertIn(".var/app", self.rules["denylist"]["paths"])
        self.assertIn(".mp4", self.rules["denylist"]["extensions"])
        self.assertIn(".mp3", self.rules["denylist"]["extensions"])


if __name__ == "__main__":
    unittest.main()
