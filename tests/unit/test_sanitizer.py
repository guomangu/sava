from __future__ import annotations

import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scripts.lib.sanitizer import (  # noqa: E402
    SanitizationError,
    audit_manifest,
    audit_value,
    canonical_json,
    load_rules,
    sanitize_text,
    sanitize_value,
)


class SanitizerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rules = load_rules(PROJECT_ROOT / "config" / "sanitize-rules.toml")

    def test_detects_common_fake_secrets_without_echoing_values(self) -> None:
        fake_secrets = [
            "ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789",
            "glpat-AbCdEfGhIjKlMnOpQrStUvWxYz012345",
            "AKIA" + "A" * 16,
            "npm_" + "A" * 24,
            "sk-" + "A" * 24,
            "eyJ" + "a" * 12 + "." + "b" * 12 + "." + "c" * 12,
            "https://sample-user:sample-pass@example.invalid/private",
            "-----BEGIN RSA PRIVATE KEY-----",
        ]

        for fake_secret in fake_secrets:
            with self.subTest(rule=fake_secret.split("_")[0][:12]):
                findings = audit_value({"config": fake_secret}, rules=self.rules)
                self.assertTrue(findings)
                self.assertNotIn(fake_secret, repr(findings))

    def test_sanitizes_gitconfig_identity_and_credential_sections(self) -> None:
        config = """[user]
    name = Alice Example
    email = alice@example.invalid
[credential]
    helper = store
[core]
    editor = vim
[alias]
    co = checkout
"""

        safe = sanitize_text(config, home="/home/alice", rules=self.rules, format_hint="gitconfig")

        self.assertIn("editor = vim", safe)
        self.assertIn("co = checkout", safe)
        self.assertNotIn("[user]", safe)
        self.assertNotIn("Alice Example", safe)
        self.assertNotIn("alice@example.invalid", safe)
        self.assertNotIn("[credential]", safe)
        self.assertNotIn("helper = store", safe)

    def test_sanitizes_npmrc_auth_lines_and_keeps_safe_preferences(self) -> None:
        fake_token = "npm_" + "B" * 24
        config = (
            "strict-ssl=true\n"
            f"//registry.npmjs.org/:_authToken={fake_token}\n"
            "always-auth=true\n"
            "registry=https://user:pass@example.invalid/\n"
        )

        safe = sanitize_text(config, rules=self.rules, format_hint="npmrc")

        self.assertIn("strict-ssl=true", safe)
        self.assertNotIn(fake_token, safe)
        self.assertNotIn("_authToken", safe)
        self.assertNotIn("user:pass", safe)
        self.assertNotIn("registry=https://", safe)

    def test_replaces_source_home_and_rejects_source_identity_in_manifest(self) -> None:
        safe = sanitize_text(
            "wallpaper=/home/alice/Pictures/background.png\n",
            home="/home/alice",
            rules=self.rules,
        )
        self.assertIn("{{HOME}}", safe)
        self.assertNotIn("/home/alice", safe)
        other_home = sanitize_text(
            "cache=/home/other/private-cache\n",
            home="/home/alice",
            rules=self.rules,
        )
        self.assertNotIn("/home/alice", other_home)
        findings = audit_value(other_home, self.rules)
        self.assertTrue(findings)
        self.assertNotIn("/home/other", repr(findings))

        manifest = {
            "schema_version": 1,
            "source": {
                "os_family": "Fedora",
                "fedora_release": "44",
                "arch": "x86_64",
                "username": "alice",
            },
            "modules": {},
            "dotfiles": [],
        }
        findings = audit_manifest(manifest, rules=self.rules)
        self.assertTrue(findings)
        self.assertNotIn("alice", repr(findings))

    def test_generic_text_secret_is_detected_before_publication_without_echo(self) -> None:
        fake_token = "ghp_QwertyUiopAsdfGhjkZxcvBnm1234567890"
        normalized = sanitize_text(f"token={fake_token}\n", rules=self.rules)
        findings = audit_value(normalized, self.rules)
        self.assertTrue(findings)
        self.assertNotIn(fake_token, repr(findings))
        self.assertNotIn(fake_token, str(findings[0]))

    def test_sensitive_structured_values_are_removed_or_rejected(self) -> None:
        fake_token = "ghp_ZyXwVuTsRqPoNmLkJiHgFeDcBa9876543210"
        value = {
            "safe": {"editor": "vim"},
            "access_token": fake_token,
            "nested": {"password": "synthetic-password-value"},
        }

        try:
            safe = sanitize_value(value, rules=self.rules)
        except SanitizationError as error:
            self.assertNotIn(fake_token, str(error))
            self.assertNotIn("synthetic-password-value", str(error))
        else:
            rendered = repr(safe)
            self.assertIn("vim", rendered)
            self.assertNotIn(fake_token, rendered)
            self.assertNotIn("synthetic-password-value", rendered)

    def test_canonical_json_is_stable_and_ends_with_newline(self) -> None:
        first = {
            "schema_version": 1,
            "source": {"arch": "x86_64", "fedora_release": "44"},
            "modules": {"node": {"items": ["zeta", "alpha"]}},
            "dotfiles": [],
        }
        second = {
            "dotfiles": [],
            "modules": {"node": {"items": ["zeta", "alpha"]}},
            "source": {"fedora_release": "44", "arch": "x86_64"},
            "schema_version": 1,
        }

        rendered = canonical_json(first)
        self.assertEqual(rendered, canonical_json(second))
        self.assertTrue(rendered.endswith("\n"))
        self.assertLess(rendered.index('"arch"'), rendered.index('"fedora_release"'))


if __name__ == "__main__":
    unittest.main()
