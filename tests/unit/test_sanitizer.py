from __future__ import annotations

import io
import json
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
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

    def test_canonical_json_preserves_nested_array_order_and_duplicates(self) -> None:
        value = {
            "z": [
                {"rules": ["first", "second", "first"]},
                {"commands": ["write", "close", "write"]},
            ],
            "a": {"options": ["beta", "alpha", "beta"]},
        }
        reordered_object_keys = {
            "a": {"options": ["beta", "alpha", "beta"]},
            "z": [
                {"rules": ["first", "second", "first"]},
                {"commands": ["write", "close", "write"]},
            ],
        }

        rendered = canonical_json(value)

        self.assertEqual(rendered, canonical_json(reordered_object_keys))
        self.assertEqual(
            json.loads(rendered),
            {
                "a": {"options": ["beta", "alpha", "beta"]},
                "z": [
                    {"rules": ["first", "second", "first"]},
                    {"commands": ["write", "close", "write"]},
                ],
            },
        )
        self.assertLess(rendered.index('"a"'), rendered.index('"z"'))

    def test_canonical_json_sorts_dotfiles_without_hiding_duplicate_paths(self) -> None:
        duplicate = {
            "path": ".config/topgrade.toml",
            "content": "[misc]\nassume_yes = true\n",
        }
        manifest = {
            "schema_version": 1,
            "source": {"os_family": "Fedora", "fedora_release": "45", "arch": "x86_64"},
            "modules": {},
            "dotfiles": [
                {"path": ".gitconfig", "content": "[core]\neditor = vim\n"},
                duplicate,
                dict(duplicate),
            ],
        }

        canonical = json.loads(canonical_json(manifest))
        paths = [entry["path"] for entry in canonical["dotfiles"]]

        self.assertEqual(paths, [".config/topgrade.toml", ".config/topgrade.toml", ".gitconfig"])
        findings = audit_manifest(canonical, rules=self.rules)
        self.assertIn("duplicate_dotfile_path", {finding.rule for finding in findings})

    def test_manifest_dotfiles_fail_closed_when_allowlist_is_missing_or_empty(self) -> None:
        manifest = {
            "schema_version": 1,
            "source": {"os_family": "Fedora", "fedora_release": "44", "arch": "x86_64"},
            "modules": {},
            "dotfiles": [{"path": "unlisted.conf", "content": "safe = true\n"}],
        }
        sync_policies = [{}, {"dotfiles": {"allow": []}}]

        for sync_policy in sync_policies:
            with self.subTest(sync_policy=sync_policy):
                findings = audit_manifest(manifest, self.rules, sync_rules=sync_policy)
                self.assertIn("dotfile_not_allowlisted", {finding.rule for finding in findings})
                self.assertNotIn("unlisted.conf", repr(findings))

    def test_source_identity_parameters_normalize_only_delimited_occurrences(self) -> None:
        source_text = (
            "owner=alice\n"
            "machine=workstation\n"
            "collision=malice workstation2\n"
            "prefix=prealice workstation2-client\n"
        )

        normalized_text = sanitize_text(
            source_text,
            rules=self.rules,
            source_username="alice",
            source_hostname="workstation",
        )
        self.assertIn("owner={{USER}}", normalized_text)
        self.assertIn("machine={{HOSTNAME}}", normalized_text)
        self.assertIn("collision=malice workstation2", normalized_text)
        self.assertIn("prefix=prealice workstation2-client", normalized_text)

        normalized_value = sanitize_value(
            {
                "owner_label": "alice",
                "machine_label": "workstation",
                "collision": "malice workstation2",
            },
            rules=self.rules,
            source_username="alice",
            source_hostname="workstation",
        )
        self.assertEqual("{{USER}}", normalized_value["owner_label"])
        self.assertEqual("{{HOSTNAME}}", normalized_value["machine_label"])
        self.assertEqual("malice workstation2", normalized_value["collision"])

        findings = audit_value(
            normalized_text,
            rules=self.rules,
            source_username="alice",
            source_hostname="workstation",
        )
        self.assertEqual([], findings)

    def test_audits_report_residual_identity_without_disclosing_it(self) -> None:
        raw = "owner=alice\nmachine=workstation\n"
        captured_output = io.StringIO()
        with redirect_stdout(captured_output), redirect_stderr(captured_output):
            findings = audit_value(
                raw,
                rules=self.rules,
                source_username="alice",
                source_hostname="workstation",
            )
        finding_rules = {finding.rule for finding in findings}
        self.assertIn("source_username", finding_rules)
        self.assertIn("source_hostname", finding_rules)
        self.assertNotIn("alice", repr(findings))
        self.assertNotIn("workstation", repr(findings))

        manifest = {
            "schema_version": 1,
            "source": {"os_family": "Fedora", "fedora_release": "44", "arch": "x86_64"},
            "modules": {"desktop": {"owner": "alice", "host_label": "workstation"}},
            "dotfiles": [
                {"path": ".config/starship.toml", "content": raw, "mode": 0o600}
            ],
        }
        with redirect_stdout(captured_output), redirect_stderr(captured_output):
            manifest_findings = audit_manifest(
                manifest,
                self.rules,
                source_username="alice",
                source_hostname="workstation",
            )
        self.assertTrue(manifest_findings)
        self.assertNotIn("alice", repr(manifest_findings))
        self.assertNotIn("workstation", repr(manifest_findings))
        self.assertEqual("", captured_output.getvalue())

    def test_identity_arguments_never_appear_in_validation_errors(self) -> None:
        with self.assertRaises(TypeError) as text_error:
            sanitize_text(
                None,
                rules=self.rules,
                source_username="alice",
                source_hostname="workstation",
            )
        self.assertNotIn("alice", str(text_error.exception))
        self.assertNotIn("workstation", str(text_error.exception))

        with self.assertRaises(SanitizationError) as value_error:
            sanitize_value(
                object(),
                rules=self.rules,
                source_username="alice",
                source_hostname="workstation",
            )
        self.assertNotIn("alice", str(value_error.exception))
        self.assertNotIn("workstation", str(value_error.exception))

    def test_email_is_blocked_and_raw_audit_reports_generic_rules_only(self) -> None:
        raw_email = "alice@example.invalid"
        with self.assertRaises(SanitizationError) as text_error:
            sanitize_text(
                f"contact={raw_email}\n",
                rules=self.rules,
                source_username="alice",
                source_hostname="workstation",
            )
        self.assertNotIn(raw_email, str(text_error.exception))
        self.assertNotIn("alice", str(text_error.exception))

        with self.assertRaises(SanitizationError) as value_error:
            sanitize_value(
                {"contact": raw_email},
                rules=self.rules,
                source_username="alice",
                source_hostname="workstation",
            )
        self.assertNotIn(raw_email, str(value_error.exception))
        self.assertNotIn("alice", str(value_error.exception))

        findings = audit_value(
            f"contact={raw_email}",
            rules=self.rules,
            source_username="alice",
            source_hostname="workstation",
        )
        finding_rules = {finding.rule for finding in findings}
        self.assertIn("personal_email", finding_rules)
        self.assertIn("source_username", finding_rules)
        self.assertNotIn(raw_email, repr(findings))
        self.assertNotIn("alice", repr(findings))

    def test_identity_used_as_json_keys_is_redacted_from_finding_locations(self) -> None:
        value_findings = audit_value(
            {"alice": "synthetic value", "workstation": "synthetic value"},
            rules=self.rules,
            source_username="alice",
            source_hostname="workstation",
        )
        self.assertTrue(value_findings)
        self.assertNotIn("alice", repr(value_findings))
        self.assertNotIn("workstation", repr(value_findings))
        self.assertIn("[key]", repr(value_findings))

        manifest = {
            "schema_version": 1,
            "source": {"os_family": "Fedora", "fedora_release": "44", "arch": "x86_64"},
            "modules": {},
            "dotfiles": [],
            "alice": "synthetic value",
            "workstation": "synthetic value",
        }
        manifest_findings = audit_manifest(
            manifest,
            self.rules,
            source_username="alice",
            source_hostname="workstation",
        )
        self.assertTrue(manifest_findings)
        self.assertNotIn("alice", repr(manifest_findings))
        self.assertNotIn("workstation", repr(manifest_findings))
        self.assertIn("[key]", repr(manifest_findings))


if __name__ == "__main__":
    unittest.main()
