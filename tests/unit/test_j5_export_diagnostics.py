from __future__ import annotations

import copy
import io
import json
import subprocess
import sys
import tempfile
import tomllib
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any
from unittest.mock import patch

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scripts.lib.sanitizer import load_rules  # noqa: E402
from scripts.modules import dnf, dotfiles_and_shell, flatpak, gnome, ide_and_editors, system_extras  # noqa: E402


class FixtureRunner:
    def __init__(self, handler: Any) -> None:
        self.handler = handler
        self.calls: list[list[str]] = []

    def __call__(self, argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        command = list(argv)
        self.calls.append(command)
        result = self.handler(command)
        if not isinstance(result, subprocess.CompletedProcess):
            raise TypeError("fixture runner must return CompletedProcess")
        return result


def _read_sync() -> dict[str, Any]:
    with (PROJECT_ROOT / "config" / "sync.toml").open("rb") as stream:
        return tomllib.load(stream)


def _context(
    home: Path,
    *,
    available_tools: set[str] | None = None,
    runner: FixtureRunner | None = None,
    sync: dict[str, Any] | None = None,
    dconf_allow_prefixes: list[str] | None = None,
) -> dict[str, Any]:
    home.mkdir(parents=True, exist_ok=True)
    context: dict[str, Any] = {
        "project_root": PROJECT_ROOT,
        "home": home,
        "available_tools": sorted(available_tools or set()),
        "run_command": runner or FixtureRunner(lambda argv: subprocess.CompletedProcess(argv, 0, "", "")),
        "sync": copy.deepcopy(sync if sync is not None else _read_sync()),
        "sync_path": PROJECT_ROOT / "config" / "sync.toml",
        "rules_path": PROJECT_ROOT / "config" / "sanitize-rules.toml",
        "rules": load_rules(PROJECT_ROOT / "config" / "sanitize-rules.toml"),
        "source_username": "j5-fixture-source-user-61",
        "source_hostname": "j5-fixture-source-host-61",
        "source_fedora_version": "44",
        "target_fedora_version": "45",
        "target_gnome_shell_version": "51",
        "backup_root": home / ".local" / "state" / "sava" / "backups",
        "dry_run": False,
        "has_gui": True,
        "no_gui": False,
    }
    if dconf_allow_prefixes is not None:
        context["dconf_allow_prefixes"] = dconf_allow_prefixes
    return context


def _write_allowlist(path: Path, relative: str) -> None:
    path.write_text(
        "[dotfiles]\n"
        f'allow = ["{relative}"]\n'
        "max_file_bytes = 1048576\n",
        encoding="utf-8",
    )


class Dnf5QueryFormatRegressionTests(unittest.TestCase):
    def test_collection_requests_explicit_newlines_and_parses_multiple_names(self) -> None:
        packages = "ripgrep\nzoxide\nvim-enhanced\n"

        def respond(argv: list[str]) -> subprocess.CompletedProcess[str]:
            if argv[1:2] == ["repoquery"] and "--userinstalled" in argv:
                return subprocess.CompletedProcess(argv, 0, packages, "")
            if argv == ["dnf5", "repo", "list", "--enabled", "--json"]:
                return subprocess.CompletedProcess(argv, 0, "[]", "")
            if argv == ["dnf5", "repo", "list", "--enabled"]:
                return subprocess.CompletedProcess(argv, 0, "repo id repo name status\n", "")
            return subprocess.CompletedProcess(argv, 1, "", "")

        runner = FixtureRunner(respond)
        payload, code, detail = dnf.collect({"dnf_command": "dnf5", "run_command": runner})

        self.assertEqual(code, 0, detail)
        self.assertEqual(payload["packages"], ["ripgrep", "vim-enhanced", "zoxide"])
        query = next(argv for argv in runner.calls if argv[1:2] == ["repoquery"])
        query_format = query[query.index("--qf") + 1]
        self.assertEqual(query_format, r"%{name}\n")


class FlatpakSafeOmissionTests(unittest.TestCase):
    def test_permission_override_collection_is_disabled_by_policy(self) -> None:
        config = _read_sync()
        self.assertFalse(config["modules"]["flatpak"]["collect_permission_overrides"])


class SystemdSocketInventoryTests(unittest.TestCase):
    def test_socket_and_matching_summary_are_valid_inventory(self) -> None:
        output = (
            "sava-fixture.socket enabled enabled\n"
            "sava-fixture.service enabled enabled\n"
            "2 unit files listed.\n"
        )
        runner = FixtureRunner(
            lambda argv: subprocess.CompletedProcess(argv, 0, output if argv[0] == "systemctl" else "", "")
        )
        sync = _read_sync()
        sync["modules"]["system_extras"]["user_unit_file_allow"] = []

        with tempfile.TemporaryDirectory() as directory:
            context = _context(
                Path(directory) / "fixture-home",
                available_tools={"systemctl"},
                runner=runner,
                sync=sync,
            )
            payload, code, detail = system_extras.collect(context)

        self.assertEqual(code, 0, detail)
        self.assertEqual(payload["enabled_user_units"], ["sava-fixture.service", "sava-fixture.socket"])

    def test_apply_enables_a_socket_without_starting_it(self) -> None:
        calls: list[list[str]] = []

        def respond(argv: list[str]) -> subprocess.CompletedProcess[str]:
            calls.append(argv)
            if argv[1:3] == ["--user", "list-unit-files"]:
                return subprocess.CompletedProcess(argv, 0, "0 unit files listed.\n", "")
            return subprocess.CompletedProcess(argv, 0, "", "")

        runner = FixtureRunner(respond)
        with tempfile.TemporaryDirectory() as directory:
            context = _context(
                Path(directory) / "fixture-home",
                available_tools={"systemctl"},
                runner=runner,
            )
            code, detail = system_extras.apply(
                {"enabled_user_units": ["sava-fixture.socket"], "user_unit_files": [], "font_names": []},
                context,
            )

        self.assertEqual(code, 0, detail)
        enable_calls = [argv for argv in calls if argv[1:3] == ["--user", "enable"]]
        self.assertEqual(len(enable_calls), 1)
        self.assertEqual(enable_calls[0][-1], "sava-fixture.socket")
        self.assertFalse(any("start" in argv for argv in calls))

    def test_mismatched_unit_summary_is_partial_without_raw_output(self) -> None:
        sentinel = "j5-fixture-unit-summary-marker-62"
        output = f"sava-fixture.socket enabled enabled\n9 unit files listed. {sentinel}\n"
        runner = FixtureRunner(
            lambda argv: subprocess.CompletedProcess(argv, 0, output if argv[0] == "systemctl" else "", "")
        )
        sync = _read_sync()
        sync["modules"]["system_extras"]["user_unit_file_allow"] = []

        with tempfile.TemporaryDirectory() as directory:
            context = _context(
                Path(directory) / "fixture-home",
                available_tools={"systemctl"},
                runner=runner,
                sync=sync,
            )
            payload, code, detail = system_extras.collect(context)

        self.assertEqual(code, 20)
        self.assertNotIn(sentinel, repr(payload) + detail)


class GnomeDconfScopeDiagnosticsTests(unittest.TestCase):
    def _runner(self, dump: str) -> FixtureRunner:
        def respond(argv: list[str]) -> subprocess.CompletedProcess[str]:
            if argv[:2] == ["dconf", "dump"]:
                return subprocess.CompletedProcess(argv, 0, dump, "")
            return subprocess.CompletedProcess(argv, 0, "", "")

        return FixtureRunner(respond)

    def test_valid_out_of_prefix_settings_do_not_create_partial_status(self) -> None:
        dump = (
            "[desktop/interface]\ncolor-scheme='prefer-dark'\n"
            "[privacy]\nemail='outside@example.invalid'\nnot-a-setting\n"
        )
        with tempfile.TemporaryDirectory() as directory:
            context = _context(
                Path(directory) / "fixture-home",
                runner=self._runner(dump),
                dconf_allow_prefixes=["/org/gnome/desktop/interface/"],
            )
            payload, code, detail = gnome.collect(context)

        self.assertEqual(code, 0, detail)
        self.assertIn("color-scheme='prefer-dark'", payload["dconf"])
        self.assertNotIn("outside@example.invalid", repr(payload) + detail)

    def test_sensitive_in_prefix_stays_rejected_as_partial_without_leak(self) -> None:
        sentinel = "j5-fixture-token-credential-63"
        dump = f"[desktop/interface]\ncolor-scheme='prefer-dark'\naccess-token='{sentinel}'\n"
        with tempfile.TemporaryDirectory() as directory:
            context = _context(
                Path(directory) / "fixture-home",
                runner=self._runner(dump),
                dconf_allow_prefixes=["/org/gnome/desktop/interface/"],
            )
            payload, code, detail = gnome.collect(context)

        self.assertEqual(code, 20)
        self.assertIn("color-scheme='prefer-dark'", payload["dconf"])
        self.assertNotIn(sentinel, repr(payload) + detail)


class DotfileAndEditorOmissionTests(unittest.TestCase):
    def test_identity_only_gitconfig_is_omitted_without_partial_or_identity_leak(self) -> None:
        user = "j5-fixture-git-user-64"
        email = "j5-fixture-email@example.invalid"
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory) / "fixture-home"
            home.mkdir()
            (home / ".gitconfig").write_text(
                f"[user]\n\tname = {user}\n\temail = {email}\n",
                encoding="utf-8",
            )
            context = _context(home)
            payload, code, detail = dotfiles_and_shell.collect(context)

        self.assertEqual(code, 0, detail)
        self.assertEqual(payload["dotfiles"], [])
        self.assertIn("empty_after_policy=1", detail)
        self.assertNotIn(".gitconfig", detail)
        self.assertNotIn(user, repr(payload) + detail)
        self.assertNotIn(email, repr(payload) + detail)

    def test_dotfiles_content_audit_reports_only_reason_counters(self) -> None:
        relative = ".config/j5-diagnostics/private-settings.json"
        path_sentinel = "/home/other-user/projects/j5-private-marker"
        user_sentinel = "j5-fixture-source-user-61"
        host_sentinel = "j5-fixture-source-host-61"
        sync = _read_sync()
        sync["dotfiles"]["allow"] = [relative]

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            home = root / "fixture-home"
            target = home / relative
            target.parent.mkdir(parents=True)
            target.write_text(json.dumps({"lastProject": path_sentinel}), encoding="utf-8")
            sync_path = root / "fixture-sync.toml"
            _write_allowlist(sync_path, relative)
            context = _context(home, sync=sync)
            context["sync_path"] = sync_path
            payload, code, detail = dotfiles_and_shell.collect(context)

        self.assertEqual(code, 20)
        self.assertIn("content_audit=1", detail)
        self.assertEqual(payload["dotfiles"], [])
        for marker in (relative, path_sentinel, user_sentinel, host_sentinel, str(home)):
            self.assertNotIn(marker, repr(payload) + detail)

    def test_missing_editor_cli_is_skipped_when_allowlisted_setting_is_absent(self) -> None:
        setting = ".config/zed/settings.json"
        sync = _read_sync()
        sync["dotfiles"]["allow"] = sorted(set(sync["dotfiles"]["allow"]) | {setting})
        sync["modules"]["ide_and_editors"]["editor_settings_allow"] = [setting]

        with tempfile.TemporaryDirectory() as directory:
            context = _context(
                Path(directory) / "fixture-home",
                available_tools=set(),
                sync=sync,
            )
            payload, code, detail = ide_and_editors.collect(context)

        self.assertEqual(code, 10, detail)
        self.assertEqual(payload["extensions"], {})
        self.assertEqual(payload["settings"], [])

    def test_ide_keybindings_order_survives_collect_and_import_round_trip(self) -> None:
        setting = ".config/Code/User/keybindings.json"
        sync = _read_sync()
        sync["modules"]["ide_and_editors"]["editor_settings_allow"] = [setting]
        sync["dotfiles"]["allow"] = sorted(set(sync["dotfiles"]["allow"]) | {setting})
        keybindings = [
            {"key": "ctrl+k", "command": "fixture.first", "when": "editorTextFocus"},
            {"key": "ctrl+k", "command": "fixture.second", "when": "editorTextFocus"},
            {
                "key": "ctrl+shift+p",
                "command": "runCommands",
                "args": {"commands": ["fixture.write", "fixture.close", "fixture.write"]},
            },
        ]

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source_home = root / "source-home"
            source_file = source_home / setting
            source_file.parent.mkdir(parents=True)
            source_file.write_text(json.dumps(keybindings, indent=2), encoding="utf-8")

            source_context = _context(source_home, sync=sync)
            payload, collect_code, collect_detail = ide_and_editors.collect(source_context)

            self.assertEqual(collect_code, 0, collect_detail)
            self.assertEqual(len(payload["settings"]), 1)
            self.assertEqual(json.loads(payload["settings"][0]["content"]), keybindings)

            target_home = root / "target-home"
            target_context = _context(target_home, sync=sync)
            apply_code, apply_detail = ide_and_editors.apply(payload, target_context)

            self.assertEqual(apply_code, 0, apply_detail)
            restored_file = target_home / setting
            self.assertEqual(json.loads(restored_file.read_text(encoding="utf-8")), keybindings)

    def test_dotfiles_does_not_duplicate_exact_ide_settings_allowlist(self) -> None:
        setting = ".config/zed/settings.json"
        sync = _read_sync()
        self.assertIn(setting, sync["dotfiles"]["allow"])
        self.assertIn(setting, sync["modules"]["ide_and_editors"]["editor_settings_allow"])

        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory) / "fixture-home"
            settings_path = home / setting
            settings_path.parent.mkdir(parents=True)
            settings_path.write_text(json.dumps({"fontSize": 14, "formatOnSave": True}), encoding="utf-8")
            context = _context(home, available_tools=set(), sync=sync)
            dotfiles_payload, dotfiles_code, dotfiles_detail = dotfiles_and_shell.collect(context)
            ide_payload, ide_code, ide_detail = ide_and_editors.collect(context)

        self.assertEqual(dotfiles_code, 0, dotfiles_detail)
        self.assertNotIn(setting, {entry["path"] for entry in dotfiles_payload["dotfiles"]})
        self.assertEqual(ide_code, 0, ide_detail)
        self.assertEqual([entry["path"] for entry in ide_payload["settings"]], [setting])

    def test_ide_external_home_json_leaf_is_removed_but_safe_preferences_remain(self) -> None:
        setting = ".config/zed/settings.json"
        sync = _read_sync()
        sync["modules"]["ide_and_editors"]["editor_settings_allow"] = [setting]
        sync["dotfiles"]["allow"] = sorted(set(sync["dotfiles"]["allow"]) | {setting})
        external_path = "/home/other-user/projects/j5-private-marker"
        document = {"fontSize": 14, "formatOnSave": True, "lastProject": external_path}

        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory) / "fixture-home"
            settings_path = home / setting
            settings_path.parent.mkdir(parents=True)
            settings_path.write_text(json.dumps(document), encoding="utf-8")
            context = _context(home, available_tools=set(), sync=sync)
            payload, code, detail = ide_and_editors.collect(context)

        self.assertEqual(code, 20)
        self.assertIn("audit absolute home path: 1", detail)
        self.assertIn("audit motif sensible: 1", detail)
        self.assertEqual(len(payload["settings"]), 1)
        safe_document = json.loads(payload["settings"][0]["content"])
        self.assertEqual(safe_document, {"fontSize": 14, "formatOnSave": True})
        self.assertNotIn(setting, detail)
        for marker in (external_path, "source-user", str(context["home"])):
            self.assertNotIn(marker, repr(payload) + detail)

    def test_ide_email_and_secret_leaves_are_removed_without_losing_other_values(self) -> None:
        setting = ".config/zed/settings.json"
        sync = _read_sync()
        sync["modules"]["ide_and_editors"]["editor_settings_allow"] = [setting]
        sync["dotfiles"]["allow"] = sorted(set(sync["dotfiles"]["allow"]) | {setting})
        email = "j5-fixture-person@example.invalid"
        secret = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
        document = {"fontSize": 15, "contactLabel": email, "accessToken": secret}

        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory) / "fixture-home"
            settings_path = home / setting
            settings_path.parent.mkdir(parents=True)
            settings_path.write_text(json.dumps(document), encoding="utf-8")
            context = _context(home, available_tools=set(), sync=sync)
            payload, code, detail = ide_and_editors.collect(context)

        self.assertEqual(code, 20)
        self.assertIn("audit personal email: 1", detail)
        self.assertIn("audit sensitive key: 1", detail)
        self.assertEqual(len(payload["settings"]), 1)
        safe_document = json.loads(payload["settings"][0]["content"])
        self.assertEqual(safe_document, {"fontSize": 15})
        self.assertNotIn(email, repr(payload) + detail)
        self.assertNotIn(secret, repr(payload) + detail)
        for marker in (setting, context["source_username"], context["source_hostname"], str(context["home"])):
            self.assertNotIn(marker, detail)

    def test_ide_json_audit_counts_fixed_categories_without_disclosing_findings(self) -> None:
        setting = ".config/zed/settings.json"
        sync = _read_sync()
        sync["modules"]["ide_and_editors"]["editor_settings_allow"] = [setting]
        sync["dotfiles"]["allow"] = sorted(set(sync["dotfiles"]["allow"]) | {setting})
        email = "j5-audit-contact@example.invalid"
        external_path = "/home/other-user/workspaces/j5-audit-private"
        secret = "j5-audit-secret-marker-ABCDEF012345"
        sensitive_key = "client_secret_fixture_key"

        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory) / "fixture-home"
            settings_path = home / setting
            settings_path.parent.mkdir(parents=True)
            context = _context(home, available_tools=set(), sync=sync)
            context["rules"] = copy.deepcopy(context["rules"])
            context["rules"]["secret_patterns"] = [
                *context["rules"].get("secret_patterns", []),
                {
                    "name": "fixture_secret_marker_rule",
                    "regex": r"\bj5-audit-secret-marker-[A-Z0-9]{12}\b",
                },
            ]
            source_home_value = str(home / "projects" / "portable")
            document = {
                "fontSize": 17,
                "lastProject": source_home_value,
                "contactLabel": email,
                "workspacePath": external_path,
                "releaseLabel": secret,
                sensitive_key: "j5-sensitive-key-value-61",
                "sourceOwnerLabel": context["source_username"],
                "sourceMachineLabel": context["source_hostname"],
            }
            settings_path.write_text(json.dumps(document), encoding="utf-8")
            stdout = io.StringIO()
            stderr = io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                payload, code, detail = ide_and_editors.collect(context)

        self.assertEqual(code, 20)
        self.assertEqual(len(payload["settings"]), 1)
        safe_document = json.loads(payload["settings"][0]["content"])
        self.assertEqual(
            safe_document,
            {
                "fontSize": 17,
                "lastProject": "{{HOME}}/projects/portable",
                "sourceOwnerLabel": "{{USER}}",
                "sourceMachineLabel": "{{HOSTNAME}}",
            },
        )
        self.assertIn("audit personal email: 1", detail)
        self.assertIn("audit absolute home path: 1", detail)
        # Counters represent audit hits: an external home path also matches
        # the configured source_home_path rule, grouped as a sensitive pattern.
        self.assertIn("audit motif sensible: 2", detail)
        self.assertIn("audit sensitive key: 1", detail)
        self.assertNotIn("fixture_secret_marker_rule", detail)
        combined_output = repr(payload) + detail + stdout.getvalue() + stderr.getvalue()
        for marker in (
            email,
            external_path,
            secret,
            sensitive_key,
            "j5-sensitive-key-value-61",
            context["source_username"],
            context["source_hostname"],
            source_home_value,
            "source_home_path",
            "personal_email",
            "absolute_home_path",
            "secret pattern",
            "fixture_secret_marker_rule",
        ):
            self.assertNotIn(marker, combined_output)
        self.assertEqual(payload["settings"][0]["path"], setting)
        self.assertNotIn(setting, detail + stdout.getvalue() + stderr.getvalue())

    def test_ide_invalid_json_is_rejected_as_a_whole_without_echoing_content(self) -> None:
        setting = ".config/zed/settings.json"
        sync = _read_sync()
        sync["modules"]["ide_and_editors"]["editor_settings_allow"] = [setting]
        sync["dotfiles"]["allow"] = sorted(set(sync["dotfiles"]["allow"]) | {setting})
        cases = (
            ("syntax", '{"fontSize": 14, j5-invalid-json-marker}', "j5-invalid-json-marker"),
            ("duplicate key", '{"fontSize": 14, "fontSize": "j5-duplicate-marker"}', "j5-duplicate-marker"),
        )
        for label, malformed, marker in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as directory:
                home = Path(directory) / "fixture-home"
                settings_path = home / setting
                settings_path.parent.mkdir(parents=True)
                settings_path.write_text(malformed, encoding="utf-8")
                context = _context(home, available_tools=set(), sync=sync)
                payload, code, detail = ide_and_editors.collect(context)

            self.assertEqual(code, 20)
            self.assertIn("audit other audit: 1", detail)
            self.assertEqual(payload["settings"], [])
            for redaction in (setting, marker, context["source_username"], context["source_hostname"], str(context["home"])):
                self.assertNotIn(redaction, repr(payload) + detail)

    def test_ide_document_with_only_rejected_leaves_is_not_published_as_empty_object(self) -> None:
        setting = ".config/zed/settings.json"
        sync = _read_sync()
        sync["modules"]["ide_and_editors"]["editor_settings_allow"] = [setting]
        sync["dotfiles"]["allow"] = sorted(set(sync["dotfiles"]["allow"]) | {setting})
        email = "j5-empty-fixture@example.invalid"
        secret = "ghp_0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef"

        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory) / "fixture-home"
            settings_path = home / setting
            settings_path.parent.mkdir(parents=True)
            settings_path.write_text(
                json.dumps({"userEmail": email, "accessToken": secret}),
                encoding="utf-8",
            )
            context = _context(home, available_tools=set(), sync=sync)
            payload, code, detail = ide_and_editors.collect(context)

        self.assertEqual(code, 20)
        self.assertIn("audit sensitive key: 2", detail)
        self.assertEqual(payload["settings"], [])
        self.assertTrue(all(entry.get("content") != "{}" for entry in payload["settings"]))
        self.assertNotIn(email, repr(payload) + detail)
        self.assertNotIn(secret, repr(payload) + detail)

    def test_editor_file_empty_after_policy_is_intentional_skip(self) -> None:
        setting = ".config/zed/settings.json"
        sync = _read_sync()
        sync["dotfiles"]["allow"] = sorted(set(sync["dotfiles"]["allow"]) | {setting})
        sync["modules"]["ide_and_editors"]["editor_settings_allow"] = [setting]

        def skipped_file(_home: Path, *, on_skip: Any, **_kwargs: Any) -> list[dict[str, Any]]:
            on_skip(setting, "empty_after_policy")
            return []

        with tempfile.TemporaryDirectory() as directory:
            context = _context(Path(directory) / "fixture-home", available_tools=set(), sync=sync)
            with patch.object(ide_and_editors, "collect_allowed_files", side_effect=skipped_file):
                payload, code, detail = ide_and_editors.collect(context)

        self.assertEqual(code, 10, detail)
        self.assertEqual(payload["settings"], [])
        self.assertIn("empty_after_policy=1", detail)
        self.assertNotIn(setting, detail)

    def test_zed_source_home_path_is_tokenized_without_opening_home(self) -> None:
        setting = ".config/zed/settings.json"
        sync = _read_sync()
        sync["dotfiles"]["allow"] = sorted(set(sync["dotfiles"]["allow"]) | {setting})
        sync["modules"]["ide_and_editors"]["editor_settings_allow"] = [setting]

        with tempfile.TemporaryDirectory() as directory:
            source_home = Path(directory) / "source-home-fixture"
            settings_path = source_home / setting
            settings_path.parent.mkdir(parents=True)
            source_path = str(source_home / "projects" / "sava")
            settings_path.write_text(json.dumps({"lastProject": source_path}), encoding="utf-8")
            context = _context(source_home, available_tools=set(), sync=sync)
            payload, code, detail = ide_and_editors.collect(context)
            self.assertEqual(code, 0, detail)
            self.assertNotIn("audit ", detail)
            self.assertEqual(len(payload["settings"]), 1)
            normalized = json.loads(payload["settings"][0]["content"])
            self.assertEqual(normalized["lastProject"], "{{HOME}}/projects/sava")
            self.assertNotIn(source_path, repr(payload) + detail)

            target_home = Path(directory) / "target-home"
            target_context = _context(target_home, available_tools=set(), sync=sync)
            apply_code, apply_detail = ide_and_editors.apply(payload, target_context)
            self.assertEqual(apply_code, 0, apply_detail)
            restored = json.loads((target_home / setting).read_text(encoding="utf-8"))
            self.assertEqual(restored["lastProject"], f"{target_home}/projects/sava")
            self.assertNotEqual(restored["lastProject"], source_path)

    def test_zed_other_absolute_home_path_stays_blocked_without_leak(self) -> None:
        setting = ".config/zed/settings.json"
        sync = _read_sync()
        sync["dotfiles"]["allow"] = sorted(set(sync["dotfiles"]["allow"]) | {setting})
        sync["modules"]["ide_and_editors"]["editor_settings_allow"] = [setting]

        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory) / "fixture-home"
            settings_path = home / setting
            settings_path.parent.mkdir(parents=True)
            sentinel = "/home/other-user/projects/private"
            settings_path.write_text(json.dumps({"lastProject": sentinel}), encoding="utf-8")
            context = _context(home, available_tools=set(), sync=sync)
            payload, code, detail = ide_and_editors.collect(context)

        self.assertEqual(code, 20)
        self.assertEqual(payload["settings"], [])
        self.assertIn("audit absolute home path: 1", detail)
        self.assertIn("audit motif sensible: 1", detail)
        for marker in (setting, sentinel, "source-user", str(context["home"])):
            self.assertNotIn(marker, repr(payload) + detail)


if __name__ == "__main__":
    unittest.main()
