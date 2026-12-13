from __future__ import annotations

import copy
import json
import subprocess
import sys
import tempfile
import tomllib
import unittest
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
        self.assertNotIn(user, repr(payload) + detail)
        self.assertNotIn(email, repr(payload) + detail)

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

    def test_zed_source_home_path_is_tokenized_without_opening_home(self) -> None:
        setting = ".config/zed/settings.json"
        sync = _read_sync()
        sync["dotfiles"]["allow"] = sorted(set(sync["dotfiles"]["allow"]) | {setting})
        sync["modules"]["ide_and_editors"]["editor_settings_allow"] = [setting]

        with tempfile.TemporaryDirectory() as directory:
            context = _context(Path(directory) / "fixture-home", available_tools=set(), sync=sync)
            # The path is injected as a sanitizer fixture. The engine is
            # patched, so no /home directory is opened or created.
            context["home"] = Path("/home/source-user")
            context["source_username"] = None
            context["source_hostname"] = None
            source_path = "/home/source-user/projects/sava"
            entry = {"path": setting, "content": json.dumps({"lastProject": source_path}), "mode": 0o600}
            with patch.object(ide_and_editors, "collect_allowed_files", return_value=[entry]):
                payload, code, detail = ide_and_editors.collect(context)
            self.assertEqual(code, 0, detail)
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
            context = _context(Path(directory) / "fixture-home", available_tools=set(), sync=sync)
            context["home"] = Path("/home/source-user")
            context["source_username"] = None
            context["source_hostname"] = None
            sentinel = "/home/other-user/projects/private"
            entry = {"path": setting, "content": json.dumps({"lastProject": sentinel}), "mode": 0o600}
            with patch.object(ide_and_editors, "collect_allowed_files", return_value=[entry]):
                payload, code, detail = ide_and_editors.collect(context)

        self.assertEqual(code, 20)
        self.assertEqual(payload["settings"], [])
        self.assertNotIn(sentinel, repr(payload) + detail)


if __name__ == "__main__":
    unittest.main()
