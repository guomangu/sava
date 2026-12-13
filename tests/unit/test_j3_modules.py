from __future__ import annotations

import copy
import importlib
import json
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scripts.lib.sanitizer import audit_manifest, load_rules  # noqa: E402

J3_MODULES = (
    "python",
    "rust",
    "go_and_langs",
    "ide_and_editors",
    "containers",
    "ai_and_cli",
    "extra_pkg_managers",
    "git_repos",
    "system_extras",
)
MISSING_MODULES = [
    name for name in J3_MODULES if not (PROJECT_ROOT / "scripts" / "modules" / f"{name}.py").is_file()
]


class FakeRunner:
    def __init__(self, handler: Any | None = None) -> None:
        self.handler = handler or (lambda argv, kwargs: subprocess.CompletedProcess(argv, 0, "", ""))
        self.calls: list[tuple[list[str], dict[str, Any]]] = []

    def __call__(self, argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        copied = list(argv)
        options = dict(kwargs)
        self.calls.append((copied, options))
        result = self.handler(copied, options)
        if not isinstance(result, subprocess.CompletedProcess):
            raise TypeError("fake runner handler must return CompletedProcess")
        return result


def _read_project_sync() -> dict[str, Any]:
    with (PROJECT_ROOT / "config" / "sync.toml").open("rb") as stream:
        return tomllib.load(stream)


def _context(
    home: Path,
    *,
    available_tools: set[str] | None = None,
    runner: FakeRunner | None = None,
    sync: dict[str, Any] | None = None,
) -> dict[str, Any]:
    home.mkdir(parents=True, exist_ok=True)
    return {
        "project_root": PROJECT_ROOT,
        "home": home,
        # Lists implement the contract shared by all modules, including
        # frontend collectors that accept Sequence rather than set.
        "available_tools": [] if available_tools is None else sorted(available_tools),
        "run_command": runner or FakeRunner(),
        "sync": copy.deepcopy(sync if sync is not None else _read_project_sync()),
        "rules": load_rules(PROJECT_ROOT / "config" / "sanitize-rules.toml"),
        "source_username": "sava-fixture-user-71",
        "source_hostname": "sava-fixture-host-71",
        "source_fedora_version": "44",
        "target_fedora_version": "45",
        "target_gnome_shell_version": "51",
        "backup_root": home / ".local" / "state" / "sava" / "backups",
        "dry_run": False,
        "no_gui": False,
        "has_gui": True,
    }


def _module(name: str) -> Any:
    return importlib.import_module(f"scripts.modules.{name}")


@unittest.skipIf(MISSING_MODULES, "J3 module branches have not all been integrated: " + ", ".join(MISSING_MODULES))
class J3ModuleContractTests(unittest.TestCase):
    def test_all_nine_modules_are_registered_and_have_both_entry_points(self) -> None:
        from scripts.lib import orchestrator

        for name in J3_MODULES:
            with self.subTest(module=name):
                self.assertIn(name, orchestrator.MODULE_FILE_NAMES)
                module = _module(name)
                self.assertTrue(callable(getattr(module, "collect", None)))
                self.assertTrue(callable(getattr(module, "apply", None)))

    def test_policy_disables_ollama_model_inventory_and_keeps_file_allowlists_empty(self) -> None:
        sync = _read_project_sync()
        self.assertFalse(sync["modules"]["ai_and_cli"].get("collect_ollama_model_names", False))
        self.assertEqual(sync["modules"]["containers"].get("quadlet_file_allow"), [])
        self.assertEqual(sync["modules"]["system_extras"].get("user_unit_file_allow"), [])
        self.assertIn("Chemins HOME relatifs exacts", (PROJECT_ROOT / "config" / "sync.toml").read_text(encoding="utf-8"))

    def test_ollama_is_never_queried_even_if_the_executable_is_present(self) -> None:
        ai = _module("ai_and_cli")
        runner = FakeRunner()
        with tempfile.TemporaryDirectory() as directory:
            payload, code, _detail = ai.collect(
                _context(Path(directory) / "fixture-home", available_tools={"ollama"}, runner=runner)
            )
        self.assertEqual(code, 10)
        self.assertNotIn("ollama", repr(payload).casefold())
        self.assertFalse(any(argv and argv[0] == "ollama" for argv, _options in runner.calls))

    def test_audit_allows_gnome_extension_uuid_but_rejects_email_in_other_module_value(self) -> None:
        sync = _read_project_sync()
        rules = load_rules(PROJECT_ROOT / "config" / "sanitize-rules.toml")
        manifest = {
            "schema_version": 1,
            "source": {"os_family": "Fedora", "fedora_release": "44", "arch": "x86_64"},
            "modules": {
                "gnome": {"dconf": "", "extensions": [{"uuid": "fixture@extensions.invalid", "enabled": True}]},
                "python": {"uv_tools": []},
            },
            "dotfiles": [],
        }
        findings = audit_manifest(manifest, rules=rules, sync_rules=sync)
        self.assertNotIn("personal_email", {finding.rule for finding in findings})

        manifest["modules"]["python"] = {"uv_tools": ["person@example.invalid"]}
        findings = audit_manifest(manifest, rules=rules, sync_rules=sync)
        self.assertIn("personal_email", {finding.rule for finding in findings})

    def test_groups_with_no_available_tools_are_skipped_without_commands(self) -> None:
        # Explicitly disable the file-only subcollectors too; an empty CLI
        # inventory must not be mistaken for an error on a clean target.
        sync = _read_project_sync()
        modules = sync["modules"]
        modules["ide_and_editors"]["editor_settings_allow"] = []
        modules["containers"]["quadlet_file_allow"] = []
        modules["git_repos"]["topgrade_config_allow"] = []
        modules["system_extras"]["user_unit_file_allow"] = []

        with tempfile.TemporaryDirectory() as directory:
            runner = FakeRunner()
            home = Path(directory) / "fixture-home"
            context = _context(home, available_tools=set(), runner=runner, sync=sync)
            for name in J3_MODULES:
                with self.subTest(module=name):
                    payload, code, detail = _module(name).collect(context)
                    self.assertIsInstance(payload, dict)
                    self.assertEqual(code, 10, detail)
            self.assertEqual(runner.calls, [])

    def test_absent_optional_tools_do_not_make_a_successful_group_partial(self) -> None:
        cases = {
            "python": (
                {"uv"},
                lambda argv: subprocess.CompletedProcess(argv, 0, "ruff v0.1.0\n", ""),
                {"uv_tools": ["ruff"], "pipx_tools": [], "poetry_plugins": [], "pipx_injected": {}},
            ),
            "rust": (
                {"rustup"},
                lambda argv: subprocess.CompletedProcess(
                    argv,
                    0,
                    "stable-x86_64-unknown-linux-gnu (default)\n"
                    if argv[1:3] in (["toolchain", "list"], ["show", "active-toolchain"])
                    else "x86_64-unknown-linux-gnu\n",
                    "",
                ),
                None,
            ),
            "go_and_langs": (
                {"go"},
                lambda argv: subprocess.CompletedProcess(argv, 0, "", ""),
                None,
            ),
            "ai_and_cli": (
                {"gh"},
                lambda argv: subprocess.CompletedProcess(argv, 0, "cli/gh-extension-fixture\n", ""),
                None,
            ),
            "extra_pkg_managers": (
                {"brew"},
                lambda argv: subprocess.CompletedProcess(
                    argv,
                    0,
                    "fixture-formula\n" if argv[1:2] == ["leaves"] else "",
                    "",
                ),
                None,
            ),
        }
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name, (tools, responder, expected) in cases.items():
                with self.subTest(module=name):
                    runner = FakeRunner(lambda argv, _kwargs, respond=responder: respond(argv))
                    sync = _read_project_sync()
                    if name == "ide_and_editors":
                        sync["modules"][name]["editor_settings_allow"] = []
                    fixture_home = root / name
                    context = _context(
                        fixture_home,
                        available_tools=tools,
                        runner=runner,
                        sync=sync,
                    )
                    payload, code, detail = _module(name).collect(context)
                    if name == "go_and_langs":
                        # GOPATH is a known source location inside the fixture;
                        # its empty `bin` directory is a successful inventory.
                        runner = FakeRunner(
                            lambda argv, _kwargs, home=fixture_home: subprocess.CompletedProcess(
                                argv,
                                0,
                                str(home) if argv[1:3] == ["env", "GOPATH"] else "",
                                "",
                            )
                        )
                        context["run_command"] = runner
                        payload, code, detail = _module(name).collect(context)
                    self.assertEqual(code, 0, detail)
                    if expected is not None:
                        self.assertEqual(payload, expected)
                    self.assertTrue(runner.calls)

    def test_system_extras_empty_font_and_unit_lists_are_successful(self) -> None:
        system = _module("system_extras")
        sync = _read_project_sync()
        sync["modules"]["system_extras"]["user_unit_file_allow"] = []

        def respond(argv: list[str], _kwargs: dict[str, Any]) -> subprocess.CompletedProcess[str]:
            output = "0 unit files listed.\n" if argv[0] == "systemctl" else ""
            return subprocess.CompletedProcess(argv, 0, output, "")

        with tempfile.TemporaryDirectory() as directory:
            context = _context(
                Path(directory) / "fixture-home",
                available_tools={"systemctl", "fc-list"},
                runner=FakeRunner(respond),
                sync=sync,
            )
            payload, code, detail = system.collect(context)
        self.assertIn(code, {0, 10}, detail)
        self.assertEqual(payload["enabled_user_units"], [])
        self.assertEqual(payload["font_names"], [])

    def test_present_tool_errors_are_partial_and_raw_output_is_not_reported(self) -> None:
        sentinel = "auth_token=fixture-secret-71"
        cases = {
            "python": ("uv", ["uv", "tool", "list"], 19, f"ERROR: {sentinel}"),
            "rust": ("rustup", ["rustup", "toolchain", "list", "--installed"], 19, f"ERROR: {sentinel}"),
            "go_and_langs": ("go", ["go", "env", "GOPATH"], 19, f"ERROR: {sentinel}"),
            "ide_and_editors": ("code", ["code", "--list-extensions", "--show-versions"], 0, f"invalid extension output {sentinel}"),
            "containers": ("distrobox", ["distrobox", "list", "--no-color"], 0, f"= {sentinel}"),
            "ai_and_cli": ("gh", ["gh", "extension", "list"], 0, f"private/{sentinel}"),
            "extra_pkg_managers": ("snap", ["snap", "list", "--color=never"], 19, f"{sentinel}"),
            "system_extras": (
                "systemctl",
                ["systemctl", "--user", "list-unit-files", "--state=enabled", "--no-legend", "--no-pager"],
                0,
                f"unknown listing {sentinel}",
            ),
        }
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name, (tool, expected_argv, status, output) in cases.items():
                with self.subTest(module=name):
                    sync = _read_project_sync()
                    if name == "ide_and_editors":
                        sync["modules"][name]["editor_settings_allow"] = []
                    if name == "containers":
                        sync["modules"][name]["quadlet_file_allow"] = []
                    if name == "system_extras":
                        sync["modules"][name]["user_unit_file_allow"] = []

                    def respond(argv: list[str], _kwargs: dict[str, Any]) -> subprocess.CompletedProcess[str]:
                        if argv == expected_argv:
                            return subprocess.CompletedProcess(argv, status, output, "private stderr fixture")
                        if name == "python" and argv == ["uv", "tool", "list"]:
                            return subprocess.CompletedProcess(argv, status, output, "private stderr fixture")
                        # Rust and editor CLIs may perform a compatibility
                        # fallback/list query. Keep every synthetic response
                        # bounded and non-sensitive.
                        return subprocess.CompletedProcess(argv, status, output, "private stderr fixture")

                    runner = FakeRunner(respond)
                    context = _context(
                        root / name,
                        available_tools={tool},
                        runner=runner,
                        sync=sync,
                    )
                    payload, code, detail = _module(name).collect(context)
                    self.assertIn(code, {20}, detail)
                    rendered = repr(payload) + detail
                    self.assertNotIn(sentinel, rendered)
                    self.assertNotIn("private stderr fixture", rendered)
                    self.assertNotIn("private stderr fixture", detail)
                    self.assertTrue(runner.calls)

            # Topgrade is a configuration-only collector. Use a malformed
            # synthetic TOML fixture with a marker that must not reach logs.
            sync = _read_project_sync()
            home = root / "git-home"
            config = home / ".config" / "topgrade.toml"
            config.parent.mkdir(parents=True)
            config.write_text(f"[git\nrepos = ['{sentinel}']\n", encoding="utf-8")
            context = _context(home, sync=sync)
            context["sync_path"] = PROJECT_ROOT / "config" / "sync.toml"
            context["rules_path"] = PROJECT_ROOT / "config" / "sanitize-rules.toml"
            payload, code, detail = _module("git_repos").collect(context)
            self.assertEqual(code, 20)
            self.assertNotIn(sentinel, repr(payload) + detail)

    def test_dry_run_for_empty_payloads_is_pure_across_all_nine_modules(self) -> None:
        empty_payloads = {
            "python": {"uv_tools": [], "pipx_tools": [], "poetry_plugins": [], "pipx_injected": {}},
            "rust": {"toolchains": [], "default_toolchain": None, "cargo_crates": []},
            "go_and_langs": {
                "go_modules": [], "mise_tools": [], "mise_config_tools": [],
                "asdf_plugins": [], "asdf_config_tools": [], "sdkman_candidates": [],
                "gem_packages": [], "composer_packages": [],
            },
            "ide_and_editors": {"extensions": {}, "settings": []},
            "containers": {"distrobox": [], "toolbox": [], "quadlets": []},
            "ai_and_cli": {"gh_extensions": [], "krew_plugins": [], "helm_plugins": []},
            "extra_pkg_managers": {
                "brew_formulae": [], "brew_casks": [], "snap_packages": [], "appman_packages": [],
            },
            "git_repos": {"repositories": []},
            "system_extras": {"enabled_user_units": [], "user_unit_files": [], "font_names": []},
        }
        sync = _read_project_sync()
        sync["modules"]["ide_and_editors"]["editor_settings_allow"] = []
        sync["modules"]["containers"]["quadlet_file_allow"] = []
        sync["modules"]["git_repos"]["topgrade_config_allow"] = []
        sync["modules"]["system_extras"]["user_unit_file_allow"] = []
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runner = FakeRunner()
            for name, payload in empty_payloads.items():
                with self.subTest(module=name):
                    home = root / name
                    context = _context(home, available_tools=set(), runner=runner, sync=sync)
                    context["dry_run"] = True
                    code, _detail = _module(name).apply(payload, context)
                    self.assertIn(code, {0, 10, 20})
                    self.assertEqual(list(home.iterdir()), [])
                    self.assertFalse(context["backup_root"].exists())
            self.assertEqual(runner.calls, [])

    def test_empty_systemd_inventory_is_not_a_format_error(self) -> None:
        system = _module("system_extras")
        sentinel = "0 unit files listed.\n"
        runner = FakeRunner(
            lambda argv, _kwargs: subprocess.CompletedProcess(argv, 0, sentinel, "")
        )
        sync = _read_project_sync()
        sync["modules"]["system_extras"]["user_unit_file_allow"] = []
        with tempfile.TemporaryDirectory() as directory:
            context = _context(
                Path(directory) / "fixture-home",
                available_tools={"systemctl"},
                runner=runner,
                sync=sync,
            )
            payload, code, detail = system.collect(context)
        self.assertIn(code, {0, 10}, detail)
        self.assertEqual(payload["enabled_user_units"], [])
        self.assertNotIn("PARTIAL", detail)

    def test_editor_extension_failure_does_not_force_or_block_later_ids(self) -> None:
        ide = _module("ide_and_editors")
        calls: list[list[str]] = []

        def respond(argv: list[str], _kwargs: dict[str, Any]) -> subprocess.CompletedProcess[str]:
            calls.append(argv)
            if argv[1:2] == ["--list-extensions"]:
                return subprocess.CompletedProcess(argv, 0, "", "")
            if argv[-1] == "first.publisher":
                return subprocess.CompletedProcess(argv, 1, "compatibility refused", "")
            return subprocess.CompletedProcess(argv, 0, "", "")

        with tempfile.TemporaryDirectory() as directory:
            context = _context(
                Path(directory) / "fixture-home",
                available_tools={"code"},
                runner=FakeRunner(respond),
            )
            code, detail = ide.apply(
                {"extensions": {"code": ["first.publisher", "second.publisher"]}, "settings": []},
                context,
            )
        install_calls = [argv for argv in calls if argv[1:2] == ["--install-extension"]]
        self.assertEqual(code, 20, detail)
        self.assertEqual([argv[-1] for argv in install_calls], ["first.publisher", "second.publisher"])
        self.assertTrue(all("--force" not in argv for argv in calls))

    def test_allowlisted_quadlet_is_flat_and_secret_options_are_omitted(self) -> None:
        containers = _module("containers")
        relative = ".config/containers/systemd/dev.container"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            home = root / "fixture-home"
            target = home / relative
            target.parent.mkdir(parents=True)
            target.write_text(
                "[Container]\nImage=registry.fedoraproject.org/fedora:latest\n"
                "ContainerName=dev\nEnvironment=API_TOKEN=fixture-secret-quadlet\n",
                encoding="utf-8",
            )
            sync_path = root / "sync.toml"
            sync_path.write_text(
                '[dotfiles]\nallow = ["' + relative + '"]\n', encoding="utf-8"
            )
            sync = _read_project_sync()
            sync["dotfiles"]["allow"] = [relative]
            sync["modules"]["containers"]["quadlet_file_allow"] = [relative]
            sync["modules"]["containers"]["collect_distrobox_declarations"] = False
            sync["modules"]["containers"]["collect_toolbox_declarations"] = False
            context = _context(home, sync=sync)
            context["sync_path"] = sync_path
            context["rules_path"] = PROJECT_ROOT / "config" / "sanitize-rules.toml"
            payload, code, detail = containers.collect(context)

            unsafe_code, _unsafe_detail = containers.apply(
                {
                    "distrobox": [],
                    "toolbox": [],
                    "quadlets": [
                        {
                            "path": relative.replace(".container", ".volume"),
                            "content": "[Volume]\nVolumeName=fixture\n",
                            "mode": 0o600,
                        }
                    ],
                },
                context,
            )

        self.assertEqual(code, 20, detail)
        self.assertEqual(unsafe_code, 1)
        self.assertEqual(payload["quadlets"], [])
        self.assertNotIn("fixture-secret-quadlet", repr(payload) + detail)
        self.assertEqual(containers._allowed_quadlet_paths({"sync": {"modules": {"containers": {"quadlet_file_allow": [relative.replace(".container", ".volume")]}}}}), [])

    def test_quadlet_symlink_is_not_followed(self) -> None:
        containers = _module("containers")
        relative = ".config/containers/systemd/dev.container"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            home = root / "fixture-home"
            parent = home / ".config" / "containers" / "systemd"
            parent.mkdir(parents=True)
            outside = root / "outside.fixture"
            outside.write_text("private payload sentinel", encoding="utf-8")
            (parent / "dev.container").symlink_to(outside)
            sync_path = root / "sync.toml"
            sync_path.write_text('[dotfiles]\nallow = ["' + relative + '"]\n', encoding="utf-8")
            sync = _read_project_sync()
            sync["dotfiles"]["allow"] = [relative]
            sync["modules"]["containers"]["quadlet_file_allow"] = [relative]
            sync["modules"]["containers"]["collect_distrobox_declarations"] = False
            sync["modules"]["containers"]["collect_toolbox_declarations"] = False
            context = _context(home, sync=sync)
            context["sync_path"] = sync_path
            payload, code, detail = containers.collect(context)
        self.assertEqual(code, 20)
        self.assertEqual(payload["quadlets"], [])
        self.assertNotIn("private payload sentinel", repr(payload) + detail)

    def test_git_repositories_collect_only_safe_topgrade_destinations(self) -> None:
        git_repos = _module("git_repos")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            home = root / "fixture-home"
            config = home / ".config" / "topgrade.toml"
            config.parent.mkdir(parents=True)
            config.write_text(
                '[git]\nrepos = ["{{HOME}}/src/editor", "../../unknown-path-marker"]\n',
                encoding="utf-8",
            )
            context = _context(home)
            payload, code, detail = git_repos.collect(context)
        self.assertEqual(code, 20, detail)
        self.assertEqual(payload["repositories"], [{"path": "src/editor"}], detail)
        self.assertNotIn("unknown-path-marker", repr(payload) + detail)

    def test_user_unit_file_restore_dry_run_and_backup_are_fixture_only(self) -> None:
        system = _module("system_extras")
        relative = ".config/systemd/user/sava-fixture.service"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            home = root / "fixture-home"
            target = home / relative
            target.parent.mkdir(parents=True)
            target.write_text("old fixture unit\n", encoding="utf-8")
            sync_path = root / "sync.toml"
            sync_path.write_text('[dotfiles]\nallow = ["' + relative + '"]\n', encoding="utf-8")
            sync = _read_project_sync()
            sync["dotfiles"]["allow"] = [relative]
            sync["modules"]["system_extras"]["user_unit_file_allow"] = [relative]
            context = _context(home, sync=sync)
            backup = context["backup_root"]
            context["sync_path"] = sync_path
            payload = {
                "enabled_user_units": [],
                "user_unit_files": [
                    {
                        "path": relative,
                        "content": "[Unit]\nDescription=Sava fixture\n[Service]\nExecStart=/usr/bin/true\n",
                        "mode": 0o600,
                    }
                ],
                "font_names": [],
            }
            context["dry_run"] = True
            code, _detail = system.apply(payload, context)
            self.assertEqual(code, 0)
            self.assertEqual(target.read_text(encoding="utf-8"), "old fixture unit\n")
            self.assertFalse(backup.exists())

            context["dry_run"] = False
            code, detail = system.apply(payload, context)
            self.assertEqual(code, 0, detail)
            self.assertIn("ExecStart", target.read_text(encoding="utf-8"))
            backups = list(backup.rglob("sava-fixture.service"))
            self.assertEqual(len(backups), 1)
            self.assertEqual(backups[0].read_text(encoding="utf-8"), "old fixture unit\n")

            # Applying the same configuration again is idempotent and keeps
            # the original pre-change backup intact.
            code, detail = system.apply(payload, context)
            self.assertEqual(code, 0, detail)
            self.assertEqual(len(list(backup.rglob("sava-fixture.service"))), 1)


if __name__ == "__main__":
    unittest.main()
