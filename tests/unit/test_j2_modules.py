from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
import io
import warnings
import zipfile
from pathlib import Path
from unittest.mock import patch

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scripts.modules import dotfiles_and_shell, node  # noqa: E402
from scripts.lib.sanitizer import canonical_json  # noqa: E402

if (PROJECT_ROOT / "scripts" / "modules" / "dnf.py").is_file() and (
    PROJECT_ROOT / "scripts" / "lib" / "gnome_ext_installer.py"
).is_file():
    from scripts.modules import dnf, flatpak, gnome  # noqa: E402
    from scripts.lib import gnome_ext_installer  # noqa: E402
else:  # pragma: no cover - temporary while sibling worktree is active
    dnf = flatpak = gnome = gnome_ext_installer = None  # type: ignore[assignment]


class FakeRunner:
    def __init__(self, *, npm_output: str | None = None) -> None:
        self.npm_output = npm_output or '{"dependencies":{}}'
        self.calls: list[tuple[list[str], dict[str, object]]] = []

    def __call__(self, argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        self.calls.append((list(argv), dict(kwargs)))
        return subprocess.CompletedProcess(argv, 0, stdout=self.npm_output, stderr="")


class IsolatedNpmRunner(FakeRunner):
    def __init__(self, *, npm_output: str | None = None) -> None:
        super().__init__(npm_output=npm_output)
        self.config_pairs: list[tuple[Path, Path]] = []

    def __call__(self, argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        if argv and argv[0] == "npm":
            user_option = next((arg for arg in argv if arg.startswith("--userconfig=")), None)
            global_option = next((arg for arg in argv if arg.startswith("--globalconfig=")), None)
            if user_option is None or global_option is None or "/dev/null" in argv:
                raise AssertionError("npm must receive two distinct temporary config files")
            user_config = Path(user_option.split("=", 1)[1])
            global_config = Path(global_option.split("=", 1)[1])
            if user_config == global_config or user_config.parent != global_config.parent:
                raise AssertionError("npm config files must be distinct and share a private directory")
            if not str(user_config.parent).startswith("/tmp/sava-npm-"):
                raise AssertionError("npm config directory must be private and temporary")
            if user_config.name != "user.npmrc" or global_config.name != "global.npmrc":
                raise AssertionError("unexpected npm config file names")
            for path in (user_config, global_config):
                if not path.is_file() or path.read_bytes() != b"":
                    raise AssertionError("npm config must exist and be empty during the command")
                if path.stat().st_mode & 0o777 != 0o600:
                    raise AssertionError("npm config must have private permissions")
            self.config_pairs.append((user_config, global_config))
        return super().__call__(argv, **kwargs)


class NodeModuleTests(unittest.TestCase):
    def test_collection_keeps_only_valid_global_package_names(self) -> None:
        output = json.dumps(
            {
                "dependencies": {
                    "typescript": {"version": "5.0.0"},
                    "@scope/safe-lib": {"version": "1.0.0"},
                    "npm": {"version": "10.0.0"},
                    "corepack": {"version": "0.0.0"},
                    "bad;touch /tmp/sava-test": {"version": "1.0.0"},
                }
            }
        )
        runner = IsolatedNpmRunner(npm_output=output)
        with patch.object(node.shutil, "which", return_value="/fake/npm"):
            payload, code, detail = node.collect({"run_command": runner})

        self.assertEqual(code, 0)
        self.assertEqual(payload, {"npm": ["@scope/safe-lib", "typescript"]})
        self.assertNotIn("bad;touch", detail)
        argv, kwargs = runner.calls[0]
        self.assertEqual(argv[0:4], ["npm", "list", "--global", "--depth=0"])
        self.assertEqual(len(runner.config_pairs), 1)
        self.assertFalse(any(path.exists() for path in runner.config_pairs[0]))
        self.assertFalse(kwargs["privileged"])
        self.assertNotIn("shell", kwargs)

    def test_collection_skips_when_npm_is_missing_without_calling_runner(self) -> None:
        runner = IsolatedNpmRunner()
        with patch.object(node.shutil, "which", return_value=None):
            payload, code, _detail = node.collect({"run_command": runner})
        self.assertEqual(code, 10)
        self.assertEqual(payload, {"npm": []})
        self.assertEqual(runner.calls, [])

    def test_apply_dry_run_does_not_install_or_write_to_fixture_home(self) -> None:
        runner = IsolatedNpmRunner()
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir) / "target-home"
            home.mkdir()
            (home / ".npm-global/lib/node_modules").mkdir(parents=True)
            with patch.object(node.shutil, "which", return_value="/fake/npm"):
                code, detail = node.apply(
                    {"npm": ["typescript"]},
                    {"home": home, "dry_run": True, "run_command": runner},
                )

            self.assertEqual(code, 0)
            self.assertIn("Simulation", detail)
            self.assertIn("PATH", detail)
            self.assertEqual(len(runner.calls), 1)
            self.assertEqual(runner.calls[0][0][1], "list")
            self.assertEqual(list((home / ".npm-global/lib/node_modules").iterdir()), [])
        self.assertEqual(len(runner.config_pairs), 1)
        self.assertFalse(any(path.exists() for path in runner.config_pairs[0]))

    def test_apply_uses_user_prefix_and_rejects_unsafe_names(self) -> None:
        runner = IsolatedNpmRunner()
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir) / "target-home"
            home.mkdir()
            (home / ".npm-global").mkdir()
            with patch.object(node.shutil, "which", return_value="/fake/npm"):
                rejected, _detail = node.apply(
                    {"npm": ["typescript", "bad;touch /tmp/sava-test"]},
                    {"home": home, "dry_run": False, "run_command": runner},
                )
                self.assertEqual(rejected, 1)
                self.assertEqual(runner.calls, [])

                applied, detail = node.apply(
                    {"npm": ["typescript"]},
                    {"home": home, "dry_run": False, "run_command": runner},
                )

            self.assertEqual(applied, 0)
            self.assertEqual(len(runner.config_pairs), 2)
            self.assertTrue(all(not path.exists() for pair in runner.config_pairs for path in pair))
            install_argv = runner.calls[-1][0]
            self.assertEqual(install_argv[:3], ["npm", "install", "--global"])
            self.assertIn(f"--prefix={home / '.npm-global'}", install_argv)
            self.assertEqual(install_argv[-1], "typescript")
            self.assertIn("PATH", detail)
            self.assertFalse(runner.calls[-1][1]["privileged"])


class DotfilesModuleTests(unittest.TestCase):
    def test_collect_uses_only_explicit_allowlist_and_redacts_source_identity(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir) / "source-home"
            home.mkdir()
            gitconfig = home / ".gitconfig"
            gitconfig.write_text(
                "[core]\n\teditor = vim\n"
                "[alias]\n\tco = checkout\n"
                "[user]\n\tname = alice\n\temail = alice@example.invalid\n"
                "[custom]\n\thost = workstation42\n",
                encoding="utf-8",
            )
            (home / "unlisted-personal-file.txt").write_text(
                "private fixture data", encoding="utf-8"
            )

            payload, code, detail = dotfiles_and_shell.collect(
                {
                    "home": home,
                    "source_username": "alice",
                    "source_hostname": "workstation42",
                    "shell": "/bin/bash",
                }
            )

            self.assertEqual(code, 0)
            self.assertEqual(payload["shell"], "bash")
            self.assertEqual([entry["path"] for entry in payload["dotfiles"]], [".gitconfig"])
            rendered = repr(payload)
            self.assertNotIn("alice", rendered)
            self.assertNotIn("workstation42", rendered)
            self.assertNotIn("alice@example.invalid", rendered)
            self.assertNotIn("private fixture data", rendered)
            self.assertIn("editor = vim", rendered)
            self.assertNotIn("alice", detail)

    def test_missing_explicit_home_is_skipped(self) -> None:
        payload, code, _detail = dotfiles_and_shell.collect({"shell": "/bin/bash"})
        self.assertEqual(code, 10)
        self.assertEqual(payload["dotfiles"], [])

    def test_shell_mismatch_is_partial_and_never_changes_account_shell(self) -> None:
        calls: list[list[str]] = []

        def runner(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            calls.append(list(argv))
            return subprocess.CompletedProcess(argv, 0, "", "")

        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir) / "target-home"
            home.mkdir()
            payload = {
                "shell": "zsh",
                "dotfiles": [
                    {
                        "path": ".config/topgrade.toml",
                        "content": "[misc]\nassume_yes = true\n",
                        "mode": 0o600,
                    }
                ],
            }
            code, _detail = dotfiles_and_shell.apply(
                payload,
                {"home": home, "shell": "bash", "run_command": runner, "dry_run": False},
            )
            self.assertEqual(code, 20)
            self.assertEqual(calls, [])
            self.assertIn("assume_yes = true", (home / ".config" / "topgrade.toml").read_text(encoding="utf-8"))

    def test_matching_shell_keeps_dotfile_restore_available_without_chsh(self) -> None:
        calls: list[list[str]] = []

        def runner(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            calls.append(list(argv))
            return subprocess.CompletedProcess(argv, 0, "", "")

        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir) / "target-home"
            home.mkdir()
            payload = {
                "shell": "bash",
                "dotfiles": [
                    {
                        "path": ".config/topgrade.toml",
                        "content": "[misc]\nassume_yes = true\n",
                        "mode": 0o600,
                    }
                ],
            }
            code, _detail = dotfiles_and_shell.apply(
                payload,
                {"home": home, "shell": "bash", "run_command": runner, "dry_run": False},
            )
            self.assertEqual(code, 0)
            self.assertEqual(calls, [])
            self.assertIn("assume_yes = true", (home / ".config" / "topgrade.toml").read_text(encoding="utf-8"))

    def test_apply_dry_run_plans_without_creating_target_or_backup(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir) / "target-home"
            home.mkdir()
            backup = Path(temp_dir) / "backups"
            payload = {
                "dotfiles": [
                    {
                        "path": ".config/topgrade.toml",
                        "content": "[misc]\nassume_yes = true\n",
                        "mode": 0o600,
                    }
                ]
            }

            code, detail = dotfiles_and_shell.apply(
                payload,
                {"home": home, "backup_root": backup, "dry_run": True},
            )

            self.assertEqual(code, 0)
            self.assertIn("Simulation", detail)
            self.assertFalse((home / ".config" / "topgrade.toml").exists())
            self.assertFalse(backup.exists())

    def test_apply_backs_up_fixture_before_replacing_file(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir) / "target-home"
            target = home / ".config" / "topgrade.toml"
            target.parent.mkdir(parents=True)
            target.write_text("old fixture", encoding="utf-8")
            backup = home / ".local" / "state" / "sava" / "backups"
            payload = {
                "dotfiles": [
                    {
                        "path": ".config/topgrade.toml",
                        "content": "[misc]\nassume_yes = true\n",
                        "mode": 0o600,
                    }
                ]
            }

            code, _detail = dotfiles_and_shell.apply(
                payload,
                {"home": home, "backup_root": backup, "dry_run": False},
            )

            self.assertEqual(code, 0)
            self.assertIn("assume_yes = true", target.read_text(encoding="utf-8"))
            backups = list(backup.rglob("topgrade.toml"))
            self.assertEqual(len(backups), 1)
            self.assertEqual(backups[0].read_text(encoding="utf-8"), "old fixture")


@unittest.skipIf(dnf is None, "Fedora modules are not integrated yet")
class DnfModuleTests(unittest.TestCase):
    @staticmethod
    def _repo_config(
        repo_id: str,
        key_path: Path,
        *,
        release: str,
        baseurl: str | None = None,
        gpgkey: str | None = None,
        enabled: str = "1",
        gpgcheck: str = "1",
        pkg_gpgcheck: str = "1",
    ) -> str:
        url = baseurl or f"https://download-ib01.fedoraproject.org/pub/fedora/linux/releases/{release}/Everything/x86_64/os/"
        key = gpgkey or key_path.as_uri()
        return (
            f'======== "{repo_id}" repository configuration\n'
            f"enabled: {enabled}\n"
            f"gpgcheck: {gpgcheck}\n"
            f"pkg_gpgcheck: {pkg_gpgcheck}\n"
            f"baseurl: {url}\n"
            f"gpgkey: {key}\n"
        )

    class Runner:
        def __init__(
            self,
            *,
            release: str = "45",
            key_path: Path | None = None,
            configs: dict[str, str] | None = None,
            repo_ids: list[str] | None = None,
            available_packages: str = "vim-enhanced\n",
            userinstalled_packages: str = "vim-enhanced\nkernel-core\nfedora-release\n",
            repo_json_output: str | None = None,
            repo_text_output: str | None = None,
        ) -> None:
            self.release = release
            self.key_path = key_path
            self.configs = configs or {}
            self.repo_ids = (
                ["main", "fedora", "updates", "rpmfusion-free"]
                if repo_ids is None
                else list(repo_ids)
            )
            self.available_packages = available_packages
            self.userinstalled_packages = userinstalled_packages
            self.repo_json_output = repo_json_output
            self.repo_text_output = repo_text_output
            self.calls: list[tuple[list[str], dict[str, object]]] = []

        def __call__(self, argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            self.calls.append((list(argv), dict(kwargs)))
            if argv[1:2] == ["repoquery"] and "--userinstalled" in argv:
                return subprocess.CompletedProcess(argv, 0, self.userinstalled_packages, "")
            if argv[1:4] == ["repo", "list", "--enabled"] and argv[-1:] == ["--json"]:
                data = self.repo_json_output
                if data is None:
                    data = json.dumps([{"repo_id": item, "enabled": True} for item in self.repo_ids])
                return subprocess.CompletedProcess(argv, 0, data, "")
            if argv[1:3] == ["repo", "list"]:
                table = self.repo_text_output
                if table is None:
                    table = "repo id repo name status\n" + "\n".join(
                        f"{item} Repository enabled" for item in self.repo_ids
                    ) + "\n"
                return subprocess.CompletedProcess(argv, 0, table, "")
            if argv[1].startswith("--dump-repo-config="):
                repo_id = argv[1].split("=", 1)[1]
                config = self.configs.get(repo_id, "")
                return subprocess.CompletedProcess(argv, 0 if config else 1, config, "")
            if "--available" in argv:
                return subprocess.CompletedProcess(argv, 0, self.available_packages, "")
            if "install" in argv:
                return subprocess.CompletedProcess(argv, 0, "", "")
            return subprocess.CompletedProcess(argv, 1, "", "")

    def _trusted_context(self, runner: Runner, trusted_dir: Path, *, dry_run: bool = False) -> dict[str, object]:
        return {
            "dnf_command": "dnf5",
            "run_command": runner,
            "dry_run": dry_run,
            "target_fedora_version": runner.release,
            "arch": "x86_64",
            "trusted_gpg_key_dirs": [trusted_dir],
        }

    def test_collection_uses_effective_repo_ids_without_repo_directory_assumptions(self) -> None:
        for release in ("44", "45"):
            with self.subTest(fedora_release=release):
                runner = self.Runner(release=release, repo_ids=[
                    "main",
                    *(["fedora", "updates", "fedora-cisco-openh264"] if release == "44" else ["fedora", "updates", "rawhide"]),
                    "rpmfusion-free",
                    "copr:copr.fedorainfracloud.org:user:demo",
                ])
                payload, code, _detail = dnf.collect(
                    {"dnf_command": "dnf5", "source_fedora_version": release, "run_command": runner}
                )
                self.assertEqual(code, 0)
                self.assertEqual(payload["packages"], ["vim-enhanced"])
                self.assertEqual(
                    payload["third_party_repository_ids"],
                    ["copr:copr.fedorainfracloud.org:user:demo", "rpmfusion-free"],
                )
                self.assertFalse(payload["repository_auto_enable"])
                commands = [call for call, _kwargs in runner.calls]
                self.assertIn(["dnf5", "repo", "list", "--enabled", "--json"], commands)
                self.assertFalse(any(any(argument.startswith("--dump-repo-config=") for argument in call) for call in commands))
                self.assertFalse(any("/etc/yum.repos.d" in argument for call in commands for argument in call))

    def test_collection_preserves_valid_tabular_repository_fallback(self) -> None:
        runner = self.Runner(
            repo_ids=["fedora", "updates", "rpmfusion-free"],
            repo_json_output="[]",
            repo_text_output=(
                "repo id repo name status\n"
                "fedora Repository enabled\n"
                "updates Repository enabled\n"
                "rpmfusion-free Repository enabled\n"
            ),
        )

        payload, code, detail = dnf.collect(
            {"dnf_command": "dnf5", "source_fedora_version": "45", "run_command": runner}
        )

        self.assertEqual(code, 0, detail)
        self.assertEqual(payload["packages"], ["vim-enhanced"])
        self.assertEqual(payload["third_party_repository_ids"], ["rpmfusion-free"])
        self.assertFalse(payload["repository_auto_enable"])
        commands = [call for call, _kwargs in runner.calls]
        self.assertIn(["dnf5", "repo", "list", "--enabled", "--json"], commands)
        self.assertIn(["dnf5", "repo", "list", "--enabled"], commands)

    def test_collection_accepts_documented_repo_json_id_fields_without_text_fallback(self) -> None:
        for release in ("44", "45"):
            with self.subTest(fedora_release=release):
                runner = self.Runner(
                    release=release,
                    repo_ids=[],
                    repo_json_output=json.dumps(
                        [
                            {"id": "fedora", "is_enabled": True},
                            {"id": "rpmfusion-free", "is_enabled": True},
                        ]
                    ),
                    repo_text_output="unexpected fallback must not be used",
                )

                payload, code, detail = dnf.collect(
                    {"dnf_command": "dnf5", "source_fedora_version": release, "run_command": runner}
                )

                self.assertEqual(code, 0, detail)
                self.assertEqual(payload["packages"], ["vim-enhanced"])
                self.assertEqual(payload["third_party_repository_ids"], ["rpmfusion-free"])
                commands = [call for call, _kwargs in runner.calls]
                self.assertIn(["dnf5", "repo", "list", "--enabled", "--json"], commands)
                self.assertNotIn(["dnf5", "repo", "list", "--enabled"], commands)

    def test_collection_accepts_empty_effective_repository_inventory(self) -> None:
        runner = self.Runner(repo_ids=[], repo_json_output="[]", repo_text_output="")

        payload, code, detail = dnf.collect(
            {"dnf_command": "dnf5", "source_fedora_version": "45", "run_command": runner}
        )

        self.assertEqual(code, 0, detail)
        self.assertEqual(payload["packages"], ["vim-enhanced"])
        self.assertEqual(payload["third_party_repository_ids"], [])
        commands = [call for call, _kwargs in runner.calls]
        self.assertIn(["dnf5", "repo", "list", "--enabled", "--json"], commands)
        self.assertIn(["dnf5", "repo", "list", "--enabled"], commands)

    def test_collection_marks_unknown_repository_text_partial_without_false_ids(self) -> None:
        unexpected_id = "Unexpected-DNF-format"
        runner = self.Runner(
            repo_ids=[],
            repo_json_output="[]",
            repo_text_output=f"{unexpected_id} repository output changed\n",
        )

        payload, code, detail = dnf.collect(
            {"dnf_command": "dnf5", "source_fedora_version": "45", "run_command": runner}
        )

        self.assertEqual(code, 20, detail)
        self.assertIn("unavailable", detail)
        self.assertNotIn(unexpected_id, detail)
        self.assertEqual(payload["packages"], ["vim-enhanced"])
        self.assertEqual(payload["third_party_repository_ids"], [])
        self.assertNotIn(unexpected_id, payload["third_party_repository_ids"])
        commands = [call for call, _kwargs in runner.calls]
        self.assertIn(["dnf5", "repo", "list", "--enabled", "--json"], commands)
        self.assertIn(["dnf5", "repo", "list", "--enabled"], commands)
        self.assertFalse(any("--available" in call or "install" in call for call in commands))

    def test_collection_rejects_mixed_section_and_unknown_repository_text(self) -> None:
        unexpected_text = "Unexpected-DNF-format changed output"
        runner = self.Runner(
            repo_ids=[],
            repo_json_output="[]",
            repo_text_output=f"[rpmfusion-free]\n{unexpected_text}\n",
        )

        payload, code, detail = dnf.collect(
            {"dnf_command": "dnf5", "source_fedora_version": "45", "run_command": runner}
        )

        self.assertEqual(code, 20, detail)
        self.assertIn("unavailable", detail)
        self.assertNotIn(unexpected_text, detail)
        self.assertEqual(payload["packages"], ["vim-enhanced"])
        self.assertEqual(payload["third_party_repository_ids"], [])
        commands = [call for call, _kwargs in runner.calls]
        self.assertIn(["dnf5", "repo", "list", "--enabled", "--json"], commands)
        self.assertIn(["dnf5", "repo", "list", "--enabled"], commands)
        self.assertFalse(any("--available" in call or "install" in call for call in commands))

    def test_collection_bytes_are_reproducible_across_set_inventory_order(self) -> None:
        observations = [
            (
                ["main", "fedora", "updates", "rpmfusion-free", "copr:copr.fedorainfracloud.org:user:demo"],
                "zoxide\nripgrep\nvim-enhanced\nripgrep\nkernel-core\n",
            ),
            (
                ["copr:copr.fedorainfracloud.org:user:demo", "rpmfusion-free", "updates", "fedora", "main"],
                "kernel-core\nripgrep\nvim-enhanced\nzoxide\nzoxide\n",
            ),
        ]
        rendered_manifests: list[str] = []

        for repo_ids, installed_packages in observations:
            with self.subTest(repo_ids=repo_ids):
                runner = self.Runner(
                    release="45",
                    repo_ids=repo_ids,
                    userinstalled_packages=installed_packages,
                )
                payload, code, detail = dnf.collect(
                    {
                        "dnf_command": "dnf5",
                        "source_fedora_version": "45",
                        "run_command": runner,
                    }
                )
                self.assertEqual(code, 0, detail)
                self.assertEqual(payload["packages"], ["ripgrep", "vim-enhanced", "zoxide"])
                self.assertEqual(
                    payload["third_party_repository_ids"],
                    ["copr:copr.fedorainfracloud.org:user:demo", "rpmfusion-free"],
                )
                rendered_manifests.append(
                    canonical_json(
                        {
                            "schema_version": 1,
                            "source": {
                                "os_family": "Fedora",
                                "fedora_release": "45",
                                "arch": "x86_64",
                            },
                            "modules": {"dnf": payload},
                            "dotfiles": [],
                        }
                    )
                )

        self.assertEqual(rendered_manifests[0], rendered_manifests[1])

    def test_apply_limits_availability_and_install_to_verified_repositories(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            trusted_dir = Path(temp_dir) / "trusted-keys"
            trusted_dir.mkdir()
            key_path = trusted_dir / "RPM-GPG-KEY-fedora"
            key_path.write_text("synthetic public key fixture", encoding="utf-8")
            configs = {
                repo_id: self._repo_config(repo_id, key_path, release="45")
                for repo_id in ("fedora", "updates")
            }
            runner = self.Runner(release="45", key_path=key_path, configs=configs, available_packages="jq\nvim-enhanced\n")

            code, _detail = dnf.apply(
                {"packages": ["jq", "vim-enhanced"], "third_party_repository_ids": [], "repository_auto_enable": False},
                self._trusted_context(runner, trusted_dir),
            )

            self.assertEqual(code, 0)
            repo_option = "--repo=fedora,updates"
            availability = next(call for call, _kwargs in runner.calls if "--available" in call)
            install = next(call for call, _kwargs in runner.calls if "install" in call)
            self.assertEqual(availability[availability.index("--qf") + 1], r"%{name}\n")
            self.assertEqual(availability[1], repo_option)
            self.assertEqual(install[1], repo_option)
            scoped_options = [
                argv[index]
                for argv, _kwargs in runner.calls
                for index, argument in enumerate(argv)
                if argument.startswith("--repo=")
            ]
            self.assertEqual(scoped_options, [repo_option, repo_option])

            def offline(argv, **kwargs):
                if "--available" in argv:
                    return subprocess.CompletedProcess(argv, 1, "", "")
                return runner(argv, **kwargs)

            context = self._trusted_context(runner, trusted_dir)
            context["run_command"] = offline
            status, _ = dnf.apply({"packages": ["jq"]}, context)
            self.assertEqual(status, 20)
            self.assertEqual(sum("install" in args for args, _ in runner.calls), 1)
            self.assertNotIn("--repo=rpmfusion-free", scoped_options)
            self.assertIn("--setopt=gpgcheck=True", install)
            self.assertIn("--setopt=auto_import_local_keys=True", install)
            self.assertTrue(next(kwargs["privileged"] for call, kwargs in runner.calls if "install" in call))
            self.assertFalse(any("rpmfusion-free" in call for call, _kwargs in runner.calls))

    def test_fedora_45_dnf5_54_repo_config_header_is_verified(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            trusted_dir = Path(temp_dir) / "trusted-keys"
            trusted_dir.mkdir()
            key_path = trusted_dir / "RPM-GPG-KEY-fedora-45-x86_64"
            key_path.write_text("synthetic Fedora 45 public key", encoding="utf-8")
            config = (
                '======== "fedora" repository configuration: ========\n'
                "enabled = 1\n"
                "gpgcheck = 1\n"
                "pkg_gpgcheck = 1\n"
                "baseurl =\n"
                "metalink = https://mirrors.fedoraproject.org/metalink?repo=fedora-45&arch=x86_64\n"
                "mirrorlist\n"
                f"gpgkey = {key_path.as_uri()}\n"
                "proxy_password\n"
                "proxy_username\n"
            )
            runner = self.Runner(
                release="45",
                configs={"fedora": config},
                repo_ids=["fedora"],
            )

            repos = dnf._verified_fedora_repos(self._trusted_context(runner, trusted_dir), "dnf5")

            self.assertEqual(["fedora"], repos)
            self.assertIn(
                ["dnf5", "--dump-repo-config=fedora"],
                [argv for argv, _kwargs in runner.calls],
            )

    def test_fedora_repo_trust_defaults_and_gpgcheck_aliases(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            trusted_dir = Path(temp_dir) / "trusted-keys"
            trusted_dir.mkdir()
            key_path = trusted_dir / "RPM-GPG-KEY-fedora"
            key_path.write_text("synthetic Fedora public key", encoding="utf-8")
            valid = self._repo_config("fedora", key_path, release="45")
            accepted_configs = (
                ("enabled defaults to true", valid.replace("enabled: 1\n", "", 1)),
                ("pkg_gpgcheck alone", valid.replace("gpgcheck: 1\n", "", 1)),
                ("gpgcheck fallback", valid.replace("pkg_gpgcheck: 1\n", "", 1)),
                (
                    "pkg_gpgcheck takes precedence over disabled gpgcheck",
                    valid.replace("gpgcheck: 1\n", "gpgcheck: 0\n", 1),
                ),
            )

            for label, config in accepted_configs:
                with self.subTest(setting=label):
                    runner = self.Runner(
                        release="45",
                        configs={"fedora": config},
                        repo_ids=["fedora"],
                    )

                    repos = dnf._verified_fedora_repos(
                        self._trusted_context(runner, trusted_dir),
                        "dnf5",
                    )

                    self.assertEqual(["fedora"], repos)

    def test_apply_requires_nonempty_effective_fedora_repo_trust_settings(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            trusted_dir = Path(temp_dir) / "trusted-keys"
            trusted_dir.mkdir()
            key_path = trusted_dir / "RPM-GPG-KEY-fedora"
            key_path.write_text("synthetic Fedora public key", encoding="utf-8")
            valid = self._repo_config("fedora", key_path, release="45")
            invalid_configs = (
                ("disabled repo", valid.replace("enabled: 1\n", "enabled: 0\n", 1)),
                ("empty enabled", valid.replace("enabled: 1\n", "enabled: \n", 1)),
                (
                    "both gpg checks missing",
                    valid.replace("gpgcheck: 1\n", "", 1).replace("pkg_gpgcheck: 1\n", "", 1),
                ),
                (
                    "both gpg checks empty",
                    valid.replace("gpgcheck: 1\n", "gpgcheck: \n", 1).replace("pkg_gpgcheck: 1\n", "pkg_gpgcheck: \n", 1),
                ),
                (
                    "effective pkg_gpgcheck false",
                    valid.replace("pkg_gpgcheck: 1\n", "pkg_gpgcheck: 0\n", 1),
                ),
                (
                    "effective fallback gpgcheck false",
                    valid.replace("pkg_gpgcheck: 1\n", "", 1).replace("gpgcheck: 1\n", "gpgcheck: 0\n", 1),
                ),
                (
                    "effective fallback gpgcheck empty",
                    valid.replace("pkg_gpgcheck: 1\n", "", 1).replace("gpgcheck: 1\n", "gpgcheck: \n", 1),
                ),
                (
                    "effective pkg_gpgcheck empty",
                    valid.replace("pkg_gpgcheck: 1\n", "pkg_gpgcheck: \n", 1),
                ),
            )

            for label, config in invalid_configs:
                with self.subTest(setting=label):
                    runner = self.Runner(
                        release="45",
                        configs={"fedora": config},
                        repo_ids=["fedora"],
                    )

                    code, _detail = dnf.apply(
                        {"packages": ["vim-enhanced"], "third_party_repository_ids": []},
                        self._trusted_context(runner, trusted_dir),
                    )

                    self.assertEqual(code, 20)
                    self.assertFalse(any("--available" in argv or "install" in argv for argv, _kwargs in runner.calls))

    def test_apply_rejects_ambiguous_duplicate_repo_config_before_package_queries(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            trusted_dir = Path(temp_dir) / "trusted-keys"
            trusted_dir.mkdir()
            key_path = trusted_dir / "RPM-GPG-KEY-fedora"
            key_path.write_text("synthetic Fedora public key", encoding="utf-8")
            valid = self._repo_config("fedora", key_path, release="45")
            ambiguous_configs = (
                (
                    "local and remote gpgkey rows",
                    valid + "gpgkey: https://keys.example.invalid/RPM-GPG-KEY-fedora\n",
                ),
                (
                    "contradictory pkg_gpgcheck rows",
                    valid + "pkg_gpgcheck: 0\n",
                ),
                (
                    "duplicate repo header",
                    valid + '======== "fedora" repository configuration\n',
                ),
            )

            for label, config in ambiguous_configs:
                with self.subTest(setting=label):
                    runner = self.Runner(
                        release="45",
                        configs={"fedora": config},
                        repo_ids=["fedora"],
                    )

                    code, _detail = dnf.apply(
                        {"packages": ["vim-enhanced"], "third_party_repository_ids": []},
                        self._trusted_context(runner, trusted_dir),
                    )

                    self.assertEqual(code, 20)
                    self.assertIn(
                        ["dnf5", "--dump-repo-config=fedora"],
                        [argv for argv, _kwargs in runner.calls],
                    )
                    self.assertFalse(
                        any("--available" in argv or "install" in argv for argv, _kwargs in runner.calls),
                        "ambiguous repository config must fail before package query or installation",
                    )

    def test_apply_dry_run_verifies_repositories_without_package_commands(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            trusted_dir = Path(temp_dir) / "trusted-keys"
            trusted_dir.mkdir()
            key_path = trusted_dir / "RPM-GPG-KEY-fedora"
            key_path.write_text("synthetic public key fixture", encoding="utf-8")
            configs = {"fedora": self._repo_config("fedora", key_path, release="45")}
            runner = self.Runner(release="45", key_path=key_path, configs=configs, repo_ids=["fedora"])

            code, detail = dnf.apply(
                {"packages": ["vim-enhanced"], "third_party_repository_ids": [], "repository_auto_enable": False},
                self._trusted_context(runner, trusted_dir, dry_run=True),
            )

            self.assertEqual(code, 0)
            self.assertIn("verified Fedora repositories", detail)
            self.assertTrue(any(argument.startswith("--dump-repo-config=fedora") for call, _kwargs in runner.calls for argument in call))
            self.assertFalse(any("repoquery" in call or "install" in call for call, _kwargs in runner.calls))

    def test_unverified_repo_or_remote_gpg_key_returns_partial_without_install(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            trusted_dir = Path(temp_dir) / "trusted-keys"
            trusted_dir.mkdir()
            key_path = trusted_dir / "RPM-GPG-KEY-fedora"
            key_path.write_text("synthetic public key fixture", encoding="utf-8")
            untrusted_configs = {
                "fedora": self._repo_config(
                    "fedora",
                    key_path,
                    release="45",
                    gpgkey="https://keys.example.invalid/RPM-GPG-KEY-fedora",
                )
            }
            scenarios = (
                ("unknown repository id", ["rpmfusion-free"], {}),
                ("remote gpg key", ["fedora"], untrusted_configs),
                (
                    "untrusted repository URL",
                    ["fedora"],
                    {"fedora": self._repo_config("fedora", key_path, release="45", baseurl="https://packages.example.invalid/repo/")},
                ),
            )
            for label, repo_ids, configs in scenarios:
                with self.subTest(label=label):
                    runner = self.Runner(release="45", key_path=key_path, configs=configs, repo_ids=repo_ids)
                    code, _detail = dnf.apply(
                        {"packages": ["vim-enhanced"], "third_party_repository_ids": [], "repository_auto_enable": False},
                        self._trusted_context(runner, trusted_dir),
                    )
                    self.assertEqual(code, 20)
                    self.assertFalse(any("install" in call for call, _kwargs in runner.calls))
                    self.assertFalse(any("--available" in call for call, _kwargs in runner.calls))

    def test_invalid_package_name_fails_closed_before_commands(self) -> None:
        calls: list[list[str]] = []

        def runner(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            calls.append(list(argv))
            return subprocess.CompletedProcess(argv, 0, "", "")

        code, _detail = dnf.apply(
            {"packages": ["vim-enhanced", "bad;touch /tmp/sava-test"], "third_party_repository_ids": []},
            {"dnf_command": "dnf5", "run_command": runner, "trusted_gpg_key_dirs": []},
        )
        self.assertEqual(code, 1)
        self.assertEqual(calls, [])


@unittest.skipIf(flatpak is None, "Fedora modules are not integrated yet")
class FlatpakModuleTests(unittest.TestCase):
    def test_collection_preserves_user_and_system_scope_and_excludes_unsafe_remote(self) -> None:
        class Runner:
            def __init__(self) -> None:
                self.calls: list[tuple[list[str], dict[str, object]]] = []

            def __call__(self, argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
                self.calls.append((list(argv), dict(kwargs)))
                scope = "user" if "--user" in argv else "system"
                if argv[1] == "remotes":
                    url = "https://flathub.org/repo/flathub.flatpakrepo" if scope == "user" else "https://user:pass@example.invalid/repo"
                    output = f"Name\tURL\nflathub\t{url}\n"
                else:
                    app = "org.example.UserApp" if scope == "user" else "org.example.SystemApp"
                    output = f"Application\tOrigin\n{app}\tflathub\n"
                return subprocess.CompletedProcess(argv, 0, output, "")

        runner = Runner()
        payload, code, _detail = flatpak.collect({"run_command": runner})
        self.assertEqual(code, 0)
        self.assertEqual({item["scope"] for item in payload["apps"]}, {"user", "system"})
        self.assertEqual(len(payload["remotes"]), 1)
        self.assertEqual(payload["remotes"][0]["scope"], "user")
        self.assertEqual(payload["permission_overrides"], [])
        self.assertNotIn("user:pass", repr(payload))
        self.assertTrue(all(not kwargs["privileged"] for _argv, kwargs in runner.calls))
        self.assertTrue(all(".var/app" not in " ".join(argv) for argv, _kwargs in runner.calls))
        self.assertFalse(any(argv[:2] == ["flatpak", "override"] for argv, _kwargs in runner.calls))

    def test_real_scope_failure_is_partial_without_exposing_raw_output(self) -> None:
        sentinel = "flatpak-fixture-auth-token-83"

        def runner(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            scope = "user" if "--user" in argv else "system"
            if scope == "system":
                return subprocess.CompletedProcess(argv, 19, "", sentinel)
            if argv[1] == "remotes":
                return subprocess.CompletedProcess(
                    argv, 0, "Name\tURL\nflathub\thttps://flathub.org/repo/flathub.flatpakrepo\n", ""
                )
            return subprocess.CompletedProcess(argv, 0, "Application\tOrigin\norg.example.App\tflathub\n", "")

        payload, code, detail = flatpak.collect({"run_command": runner})
        self.assertEqual(code, 20)
        self.assertEqual(payload["permission_overrides"], [])
        self.assertNotIn(sentinel, repr(payload) + detail)

    def test_apply_preserves_scope_and_skips_system_without_privilege(self) -> None:
        calls: list[tuple[list[str], dict[str, object]]] = []

        def runner(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            calls.append((list(argv), dict(kwargs)))
            if argv[1] == "remotes":
                output = "Name\tURL\nflathub\thttps://flathub.org/repo/flathub.flatpakrepo\n"
                return subprocess.CompletedProcess(argv, 0, output, "")
            return subprocess.CompletedProcess(argv, 0, "", "")

        payload = {
            "remotes": [
                {"name": "flathub", "scope": "user", "url": "https://flathub.org/repo/flathub.flatpakrepo"},
                {"name": "flathub", "scope": "system", "url": "https://flathub.org/repo/flathub.flatpakrepo"},
            ],
            "apps": [
                {"id": "org.example.UserApp", "scope": "user", "remote": "flathub"},
                {"id": "org.example.SystemApp", "scope": "system", "remote": "flathub"},
            ],
        }
        code, _detail = flatpak.apply(payload, {"run_command": runner, "no_sudo": True})
        self.assertEqual(code, 20)
        install_calls = [argv for argv, _kwargs in calls if argv[1:2] == ["install"]]
        self.assertEqual(len(install_calls), 1)
        self.assertIn("--user", install_calls[0])
        self.assertIn("--noninteractive", install_calls[0])
        self.assertNotIn("--system", install_calls[0])
        self.assertFalse(any(kwargs["privileged"] for _argv, kwargs in calls))

    def test_apply_dry_run_does_not_run_commands(self) -> None:
        calls: list[list[str]] = []

        def runner(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            calls.append(list(argv))
            return subprocess.CompletedProcess(argv, 0, "", "")

        code, _detail = flatpak.apply(
            {"remotes": [], "apps": [{"id": "org.example.App", "scope": "user", "remote": "flathub"}]},
            {"run_command": runner, "dry_run": True},
        )
        self.assertEqual(code, 0)
        self.assertEqual(calls, [])

    def test_apply_skips_app_when_same_named_remote_has_different_url(self) -> None:
        calls: list[list[str]] = []

        def runner(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            calls.append(list(argv))
            if argv[1] == "remotes":
                return subprocess.CompletedProcess(
                    argv,
                    0,
                    "Name\tURL\nflathub\thttps://mirror.example.invalid/repo.flatpakrepo\n",
                    "",
                )
            return subprocess.CompletedProcess(argv, 0, "", "")

        code, _detail = flatpak.apply(
            {
                "remotes": [
                    {"name": "flathub", "scope": "user", "url": "https://flathub.org/repo/flathub.flatpakrepo"}
                ],
                "apps": [{"id": "org.example.App", "scope": "user", "remote": "flathub"}],
            },
            {"run_command": runner, "no_sudo": True},
        )
        self.assertEqual(code, 20)
        self.assertFalse(any(argv[1:2] == ["install"] for argv in calls))
        self.assertFalse(any(argv[1:2] == ["remote-add"] for argv in calls))


@unittest.skipIf(gnome is None, "GNOME module is not integrated yet")
class GnomeModuleTests(unittest.TestCase):
    DCONF_KEYBOARD_PREFIXES = [
        "/org/gnome/desktop/input-sources/",
        "/org/gnome/desktop/wm/keybindings/",
    ]

    def test_no_gui_skips_without_running_commands(self) -> None:
        calls: list[list[str]] = []

        def runner(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            calls.append(list(argv))
            return subprocess.CompletedProcess(argv, 0, "", "")

        payload, code, _detail = gnome.collect({"no_gui": True, "has_gui": True, "run_command": runner})
        self.assertEqual(code, 10)
        self.assertEqual(payload, {"dconf": "", "extensions": []})
        self.assertEqual(calls, [])

    def test_collection_filters_dconf_and_redacts_identity(self) -> None:
        dconf = (
            "[desktop/interface]\n"
            "color-scheme='prefer-dark'\n"
            "workstation-title='workstation42'\n"
            "[online-accounts]\n"
            "provider='alice'\n"
            "[desktop/privacy]\n"
            "remember-recent-files=true\n"
        )

        def runner(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            if argv[:2] == ["dconf", "dump"]:
                return subprocess.CompletedProcess(argv, 0, dconf, "")
            if argv[-1:] == ["--enabled"]:
                return subprocess.CompletedProcess(argv, 0, "user-theme@example.invalid\ninvalid UUID\n", "")
            if argv[-1:] == ["--disabled"]:
                return subprocess.CompletedProcess(argv, 0, "other-extension@sample.org\n", "")
            return subprocess.CompletedProcess(argv, 1, "", "")

        payload, code, _detail = gnome.collect(
            {
                "has_gui": True,
                "home": Path("/fixture/home/alice"),
                "source_username": "alice",
                "source_hostname": "workstation42",
                "run_command": runner,
            }
        )
        self.assertEqual(code, 0)
        self.assertIn("[desktop/interface]", payload["dconf"])
        self.assertIn("{{HOSTNAME}}", payload["dconf"])
        self.assertNotIn("online-accounts", payload["dconf"])
        self.assertNotIn("remember-recent-files", payload["dconf"])
        self.assertNotIn("alice", repr(payload))
        self.assertNotIn("workstation42", repr(payload))
        self.assertEqual(
            payload["extensions"],
            [
                {"uuid": "other-extension@sample.org", "enabled": False},
                {"uuid": "user-theme@example.invalid", "enabled": True},
            ],
        )

    def test_collection_and_import_accept_keyboard_configuration_only(self) -> None:
        dconf = (
            "[desktop/input-sources]\n"
            "sources=[('xkb', 'fr'), ('ibus', 'anthy')]\n"
            "xkb-options=['grp:alt_shift_toggle']\n"
            "[desktop/wm/keybindings]\n"
            "switch-to-workspace-left=['<Super>Page_Up']\n"
            "switch-to-workspace-right=['<Super>Page_Down']\n"
            "[online-accounts]\n"
            "provider='account@example.invalid'\n"
            "[desktop/privacy]\n"
            "remember-recent-files=true\n"
            "[settings-daemon/plugins/media-keys/custom-keybindings/custom0]\n"
            "command='sh -c echo do-not-export'\n"
        )

        def runner(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            if argv[:2] == ["dconf", "dump"]:
                return subprocess.CompletedProcess(argv, 0, dconf, "")
            if argv[-1:] in (["--enabled"], ["--disabled"]):
                return subprocess.CompletedProcess(argv, 0, "", "")
            return subprocess.CompletedProcess(argv, 1, "", "")

        context = {
            "has_gui": True,
            "dconf_allow_prefixes": self.DCONF_KEYBOARD_PREFIXES,
            "run_command": runner,
        }
        payload, code, _detail = gnome.collect(context)

        self.assertEqual(code, 0)
        self.assertIn("[desktop/input-sources]", payload["dconf"])
        self.assertIn("sources=[('xkb', 'fr'), ('ibus', 'anthy')]", payload["dconf"])
        self.assertIn("xkb-options=['grp:alt_shift_toggle']", payload["dconf"])
        self.assertIn("[desktop/wm/keybindings]", payload["dconf"])
        self.assertIn("switch-to-workspace-left=['<Super>Page_Up']", payload["dconf"])
        self.assertIn("switch-to-workspace-right=['<Super>Page_Down']", payload["dconf"])
        for excluded in (
            "online-accounts",
            "account@example.invalid",
            "recent-files",
            "do-not-export",
            "custom-keybindings",
        ):
            self.assertNotIn(excluded, payload["dconf"])

        parsed = gnome._parse_dconf_payload(payload["dconf"], context)
        self.assertEqual(
            parsed,
            [
                ("/org/gnome/desktop/input-sources/sources", "[('xkb', 'fr'), ('ibus', 'anthy')]"),
                ("/org/gnome/desktop/input-sources/xkb-options", "['grp:alt_shift_toggle']"),
                (
                    "/org/gnome/desktop/wm/keybindings/switch-to-workspace-left",
                    "['<Super>Page_Up']",
                ),
                (
                    "/org/gnome/desktop/wm/keybindings/switch-to-workspace-right",
                    "['<Super>Page_Down']",
                ),
            ],
        )

    def test_dconf_import_rejects_sensitive_out_of_scope_and_malformed_payloads(self) -> None:
        context = {"dconf_allow_prefixes": self.DCONF_KEYBOARD_PREFIXES}
        invalid_payloads = (
            "[online-accounts]\nprovider='account@example.invalid'\n",
            "[desktop/privacy]\nremember-recent-files=true\n",
            "[settings-daemon/plugins/media-keys/custom-keybindings/custom0]\ncommand='echo unsafe'\n",
            "[desktop/input-sources]\npassword='secret-value'\n",
            "[desktop/wm/keybindings]\nswitch to workspace=[]\n",
            "[desktop/input-sources]\nthis-is-not-a-key-value\n",
        )
        for payload in invalid_payloads:
            with self.subTest(payload=payload.splitlines()[0]):
                with self.assertRaises(ValueError):
                    gnome._parse_dconf_payload(payload, context)

    def test_dconf_collection_rejects_sensitive_keys_inside_keyboard_scopes(self) -> None:
        dconf = "[desktop/input-sources]\npassword='secret-value'\n"
        filtered, rejected, total = gnome._filter_dconf(
            dconf,
            {"dconf_allow_prefixes": self.DCONF_KEYBOARD_PREFIXES},
        )
        self.assertEqual(filtered, "")
        self.assertEqual(rejected, 1)
        self.assertEqual(total, 0)

    def test_apply_dry_run_never_writes_dconf_backup_or_extension_state(self) -> None:
        calls: list[list[str]] = []

        def runner(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            calls.append(list(argv))
            return subprocess.CompletedProcess(argv, 0, "", "")

        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir) / "target-home"
            home.mkdir()
            code, _detail = gnome.apply(
                {
                    "dconf": "[desktop/interface]\ncolor-scheme='prefer-dark'\n",
                    "extensions": [{"uuid": "user-theme@example.invalid", "enabled": True}],
                },
                {"home": home, "has_gui": True, "dry_run": True, "run_command": runner},
            )
            self.assertEqual(code, 0)
            self.assertEqual(calls, [])
            self.assertEqual(list(home.iterdir()), [])

    def test_apply_backs_up_current_dconf_before_first_write(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir) / "target-home"
            home.mkdir()
            backup = home / ".local" / "state" / "sava" / "backups"
            calls: list[list[str]] = []

            def runner(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
                calls.append(list(argv))
                if argv[:2] == ["dconf", "dump"]:
                    return subprocess.CompletedProcess(argv, 0, "[desktop/interface]\ncolor-scheme='default'\n", "")
                if argv[:2] == ["dconf", "write"]:
                    backups = list(backup.rglob("dconf-before-*.ini"))
                    self.assertEqual(len(backups), 1)
                    self.assertEqual(backups[0].read_text(encoding="utf-8"), "[desktop/interface]\ncolor-scheme='default'\n")
                    return subprocess.CompletedProcess(argv, 0, "", "")
                return subprocess.CompletedProcess(argv, 0, "GNOME Shell 50.6\n", "")

            code, _detail = gnome.apply(
                {"dconf": "[desktop/interface]\ncolor-scheme='{{USER}}'\n", "extensions": []},
                {
                    "home": home,
                    "backup_dir": backup,
                    "has_gui": True,
                    "dry_run": False,
                    "run_command": runner,
                    "target_username": "bob",
                },
            )
            self.assertEqual(code, 0)
            write_call = next(argv for argv in calls if argv[:2] == ["dconf", "write"])
            self.assertIn("bob", write_call[-1])


@unittest.skipIf(gnome_ext_installer is None, "GNOME extension installer is not integrated yet")
class GnomeExtensionInstallerTests(unittest.TestCase):
    @staticmethod
    def _zip_for(
        uuid: str,
        *,
        name: str = "metadata.json",
        metadata: dict[str, object] | None = None,
    ) -> bytes:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            document = metadata or {"uuid": uuid, "shell-version": ["50"]}
            archive.writestr(name, json.dumps(document))
        return buffer.getvalue()

    @staticmethod
    def _zip_with_members(uuid: str, members: tuple[tuple[str, str], ...]) -> bytes:
        buffer = io.BytesIO()
        document = {"uuid": uuid, "shell-version": ["50"]}
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            with zipfile.ZipFile(buffer, "w") as archive:
                archive.writestr("metadata.json", json.dumps(document))
                for name, content in members:
                    archive.writestr(name, content)
        return buffer.getvalue()

    @staticmethod
    def _deep_value(depth: int, sentinel: str) -> object:
        value: object = sentinel
        for _ in range(depth):
            value = [value]
        return value

    @staticmethod
    def _opener(api_body: bytes, archive_body: bytes):
        class Response:
            def __init__(self, url: str, body: bytes) -> None:
                self.url = url
                self.body = body
                self.headers = {"Content-Length": str(len(body))}

            def geturl(self) -> str:
                return self.url

            def read(self, limit: int) -> bytes:
                return self.body[:limit]

        class Opener:
            def __init__(self) -> None:
                self.urls: list[str] = []

            def open(self, request: object, timeout: int) -> Response:
                url = request.full_url
                self.urls.append(url)
                body = api_body if "/extension-info/" in url else archive_body
                return Response(url, body)

        return Opener()

    def test_installs_only_compatible_official_archive_and_sets_enabled_state(self) -> None:
        uuid = "sample-extension@example.invalid"
        archive = self._zip_for(uuid)

        class Response:
            def __init__(self, url: str, body: bytes) -> None:
                self.url = url
                self.body = body
                self.headers = {"Content-Length": str(len(body))}

            def geturl(self) -> str:
                return self.url

            def read(self, limit: int) -> bytes:
                return self.body[:limit]

        class Opener:
            def __init__(self) -> None:
                self.urls: list[str] = []

            def open(self, request: object, timeout: int) -> Response:
                url = request.full_url
                self.urls.append(url)
                if "/extension-info/" in url:
                    body = json.dumps(
                        {
                            "uuid": uuid,
                            "shell_version_map": {
                                "50": {"pk": 17, "download_url": f"/download-extension/{uuid}.shell-extension.zip"}
                            },
                        }
                    ).encode()
                else:
                    body = archive
                return Response(url, body)

        commands: list[list[str]] = []

        def command_runner(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            commands.append(list(argv))
            if argv[1:2] == ["info"]:
                return subprocess.CompletedProcess(argv, 1, "", "")
            return subprocess.CompletedProcess(argv, 0, "", "")

        opener = Opener()
        code, detail = gnome_ext_installer.install_extension(
            uuid,
            "50.6",
            command_runner=command_runner,
            opener=opener,
        )
        self.assertEqual(code, 0, detail)
        self.assertTrue(all(url.startswith("https://extensions.gnome.org/") for url in opener.urls))
        self.assertIn("version_tag=17", opener.urls[-1])
        self.assertEqual(commands[0], ["gnome-extensions", "info", uuid])
        self.assertEqual(commands[1][:2], ["gnome-extensions", "install"])
        self.assertEqual(commands[2], ["gnome-extensions", "enable", uuid])

    def test_rejects_archive_with_corrupted_extension_payload_before_installing(self) -> None:
        uuid = "sample-extension@example.invalid"
        private_payload = b"J17_PRIVATE_EXTENSION_PAYLOAD"
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_STORED) as archive_file:
            archive_file.writestr(
                "metadata.json",
                json.dumps({"uuid": uuid, "shell-version": ["50"]}),
            )
            archive_file.writestr("extension.js", private_payload)

        corrupted_archive = bytearray(buffer.getvalue())
        payload_offset = corrupted_archive.find(private_payload)
        self.assertGreaterEqual(payload_offset, 0)
        corrupted_archive[payload_offset] ^= 0x01
        archive_body = bytes(corrupted_archive)
        with zipfile.ZipFile(io.BytesIO(archive_body)) as check_archive:
            self.assertEqual(check_archive.testzip(), "extension.js")

        api_body = json.dumps(
            {"uuid": uuid, "shell_version_map": {"50": {"pk": 17}}}
        ).encode("utf-8")
        opener = self._opener(api_body, archive_body)
        commands: list[list[str]] = []

        def command_runner(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            commands.append(list(argv))
            return subprocess.CompletedProcess(argv, 1, "", "")

        code, detail = gnome_ext_installer.install_extension(
            uuid,
            "50.6",
            command_runner=command_runner,
            opener=opener,
        )

        self.assertEqual(code, 20)
        self.assertEqual(len(opener.urls), 2)
        self.assertEqual(commands, [["gnome-extensions", "info", uuid]])
        self.assertNotIn("extension.js", detail)
        self.assertNotIn(private_payload.decode("ascii"), detail)

    def test_rejects_incompatible_extension_before_download_or_install(self) -> None:
        uuid = "sample-extension@example.invalid"

        class Response:
            headers = {"Content-Length": "2"}

            def __init__(self, url: str, body: bytes) -> None:
                self.url = url
                self.body = body

            def geturl(self) -> str:
                return self.url

            def read(self, limit: int) -> bytes:
                return self.body[:limit]

        class Opener:
            def __init__(self) -> None:
                self.calls = 0

            def open(self, request: object, timeout: int) -> Response:
                self.calls += 1
                body = json.dumps({"uuid": uuid, "shell_version_map": {"49": {"pk": 1}}}).encode()
                return Response(request.full_url, body)

        commands: list[list[str]] = []
        opener = Opener()
        def command_runner(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            commands.append(list(argv))
            return subprocess.CompletedProcess(argv, 1, "", "")

        code, _detail = gnome_ext_installer.install_extension(
            uuid,
            "50.6",
            command_runner=command_runner,
            opener=opener,
        )
        self.assertEqual(code, 20)
        self.assertEqual(opener.calls, 1)
        self.assertEqual(commands, [["gnome-extensions", "info", uuid]])

    def test_rejects_path_traversal_archive_without_installing(self) -> None:
        uuid = "sample-extension@example.invalid"
        archive = self._zip_for(uuid, name="../metadata.json")

        class Response:
            def __init__(self, url: str, body: bytes) -> None:
                self.url = url
                self.body = body
                self.headers = {"Content-Length": str(len(body))}

            def geturl(self) -> str:
                return self.url

            def read(self, limit: int) -> bytes:
                return self.body[:limit]

        class Opener:
            def open(self, request: object, timeout: int) -> Response:
                if "/extension-info/" in request.full_url:
                    body = json.dumps(
                        {"uuid": uuid, "shell_version_map": {"50": {"pk": 17}}}
                    ).encode()
                else:
                    body = archive
                return Response(request.full_url, body)

        commands: list[list[str]] = []
        def command_runner(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            commands.append(list(argv))
            return subprocess.CompletedProcess(argv, 1, "", "")

        code, _detail = gnome_ext_installer.install_extension(
            uuid,
            "50.6",
            command_runner=command_runner,
            opener=Opener(),
        )
        self.assertEqual(code, 20)
        self.assertEqual(commands, [["gnome-extensions", "info", uuid]])

    def test_rejects_duplicate_ordinary_archive_members_before_installing(self) -> None:
        uuid = "sample-extension@example.invalid"
        archive = self._zip_with_members(
            uuid,
            (
                ("extension.js", "first synthetic entry"),
                ("extension.js", "second synthetic entry"),
            ),
        )
        api_body = json.dumps(
            {"uuid": uuid, "shell_version_map": {"50": {"pk": 17}}}
        ).encode("utf-8")
        opener = self._opener(api_body, archive)
        commands: list[list[str]] = []

        def command_runner(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            commands.append(list(argv))
            return subprocess.CompletedProcess(argv, 1, "", "")

        code, detail = gnome_ext_installer.install_extension(
            uuid,
            "50.6",
            command_runner=command_runner,
            opener=opener,
        )

        self.assertEqual(code, 20)
        self.assertEqual(len(opener.urls), 2)
        self.assertEqual(commands, [["gnome-extensions", "info", uuid]])
        self.assertNotIn("extension.js", detail)

    def test_rejects_file_directory_archive_member_collision(self) -> None:
        uuid = "sample-extension@example.invalid"
        archive = self._zip_with_members(
            uuid,
            (
                ("resources\\icons", "synthetic file entry"),
                ("resources/icons/", ""),
            ),
        )
        api_body = json.dumps(
            {"uuid": uuid, "shell_version_map": {"50": {"pk": 17}}}
        ).encode("utf-8")
        opener = self._opener(api_body, archive)
        commands: list[list[str]] = []

        def command_runner(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            commands.append(list(argv))
            return subprocess.CompletedProcess(argv, 1, "", "")

        code, detail = gnome_ext_installer.install_extension(
            uuid,
            "50.6",
            command_runner=command_runner,
            opener=opener,
        )

        self.assertEqual(code, 20)
        self.assertEqual(len(opener.urls), 2)
        self.assertEqual(commands, [["gnome-extensions", "info", uuid]])
        self.assertNotIn("resources", detail)

    def test_rejects_deep_api_json_without_downloading_or_installing(self) -> None:
        uuid = "sample-extension@example.invalid"
        sentinel = "synthetic-private-api-value"
        nested = self._deep_value(gnome_ext_installer._MAX_JSON_DEPTH, sentinel)
        api_body = json.dumps(
            {
                "uuid": uuid,
                "shell_version_map": {"50": {"pk": 17}},
                "unused": nested,
            }
        ).encode("utf-8")
        archive = self._zip_for(uuid)
        self.assertLess(len(api_body), gnome_ext_installer._MAX_JSON_BYTES)
        self.assertLess(len(archive), gnome_ext_installer._MAX_ZIP_BYTES)
        opener = self._opener(api_body, archive)
        commands: list[list[str]] = []

        def command_runner(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            commands.append(list(argv))
            return subprocess.CompletedProcess(argv, 1, "", "")

        code, detail = gnome_ext_installer.install_extension(
            uuid,
            "50.6",
            command_runner=command_runner,
            opener=opener,
        )

        self.assertEqual(code, 20)
        self.assertEqual(len(opener.urls), 1)
        self.assertEqual(commands, [["gnome-extensions", "info", uuid]])
        self.assertNotIn(sentinel, detail)
        self.assertNotIn("extensions.gnome.org", detail)

    def test_rejects_deep_archive_metadata_without_installing_or_enabling(self) -> None:
        uuid = "sample-extension@example.invalid"
        sentinel = "synthetic-private-archive-value"
        nested = self._deep_value(gnome_ext_installer._MAX_JSON_DEPTH, sentinel)
        api_body = json.dumps(
            {
                "uuid": uuid,
                "shell_version_map": {
                    "50": {"pk": 17, "download_url": f"/download-extension/{uuid}.shell-extension.zip"}
                },
            }
        ).encode("utf-8")
        archive = self._zip_for(
            uuid,
            metadata={"uuid": uuid, "shell-version": ["50"], "unused": nested},
        )
        self.assertLess(len(api_body), gnome_ext_installer._MAX_JSON_BYTES)
        self.assertLess(len(archive), gnome_ext_installer._MAX_ZIP_BYTES)
        opener = self._opener(api_body, archive)
        commands: list[list[str]] = []

        def command_runner(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            commands.append(list(argv))
            return subprocess.CompletedProcess(argv, 1, "", "")

        code, detail = gnome_ext_installer.install_extension(
            uuid,
            "50.6",
            command_runner=command_runner,
            opener=opener,
        )

        self.assertEqual(code, 20)
        self.assertEqual(len(opener.urls), 2)
        self.assertEqual(commands, [["gnome-extensions", "info", uuid]])
        self.assertNotIn(sentinel, detail)
        self.assertNotIn("extensions.gnome.org", detail)

    def test_converts_json_parser_recursion_error_to_redacted_partial(self) -> None:
        uuid = "sample-extension@example.invalid"
        sentinel = "synthetic-private-recursion-value"
        deeply_nested = b"[" * 2_000 + json.dumps(sentinel).encode("utf-8") + b"]" * 2_000
        api_body = (
            b'{"uuid":'
            + json.dumps(uuid).encode("utf-8")
            + b',"shell_version_map":{},"unused":'
            + deeply_nested
            + b"}"
        )
        archive = self._zip_for(uuid)
        self.assertLess(len(api_body), gnome_ext_installer._MAX_JSON_BYTES)
        opener = self._opener(api_body, archive)
        commands: list[list[str]] = []

        def command_runner(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            commands.append(list(argv))
            return subprocess.CompletedProcess(argv, 1, "", "")

        code, detail = gnome_ext_installer.install_extension(
            uuid,
            "50.6",
            command_runner=command_runner,
            opener=opener,
        )

        self.assertEqual(code, 20)
        self.assertEqual(len(opener.urls), 1)
        self.assertEqual(commands, [["gnome-extensions", "info", uuid]])
        self.assertNotIn(sentinel, detail)

    def test_rejects_duplicate_api_keys_before_archive_download(self) -> None:
        uuid = "sample-extension@example.invalid"
        sentinel = "synthetic-private-duplicate-value"
        api_body = (
            b'{"uuid":'
            + json.dumps(uuid).encode("utf-8")
            + b',"uuid":'
            + json.dumps(sentinel).encode("utf-8")
            + b',"shell_version_map":{"50":{"pk":17}}}'
        )
        opener = self._opener(api_body, self._zip_for(uuid))
        commands: list[list[str]] = []

        def command_runner(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            commands.append(list(argv))
            return subprocess.CompletedProcess(argv, 1, "", "")

        code, detail = gnome_ext_installer.install_extension(
            uuid,
            "50.6",
            command_runner=command_runner,
            opener=opener,
        )

        self.assertEqual(code, 20)
        self.assertEqual(len(opener.urls), 1)
        self.assertEqual(commands, [["gnome-extensions", "info", uuid]])
        self.assertNotIn(sentinel, detail)

    def test_existing_extension_is_never_overwritten_or_downloaded(self) -> None:
        uuid = "sample-extension@example.invalid"
        commands: list[list[str]] = []

        def runner(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            commands.append(list(argv))
            return subprocess.CompletedProcess(argv, 0, "installed", "")

        class NoNetwork:
            def open(self, _request: object, timeout: int) -> object:
                raise AssertionError("existing extension should not be downloaded")

        code, _detail = gnome_ext_installer.install_extension(
            uuid,
            "50.6",
            enabled=True,
            command_runner=runner,
            opener=NoNetwork(),
        )
        self.assertEqual(code, 0)
        self.assertEqual(commands, [["gnome-extensions", "info", uuid], ["gnome-extensions", "enable", uuid]])


if __name__ == "__main__":
    unittest.main()
