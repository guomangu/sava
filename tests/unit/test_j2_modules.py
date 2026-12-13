from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
import io
import zipfile
from pathlib import Path
from unittest.mock import patch

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scripts.modules import dotfiles_and_shell, node  # noqa: E402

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
        runner = FakeRunner(npm_output=output)
        with patch.object(node.shutil, "which", return_value="/fake/npm"):
            payload, code, detail = node.collect({"run_command": runner})

        self.assertEqual(code, 0)
        self.assertEqual(payload, {"npm": ["@scope/safe-lib", "typescript"]})
        self.assertNotIn("bad;touch", detail)
        argv, kwargs = runner.calls[0]
        self.assertEqual(argv[0:4], ["npm", "list", "--global", "--depth=0"])
        self.assertIn("--userconfig=/dev/null", argv)
        self.assertIn("--globalconfig=/dev/null", argv)
        self.assertFalse(kwargs["privileged"])
        self.assertNotIn("shell", kwargs)

    def test_collection_skips_when_npm_is_missing_without_calling_runner(self) -> None:
        runner = FakeRunner()
        with patch.object(node.shutil, "which", return_value=None):
            payload, code, _detail = node.collect({"run_command": runner})
        self.assertEqual(code, 10)
        self.assertEqual(payload, {"npm": []})
        self.assertEqual(runner.calls, [])

    def test_apply_dry_run_does_not_install_or_write_to_fixture_home(self) -> None:
        runner = FakeRunner()
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir) / "target-home"
            home.mkdir()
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
            self.assertEqual(list(home.iterdir()), [])

    def test_apply_uses_user_prefix_and_rejects_unsafe_names(self) -> None:
        runner = FakeRunner()
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir) / "target-home"
            home.mkdir()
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
            install_argv = runner.calls[-1][0]
            self.assertEqual(install_argv[:3], ["npm", "install", "--global"])
            self.assertIn(f"--prefix={home / '.npm-global'}", install_argv)
            self.assertIn("--userconfig=/dev/null", install_argv)
            self.assertIn("--globalconfig=/dev/null", install_argv)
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
    def test_collection_uses_effective_repo_list_and_excludes_os_repositories(self) -> None:
        class Runner:
            def __init__(self, release: str) -> None:
                self.release = release
                self.calls: list[tuple[list[str], dict[str, object]]] = []

            def __call__(self, argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
                self.calls.append((list(argv), dict(kwargs)))
                if argv[1] == "repoquery":
                    # The same allowlisted identifiers may be present on F44 and F45.
                    return subprocess.CompletedProcess(argv, 0, "vim-enhanced\nkernel-core\nfedora-release\n", "")
                os_repos = (
                    "[main]\n[option]=value\n[fedora]\n[updates]\n[fedora-cisco-openh264]\n"
                    if self.release == "44"
                    else "[main]\n[option]=value\n[fedora]\n[updates]\n[rawhide]\n"
                )
                return subprocess.CompletedProcess(
                    argv,
                    0,
                    os_repos +
                    "[rpmfusion-free]\n[copr:copr.fedorainfracloud.org:user:demo]\n",
                    "",
                )

        for release in ("44", "45"):
            with self.subTest(fedora_release=release):
                runner = Runner(release)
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
                self.assertEqual(runner.calls[0][0], ["dnf5", "repoquery", "--userinstalled", "--qf", "%{name}"])
                self.assertIn("--dump-repo-config", runner.calls[1][0])
                self.assertFalse(any("/etc/yum.repos.d" in arg for call, _kwargs in runner.calls for arg in call))

    def test_apply_never_enables_unverified_repositories(self) -> None:
        class Runner:
            def __init__(self) -> None:
                self.calls: list[tuple[list[str], dict[str, object]]] = []

            def __call__(self, argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
                self.calls.append((list(argv), dict(kwargs)))
                return subprocess.CompletedProcess(argv, 0, "", "")

        runner = Runner()
        code, detail = dnf.apply(
            {"packages": ["vim-enhanced"], "third_party_repository_ids": ["rpmfusion-free"]},
            {"run_command": runner, "dry_run": False, "dnf_command": "dnf5"},
        )
        self.assertEqual(code, 20)
        self.assertIn("unverified repositories", detail)
        self.assertEqual(len(runner.calls), 1)
        self.assertEqual(runner.calls[0][0][:2], ["dnf5", "install"])
        self.assertTrue(runner.calls[0][1]["privileged"])
        self.assertNotIn("copr", repr(runner.calls).casefold())
        self.assertNotIn("config-manager", repr(runner.calls).casefold())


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
        self.assertEqual(code, 20)
        self.assertEqual({item["scope"] for item in payload["apps"]}, {"user", "system"})
        self.assertEqual(len(payload["remotes"]), 1)
        self.assertEqual(payload["remotes"][0]["scope"], "user")
        self.assertEqual(payload["permission_overrides"], [])
        self.assertNotIn("user:pass", repr(payload))
        self.assertTrue(all(not kwargs["privileged"] for _argv, kwargs in runner.calls))
        self.assertTrue(all(".var/app" not in " ".join(argv) for argv, _kwargs in runner.calls))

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
        self.assertEqual(code, 20)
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
    def _zip_for(uuid: str, *, name: str = "metadata.json") -> bytes:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr(name, json.dumps({"uuid": uuid, "shell-version": ["50"]}))
        return buffer.getvalue()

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
        code, _detail = gnome_ext_installer.install_extension(
            uuid,
            "50.6",
            command_runner=lambda argv, **_kwargs: commands.append(list(argv)),
            opener=opener,
        )
        self.assertEqual(code, 20)
        self.assertEqual(opener.calls, 1)
        self.assertEqual(commands, [])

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
        code, _detail = gnome_ext_installer.install_extension(
            uuid,
            "50.6",
            command_runner=lambda argv, **_kwargs: commands.append(list(argv)),
            opener=Opener(),
        )
        self.assertEqual(code, 20)
        self.assertEqual(commands, [])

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
