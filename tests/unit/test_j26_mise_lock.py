from __future__ import annotations

import importlib
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch


PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

MAX_LOCK_BYTES = 1024 * 1024
PRIVATE_MARKER = "PRIVATE_J26_LOCK_SENTINEL"


class FakeRunner:
    def __init__(self) -> None:
        self.calls: list[list[str]] = []

    def __call__(self, argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        command = list(argv)
        self.calls.append(command)
        output = "{}" if command[:3] == ["mise", "ls", "--installed"] else ""
        return subprocess.CompletedProcess(command, 0, output, "")


class InstalledNodeRunner(FakeRunner):
    def __call__(self, argv: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        command = list(argv)
        self.calls.append(command)
        output = '{"node": []}' if command[:3] == ["mise", "ls", "--installed"] else ""
        return subprocess.CompletedProcess(command, 0, output, "")


def _module() -> Any:
    return importlib.import_module("scripts.modules.go_and_langs")


def _context(home: Path, runner: FakeRunner | None = None) -> dict[str, Any]:
    return {
        "home": home,
        "available_tools": ["mise"],
        "run_command": runner or FakeRunner(),
        "dry_run": False,
    }


def _write_config(home: Path, text: str = "[tools]\nnode = ['22', '20']\n") -> Path:
    path = home / ".config" / "mise" / "config.toml"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _write_lock(home: Path, text: str) -> Path:
    path = home / ".config" / "mise" / "mise.lock"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _lock_v1(*records: str, version: int = 1) -> str:
    return f"lockfile_version = {version}\n\n" + "\n\n".join(records) + "\n"


def _record(
    version: str,
    specifiers: list[str] | None = None,
    extra: str = "",
    *,
    tool: str = "node",
    backend: str | None = None,
) -> str:
    backend_name = backend or f"core:{tool}"
    fields = [f'version = "{version}"', f'backend = "{backend_name}"']
    if specifiers is not None:
        rendered = ", ".join(f'"{item}"' for item in specifiers)
        fields.append(f"specifiers = [{rendered}]")
    if extra:
        fields.append(extra)
    return f"[[tools.{tool}]]\n" + "\n".join(fields)


def _padded(data: bytes, size: int) -> bytes:
    if len(data) > size:
        raise ValueError("fixture content exceeds requested size")
    return data + b"#" * (size - len(data))


class MiseLockTests(unittest.TestCase):
    def collect(self, home: Path, runner: FakeRunner | None = None) -> tuple[dict[str, Any], int, str]:
        return _module().collect(_context(home, runner))

    def assert_partial_without_leaks(
        self, home: Path, *private_values: str
    ) -> tuple[dict[str, Any], str]:
        payload, code, detail = self.collect(home)
        self.assertEqual(code, 20, detail)
        rendered = repr(payload) + detail
        self.assertNotIn(str(home), rendered)
        for value in private_values or (PRIVATE_MARKER,):
            self.assertNotIn(value, rendered)
        return payload, detail

    def test_lock_maps_versions_in_config_request_order_and_only_when_present(self) -> None:
        module = _module()
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir) / "fixture-home"
            _write_config(home)
            _write_lock(
                home,
                _lock_v1(
                    _record("20.18.0", ["20"]),
                    _record("22.14.0", ["22"]),
                ),
            )
            payload, code, detail = module.collect(_context(home))
            (home / ".config" / "mise" / "mise.lock").unlink()
            apply_runner = FakeRunner()
            apply_code, _apply_detail = module.apply(payload, _context(home, apply_runner))

        self.assertEqual(code, 0, detail)
        self.assertEqual(payload["mise_config_versions"], {"node": ["22", "20"]})
        self.assertEqual(payload["mise_lock_versions"], {"node": ["22.14.0", "20.18.0"]})
        self.assertEqual(apply_code, 0)
        self.assertEqual(
            [call for call in apply_runner.calls if call[:2] == ["mise", "install"]],
            [["mise", "install", "node@22.14.0"], ["mise", "install", "node@20.18.0"]],
        )

    def test_lock_absent_retains_j24_payload_and_apply_behavior(self) -> None:
        module = _module()
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir) / "fixture-home"
            _write_config(home, "[tools]\nnode = '22.14.0'\n")
            runner = FakeRunner()
            payload, code, detail = module.collect(_context(home, runner))
            self.assertEqual(code, 0, detail)
            self.assertNotIn("mise_lock_versions", payload)
            self.assertEqual(payload["mise_config_versions"], {"node": ["22.14.0"]})

            apply_runner = FakeRunner()
            apply_code, _apply_detail = module.apply(payload, _context(home, apply_runner))

        self.assertEqual(apply_code, 0)
        self.assertIn(["mise", "install", "node@22.14.0"], apply_runner.calls)
        self.assertNotIn(["mise", "install", "node@latest"], apply_runner.calls)

    def test_invalid_global_config_with_lock_and_installed_empty_tool_never_installs_latest(self) -> None:
        module = _module()
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir) / "fixture-home"
            _write_config(home, "[tools]\nnode = [\n")
            _write_lock(home, _lock_v1(_record("22.14.0", ["22"])))

            export_runner = InstalledNodeRunner()
            payload, code, detail = module.collect(_context(home, export_runner))
            self.assertEqual(code, 20, detail)
            self.assertEqual(payload["mise_lock_versions"], {"node": []})
            self.assertEqual(payload["mise_tools"], ["node"])

            apply_runner = InstalledNodeRunner()
            apply_code, _apply_detail = module.apply(payload, _context(home, apply_runner))

        self.assertEqual(apply_code, 20)
        mise_installs = [call for call in apply_runner.calls if call[:2] == ["mise", "install"]]
        self.assertEqual(mise_installs, [])

    def test_empty_or_absent_config_does_not_export_lock_only_tools_and_blocks_latest(self) -> None:
        module = _module()
        cases = (("config absent", None), ("empty tools table", "[tools]\n"))
        for label, config_text in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as temp_dir:
                home = Path(temp_dir) / "fixture-home"
                if config_text is not None:
                    _write_config(home, config_text)
                _write_lock(
                    home,
                    _lock_v1(_record("3.3.0", ["3.3"], tool="ruby")),
                )

                export_runner = InstalledNodeRunner()
                payload, code, detail = module.collect(_context(home, export_runner))
                self.assertEqual(code, 20, detail)
                self.assertEqual(payload["mise_tools"], ["node"])
                self.assertEqual(payload["mise_config_tools"], [])
                self.assertEqual(payload["mise_lock_versions"], {"node": []})
                self.assertNotIn("ruby", repr(payload) + detail)

                apply_runner = InstalledNodeRunner()
                apply_code, _apply_detail = module.apply(payload, _context(home, apply_runner))

            self.assertEqual(apply_code, 20)
            mise_installs = [call for call in apply_runner.calls if call[:2] == ["mise", "install"]]
            self.assertEqual(mise_installs, [])

    def test_formats_zero_through_six_are_supported(self) -> None:
        module = _module()
        for version in range(7):
            with self.subTest(lockfile_version=version), tempfile.TemporaryDirectory() as temp_dir:
                home = Path(temp_dir) / "fixture-home"
                _write_config(home, "[tools]\nnode = '22.14.0'\n")
                if version == 0:
                    lock = "[[tools.node]]\nversion = '22.14.0'\nbackend = 'core:node'\n"
                else:
                    lock = _lock_v1(_record("22.14.0", ["22.14.0"]), version=version)
                _write_lock(home, lock)

                payload, code, detail = module.collect(_context(home))

                self.assertEqual(code, 0, detail)
                self.assertEqual(payload["mise_lock_versions"], {"node": ["22.14.0"]})

    def test_v0_requires_one_exact_matching_request(self) -> None:
        module = _module()
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir) / "fixture-home"
            _write_config(home, "[tools]\nnode = ['22.14.0', 'latest']\n")
            _write_lock(
                home,
                "[[tools.node]]\nversion = '22.14.0'\nbackend = 'core:node'\n",
            )

            payload, code, detail = module.collect(_context(home))

        self.assertEqual(code, 20, detail)
        self.assertEqual(payload["mise_lock_versions"], {"node": []})

    def test_system_request_needs_no_lock_entry_in_v0_or_v1(self) -> None:
        module = _module()
        cases = (
            ("format 0", ""),
            ("format 1", "lockfile_version = 1\n"),
        )
        for label, lock in cases:
            with self.subTest(format=label), tempfile.TemporaryDirectory() as temp_dir:
                home = Path(temp_dir) / "fixture-home"
                _write_config(home, "[tools]\nnode = 'system'\n")
                _write_lock(home, lock)

                payload, code, detail = module.collect(_context(home))

                self.assertEqual(code, 0, detail)
                self.assertEqual(payload["mise_lock_versions"], {"node": ["system"]})

    def test_system_and_exact_lock_request_preserve_order_and_install_only_exact(self) -> None:
        module = _module()
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir) / "fixture-home"
            _write_config(home, "[tools]\nnode = ['system', '22']\n")
            _write_lock(home, _lock_v1(_record("22.14.0", ["22"])))

            payload, code, detail = module.collect(_context(home))
            apply_runner = FakeRunner()
            apply_code, _apply_detail = module.apply(payload, _context(home, apply_runner))

        self.assertEqual(code, 0, detail)
        self.assertEqual(payload["mise_lock_versions"], {"node": ["system", "22.14.0"]})
        self.assertEqual(apply_code, 0)
        mise_installs = [call for call in apply_runner.calls if call[:2] == ["mise", "install"]]
        self.assertEqual(mise_installs, [["mise", "install", "node@22.14.0"]])

    def test_unmatched_exact_lock_request_invalidates_system_and_exact_versions_atomically(self) -> None:
        module = _module()
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir) / "fixture-home"
            _write_config(home, "[tools]\nnode = ['system', '22', '20']\n")
            _write_lock(home, _lock_v1(_record("22.14.0", ["22"])))

            payload, code, detail = module.collect(_context(home))
            apply_runner = FakeRunner()
            apply_code, _apply_detail = module.apply(payload, _context(home, apply_runner))

        self.assertEqual(code, 20, detail)
        self.assertEqual(payload["mise_lock_versions"], {"node": []})
        self.assertEqual(apply_code, 20)
        mise_installs = [call for call in apply_runner.calls if call[:2] == ["mise", "install"]]
        self.assertEqual(mise_installs, [])

    def test_unmatched_and_duplicate_specifiers_fail_closed_per_tool(self) -> None:
        module = _module()
        cases = (
            (
                "unmatched request",
                _lock_v1(_record("22.14.0", ["22"])),
                {"node": []},
            ),
            (
                "duplicate specifier in record",
                _lock_v1(_record("22.14.0", ["22", "22"])),
                {"node": []},
            ),
            (
                "missing specifier list",
                _lock_v1(_record("22.14.0")),
                {"node": []},
            ),
            (
                "two records claim same request",
                _lock_v1(_record("22.14.0", ["22"]), _record("22.15.0", ["22"])),
                {"node": []},
            ),
            (
                "duplicate lock record",
                _lock_v1(_record("22.14.0", ["22"]), _record("22.14.0", ["22"])),
                {"node": []},
            ),
        )
        for label, lock, expected in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as temp_dir:
                home = Path(temp_dir) / "fixture-home"
                _write_config(home, "[tools]\nnode = ['22', '20']\n")
                _write_lock(home, lock)
                payload, code, detail = module.collect(_context(home))
                self.assertEqual(code, 20, detail)
                self.assertEqual(payload["mise_lock_versions"], expected)

    def test_missing_tool_request_and_dynamic_lock_version_never_fall_back(self) -> None:
        module = _module()
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir) / "fixture-home"
            _write_config(home, "[tools]\nnode = ['22', '20']\npython = '3.13'\n")
            _write_lock(
                home,
                _lock_v1(
                    _record("22.14.0", ["22"]),
                    _record("latest", ["20"]),
                ),
            )
            payload, code, detail = module.collect(_context(home))
            self.assertEqual(code, 20, detail)
            self.assertEqual(payload["mise_lock_versions"], {"node": [], "python": []})

            apply_runner = FakeRunner()
            apply_code, _apply_detail = module.apply(payload, _context(home, apply_runner))

        self.assertEqual(apply_code, 20)
        install_calls = [call for call in apply_runner.calls if call[:2] == ["mise", "install"]]
        self.assertEqual(install_calls, [])
        self.assertNotIn(["mise", "install", "python@latest"], apply_runner.calls)

    def test_unknown_or_invalid_lock_and_malformed_config_are_partial(self) -> None:
        module = _module()
        cases = (
            ("unknown lock format", "lockfile_version = 7\n" + _record("22.14.0", ["22"])),
            ("invalid lock TOML", "lockfile_version = [\n"),
        )
        for label, lock in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as temp_dir:
                home = Path(temp_dir) / "fixture-home"
                _write_config(home, "[tools]\nnode = '22'\n")
                _write_lock(home, lock)
                payload, code, detail = module.collect(_context(home))
                self.assertEqual(code, 20, detail)
                self.assertEqual(payload["mise_lock_versions"], {"node": []})

        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir) / "fixture-home"
            _write_config(home, "[tools]\nnode = [\n")
            _write_lock(home, _lock_v1(_record("22.14.0", ["22"])))
            payload, code, detail = module.collect(_context(home))
        self.assertEqual(code, 20, detail)
        self.assertEqual(payload.get("mise_lock_versions"), {})

    def test_options_and_sidecar_records_block_only_affected_tools(self) -> None:
        module = _module()
        sidecars = (
            (
                f'aube = {{ path = "/tmp/{PRIVATE_MARKER}", digest = "deadbeef" }}',
                2,
            ),
            (
                f'uv = {{ path = "/tmp/{PRIVATE_MARKER}", digest = "deadbeef" }}',
                2,
            ),
            (f'options = {{ env = "{PRIVATE_MARKER}" }}', 1),
        )
        for sidecar, lock_format in sidecars:
            with self.subTest(sidecar=sidecar.split(" =", 1)[0]), tempfile.TemporaryDirectory() as temp_dir:
                home = Path(temp_dir) / "fixture-home"
                _write_config(home, "[tools]\nnode = '22'\npython = '3.13'\n")
                _write_lock(
                    home,
                    _lock_v1(
                        _record("22.14.0", ["22"], sidecar),
                        _record("3.13.1", ["3.13"], tool="python"),
                        version=lock_format,
                    ),
                )
                payload, detail = self.assert_partial_without_leaks(home, PRIVATE_MARKER, "/tmp/")
                self.assertEqual(
                    payload["mise_lock_versions"],
                    {"node": [], "python": ["3.13.1"]},
                )

        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir) / "fixture-home"
            _write_config(home, "[tools]\nnode = { version = '22', options = 'unsafe' }\n")
            _write_lock(home, _lock_v1(_record("22.14.0", ["22"])))
            payload, code, detail = module.collect(_context(home))
        self.assertEqual(code, 20, detail)
        self.assertEqual(payload["mise_lock_versions"], {"node": []})

    def test_private_lock_metadata_never_enters_payload_or_diagnostics(self) -> None:
        module = _module()
        secrets = (
            PRIVATE_MARKER,
            "private.example.invalid",
            "sha256:feedface",
            "signer-private-key",
            "PRIVATE_PROVENANCE_SENTINEL",
            "PRIVATE_REPOSITORY_SENTINEL",
            "corp:private-backend",
            "PRIVATE_OPTIONS_SENTINEL",
        )
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir) / "fixture-home"
            _write_config(home, "[tools]\nnode = '22'\n")
            _write_lock(
                home,
                _lock_v1(
                    _record(
                        "22.14.0",
                        ["22"],
                        f'url = "https://{secrets[1]}/{secrets[0]}"\n'
                        f'checksum = "{secrets[2]}"\n'
                        f'signer = "{secrets[3]}"\n'
                        f'provenance = "{secrets[4]}"\n'
                        f'repository_ids = ["{secrets[5]}"]\n'
                        'options = {}',
                        backend=secrets[6],
                    )
                ),
            )
            payload, code, detail = module.collect(_context(home))

        self.assertEqual(code, 0, detail)
        self.assertEqual(payload["mise_lock_versions"], {"node": ["22.14.0"]})
        rendered = repr(payload) + detail
        envelope_bytes = json.dumps(
            {"go_and_langs": payload}, ensure_ascii=False, sort_keys=True
        ).encode("utf-8")
        for value in secrets:
            self.assertNotIn(value, rendered)
            self.assertNotIn(value.encode("utf-8"), envelope_bytes)

        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir) / "fixture-home"
            _write_config(home, "[tools]\nnode = '22'\n")
            _write_lock(
                home,
                _lock_v1(
                    _record(
                        "22.14.0",
                        ["22"],
                        f'options = {{ env = "{secrets[7]}" }}',
                    )
                ),
            )
            payload, code, detail = module.collect(_context(home))

        self.assertEqual(code, 20, detail)
        self.assertEqual(payload["mise_lock_versions"], {"node": []})
        options_envelope = json.dumps(
            {"go_and_langs": payload}, ensure_ascii=False, sort_keys=True
        ).encode("utf-8")
        self.assertNotIn(secrets[7].encode("utf-8"), options_envelope)

    def test_lock_byte_cap_is_inclusive_and_one_byte_over_is_rejected(self) -> None:
        module = _module()
        source = _lock_v1(_record("22.14.0", ["22"])).encode("utf-8")
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir) / "fixture-home"
            _write_config(home, "[tools]\nnode = '22'\n")
            lock_path = _write_lock(home, "")

            lock_path.write_bytes(_padded(source, MAX_LOCK_BYTES))
            payload, code, detail = module.collect(_context(home))
            self.assertEqual(code, 0, detail)
            self.assertEqual(payload["mise_lock_versions"], {"node": ["22.14.0"]})

            lock_path.write_bytes(_padded(source, MAX_LOCK_BYTES + 1))
            payload, code, detail = module.collect(_context(home))

        self.assertEqual(code, 20, detail)
        self.assertEqual(payload["mise_lock_versions"], {"node": []})

    @unittest.skipUnless(hasattr(os, "symlink"), "requires symlink support")
    def test_symlinked_lock_parent_final_and_dangling_paths_are_partial(self) -> None:
        module = _module()
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)

            external_home = root / "external-home"
            _write_config(external_home, "[tools]\nnode = '22'\n")
            _write_lock(external_home, _lock_v1(_record("22.14.0", ["22"])))
            linked_home = root / "home-link"
            try:
                linked_home.symlink_to(external_home, target_is_directory=True)
            except (OSError, NotImplementedError):
                self.skipTest("directory symlinks are unavailable")
            with self.subTest(path="home parent"):
                self.assert_partial_without_leaks(linked_home)

            home = root / "linked-config-home"
            home.mkdir()
            external_config = root / "external-config"
            external_config.mkdir()
            (external_config / "config.toml").write_text("[tools]\nnode = '22'\n", encoding="utf-8")
            (external_config / "mise.lock").write_text(_lock_v1(_record("22.14.0", ["22"])), encoding="utf-8")
            try:
                (home / ".config").symlink_to(external_config, target_is_directory=True)
            except (OSError, NotImplementedError):
                self.skipTest("directory symlinks are unavailable")
            with self.subTest(path=".config parent"):
                self.assert_partial_without_leaks(home)

            (home / ".config").unlink()
            config_root = home / ".config"
            config_root.mkdir()
            linked_mise = root / "external-mise"
            linked_mise.mkdir()
            (linked_mise / "config.toml").write_text("[tools]\nnode = '22'\n", encoding="utf-8")
            (linked_mise / "mise.lock").write_text(_lock_v1(_record("22.14.0", ["22"])), encoding="utf-8")
            try:
                (config_root / "mise").symlink_to(linked_mise, target_is_directory=True)
            except (OSError, NotImplementedError):
                self.skipTest("directory symlinks are unavailable")
            with self.subTest(path="mise parent"):
                self.assert_partial_without_leaks(home)

            (config_root / "mise").unlink()
            mise_dir = config_root / "mise"
            mise_dir.mkdir()
            (mise_dir / "config.toml").write_text("[tools]\nnode = '22'\n", encoding="utf-8")
            real_lock = root / "real-mise-lock"
            real_lock.write_text(_lock_v1(_record("22.14.0", ["22"])), encoding="utf-8")
            lock_path = mise_dir / "mise.lock"
            try:
                lock_path.symlink_to(real_lock)
            except (OSError, NotImplementedError):
                self.skipTest("file symlinks are unavailable")
            with self.subTest(path="final lock symlink"):
                payload, _detail = self.assert_partial_without_leaks(home)
                self.assertEqual(payload["mise_lock_versions"], {"node": []})

            lock_path.unlink()
            lock_path.symlink_to(root / "missing-lock-target")
            with self.subTest(path="dangling lock symlink"):
                payload, _detail = self.assert_partial_without_leaks(home)
                self.assertEqual(payload["mise_lock_versions"], {"node": []})

    @unittest.skipUnless(hasattr(os, "mkfifo") and hasattr(os, "O_NONBLOCK"), "requires POSIX FIFO")
    def test_fifo_lock_is_rejected_without_blocking(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir) / "fixture-home"
            _write_config(home, "[tools]\nnode = '22'\n")
            lock_path = home / ".config" / "mise" / "mise.lock"
            os.mkfifo(lock_path)
            result: list[tuple[dict[str, Any], int, str]] = []
            finished = threading.Event()

            def collect() -> None:
                try:
                    result.append(self.collect(home))
                finally:
                    finished.set()

            reader = threading.Thread(target=collect, daemon=True)
            reader.start()
            reader.join(timeout=1.0)
            if reader.is_alive():
                try:
                    descriptor = os.open(lock_path, os.O_WRONLY | os.O_NONBLOCK)
                except OSError:
                    pass
                else:
                    os.close(descriptor)
                reader.join(timeout=1.0)

        self.assertTrue(finished.is_set(), "mise lock reader blocked on FIFO")
        self.assertEqual(len(result), 1)
        payload, code, detail = result[0]
        self.assertEqual(code, 20, detail)
        self.assertEqual(payload["mise_lock_versions"], {"node": []})

    def test_missing_filesystem_primitives_fail_closed_without_global_patch(self) -> None:
        safety = importlib.import_module("scripts.lib.json_safety")
        module = _module()
        with tempfile.TemporaryDirectory() as temp_dir:
            home = Path(temp_dir) / "fixture-home"
            _write_config(home, "[tools]\nnode = '22'\n")
            _write_lock(home, _lock_v1(_record("22.14.0", ["22"])))
            for flag in ("O_NOFOLLOW", "O_DIRECTORY", "O_NONBLOCK"):
                safe_os = SimpleNamespace(
                    O_NOFOLLOW=getattr(os, "O_NOFOLLOW", 0),
                    O_DIRECTORY=getattr(os, "O_DIRECTORY", 0),
                    O_NONBLOCK=getattr(os, "O_NONBLOCK", 0),
                    supports_dir_fd=set(),
                    open=os.open,
                )
                setattr(safe_os, flag, 0)
                with self.subTest(flag=flag), patch.object(safety, "os", safe_os):
                    payload, code, detail = module.collect(_context(home))
                    self.assertEqual(code, 20, detail)
                    self.assertNotIn(str(home), repr(payload) + detail)

            unsupported_dir_fd = SimpleNamespace(
                O_NOFOLLOW=getattr(os, "O_NOFOLLOW", 0),
                O_DIRECTORY=getattr(os, "O_DIRECTORY", 0),
                O_NONBLOCK=getattr(os, "O_NONBLOCK", 0),
                supports_dir_fd=set(),
                open=os.open,
            )
            with patch.object(safety, "os", unsupported_dir_fd):
                payload, code, detail = module.collect(_context(home))

        self.assertEqual(code, 20, detail)
        self.assertNotIn(str(home), repr(payload) + detail)


if __name__ == "__main__":
    unittest.main()
