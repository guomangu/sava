#!/usr/bin/env python3
"""Non-interactive Sava export/import orchestration.

Module contract
---------------
Each ``scripts/modules/<name>.py`` exposes ``collect(context)`` returning
``(payload, code, detail)`` and ``apply(payload, context)`` returning
``(code, detail)``. Codes are 0 (OK), 10 (SKIPPED), 20 (PARTIAL), and 1
(FAILED). ``context`` is a plain mapping containing paths, flags, transient
source/target identities, and ``run_command(argv, privileged=False,
timeout=60)``. That runner uses argv without a shell, closed stdin, captured
output, timeouts, and only ``sudo -n`` for privileged commands. Module details
are always treated as untrusted text and redacted before display or reporting.
"""

from __future__ import annotations

import argparse
import getpass
import importlib.util
import os
import platform
import pwd
import re
import secrets
import shutil
import socket
import stat
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[2]
sys.dont_write_bytecode = True
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

try:
    from scripts.lib.json_safety import (
        JsonNestingError,
        JsonSafetyError,
        MAX_JSON_BYTES,
        MAX_JSON_CONTAINERS,
        parse_json_bytes,
        read_bounded_regular_file,
        validate_container_depth,
    )
    from scripts.lib.runtime import make_command_runner
    from scripts.lib.policy_config import load_sync_config
    from scripts.lib.sanitizer import (
        SanitizationError,
        audit_manifest,
        audit_value,
        canonical_json,
        load_rules,
        sanitize_text,
        sanitize_value,
    )
except ImportError:  # Running from a packaged copy with scripts/ on sys.path.
    from json_safety import (
        JsonNestingError,
        JsonSafetyError,
        MAX_JSON_BYTES,
        MAX_JSON_CONTAINERS,
        parse_json_bytes,
        read_bounded_regular_file,
        validate_container_depth,
    )
    from runtime import make_command_runner
    from policy_config import load_sync_config
    from sanitizer import (
        SanitizationError,
        audit_manifest,
        audit_value,
        canonical_json,
        load_rules,
        sanitize_text,
        sanitize_value,
    )


MODULE_FILE_NAMES = {
    "dnf": "dnf.py",
    "flatpak": "flatpak.py",
    "gnome": "gnome.py",
    "dotfiles_and_shell": "dotfiles_and_shell.py",
    "node": "node.py",
    "python": "python.py",
    "rust": "rust.py",
    "go_and_langs": "go_and_langs.py",
    "ide_and_editors": "ide_and_editors.py",
    "containers": "containers.py",
    "ai_and_cli": "ai_and_cli.py",
    "extra_pkg_managers": "extra_pkg_managers.py",
    "git_repos": "git_repos.py",
    "system_extras": "system_extras.py",
}
DEFAULT_MODULE_ORDER = tuple(MODULE_FILE_NAMES)
STATUS_BY_CODE = {0: "OK", 10: "SKIPPED", 20: "PARTIAL", 1: "FAILED"}
MAX_MANIFEST_BYTES = MAX_JSON_BYTES
MAX_MANIFEST_NESTING_DEPTH = MAX_JSON_CONTAINERS
MAX_REPORT_BYTES = 1024 * 1024


@dataclass(frozen=True)
class ModuleRecord:
    name: str
    status: str
    detail: str = ""
    item_count: int = 0


class OrchestratorError(ValueError):
    """A manifest, path, or runtime contract is invalid."""


class SecurityAbort(OrchestratorError):
    """A security audit rejected an artifact before use or publication."""


def _read_toml(path: Path) -> dict[str, Any]:
    try:
        data = load_sync_config(path)
    except ValueError as exc:
        raise OrchestratorError("Sava configuration could not be loaded safely") from exc
    return data if isinstance(data, dict) else {}


def _load_configuration(project_root: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    sync = _read_toml(project_root / "config" / "sync.toml")
    try:
        rules = load_rules(project_root / "config" / "sanitize-rules.toml")
    except SanitizationError as exc:
        raise OrchestratorError("Sava security rules could not be loaded safely") from exc
    return sync, rules


def _configured_module_order(sync: Mapping[str, Any]) -> tuple[str, ...]:
    modules = sync.get("modules", {})
    configured = modules.get("order", []) if isinstance(modules, Mapping) else []
    if not isinstance(configured, list) or not configured:
        return DEFAULT_MODULE_ORDER
    names = tuple(name for name in configured if isinstance(name, str) and _valid_module_name(name))
    return names or DEFAULT_MODULE_ORDER


def _valid_module_name(value: str) -> bool:
    return bool(value) and all(ch.islower() or ch.isdigit() or ch in "_-" for ch in value) and value[0].islower()


def _parse_name_list(values: Sequence[str] | None, allowed: Sequence[str]) -> tuple[str, ...] | None:
    if values is None:
        return None
    result: list[str] = []
    for raw in values:
        if not isinstance(raw, str):
            raise OrchestratorError("module selectors must be text")
        for item in raw.split(","):
            name = item.strip()
            if not name or not _valid_module_name(name) or name not in allowed:
                raise OrchestratorError("module selector contains an unsupported module")
            if name not in result:
                result.append(name)
    if not result:
        raise OrchestratorError("module selector is empty")
    return tuple(result)


def _selected(name: str, only: tuple[str, ...] | None, skip: tuple[str, ...] | None) -> bool:
    return (only is None or name in only) and (skip is None or name not in skip)


def _load_module(name: str, project_root: Path) -> ModuleType:
    filename = MODULE_FILE_NAMES.get(name)
    if filename is None:
        raise FileNotFoundError
    path = project_root / "scripts" / "modules" / filename
    if not path.is_file():
        raise FileNotFoundError
    module_key = f"_sava_module_{name}"
    spec = importlib.util.spec_from_file_location(module_key, path)
    if spec is None or spec.loader is None:
        raise ImportError
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_key] = module
    try:
        spec.loader.exec_module(module)
    except Exception:
        sys.modules.pop(module_key, None)
        raise
    return module


def _load_identity() -> tuple[str | None, str | None]:
    try:
        username = pwd.getpwuid(os.getuid()).pw_name
    except (KeyError, OSError, AttributeError):
        username = getpass.getuser()
    try:
        hostname = socket.gethostname()
    except OSError:
        hostname = None
    return username or None, hostname or None


def _shell_basename(value: str | None = None) -> str:
    raw = value if value is not None else os.environ.get("SHELL", "")
    candidate = Path(raw).name if raw else "unknown"
    if not re.fullmatch(r"[A-Za-z0-9._+-]{1,64}", candidate):
        return "unknown"
    return candidate


def _os_release_values() -> dict[str, str]:
    values: dict[str, str] = {}
    try:
        for line in Path("/etc/os-release").read_text(encoding="utf-8").splitlines():
            if "=" not in line:
                continue
            key, value = line.split("=", 1)
            values[key] = value.strip().strip("\"").strip("'")
    except (OSError, UnicodeError):
        return values
    return values


def _source_metadata(
    *,
    source_fedora_version: str | int | None = None,
    arch: str | None = None,
    os_family: str | None = None,
) -> dict[str, Any]:
    values = _os_release_values()
    detected_family = os_family or (
        "Fedora" if values.get("ID", "").casefold() in {"fedora", "ultramarine"}
        or "fedora" in values.get("ID_LIKE", "").casefold()
        else "unknown"
    )
    release = source_fedora_version
    if release is None:
        release = values.get("VERSION_ID")
        # Derivative versions such as Ultramarine 44 still map to Fedora 44.
    return {
        "os_family": detected_family,
        "fedora_release": str(release) if release is not None else "unknown",
        "arch": arch or platform.machine() or "unknown",
    }


def _target_fedora_version() -> str | None:
    configured = os.environ.get("SAVA_TARGET_FEDORA_VERSION")
    if configured and configured.isdigit():
        return configured
    values = _os_release_values()
    if values.get("ID", "").casefold() in {"fedora", "ultramarine"} or "fedora" in values.get("ID_LIKE", "").casefold():
        value = values.get("VERSION_ID")
        if value and value[:1].isdigit():
            return value
    return None


def _validate_fedora_target(family: Any, release: Any) -> None:
    family_text = str(family).casefold()
    release_text = str(release)
    if family_text != "fedora" or not release_text.isdigit() or int(release_text) < 44:
        raise OrchestratorError("Sava requires Fedora 44 or a Fedora-derived system at release 44 or later")


def _make_context(
    *,
    project_root: Path,
    home: Path,
    dry_run: bool,
    no_sudo: bool,
    no_gui: bool,
    verbose: bool,
    source_username: str | None,
    source_hostname: str | None,
    source_fedora_version: str | int | None,
    target_fedora_version: str | int | None,
    arch: str | None,
    sync: Mapping[str, Any],
    rules: Mapping[str, Any],
    pull_models: bool = False,
    shell_name: str | None = None,
) -> dict[str, Any]:
    paths = sync.get("paths", {})
    backup_pattern = paths.get("backup_root", "{{HOME}}/.local/state/sava/backups") if isinstance(paths, Mapping) else "{{HOME}}/.local/state/sava/backups"
    backup_root = Path(str(backup_pattern).replace("{{HOME}}", str(home))).expanduser()
    if not backup_root.is_absolute():
        backup_root = home / backup_root
    context: dict[str, Any] = {
        "project_root": project_root,
        "home": home,
        "dry_run": bool(dry_run),
        "no_sudo": bool(no_sudo),
        "no_gui": bool(no_gui),
        "non_interactive": True,
        "verbose": bool(verbose),
        "pull_models": bool(pull_models),
        "shell": _shell_basename(shell_name),
        "source_username": source_username,
        "source_hostname": source_hostname,
        "source_fedora_version": str(source_fedora_version) if source_fedora_version is not None else None,
        "target_fedora_version": str(target_fedora_version) if target_fedora_version is not None else None,
        "arch": arch or platform.machine() or "unknown",
        "backup_root": backup_root,
        "backup_dir": backup_root,
        "target_gnome_shell_version": os.environ.get("SAVA_TARGET_GNOME_SHELL_VERSION"),
        "manifest_path": project_root / "sava-manifest.json",
        "report_path": project_root / "RESTORE_REPORT.md",
        "sync": sync,
        "rules": rules,
    }
    context["run_command"] = make_command_runner(home=home, no_sudo=no_sudo)
    return context


def _safe_detail(
    detail: Any,
    *,
    home: Path,
    source_username: str | None,
    source_hostname: str | None,
    source_fedora_version: str | int | None,
    rules: dict[str, Any],
) -> str:
    if not isinstance(detail, str) or not detail.strip():
        return ""
    try:
        cleaned = sanitize_text(
            detail,
            home=home,
            fedora_version=source_fedora_version,
            rules=rules,
            source_username=source_username,
            source_hostname=source_hostname,
        )
        if audit_value(cleaned, rules=rules, source_username=source_username, source_hostname=source_hostname):
            return "Détails masqués pour raisons de sécurité."
        cleaned = " ".join(cleaned.split())
        cleaned = re.sub(r"[^A-Za-zÀ-ÿ0-9 _~.,:;()/+-]", "", cleaned)
        return cleaned[:240]
    except (SanitizationError, TypeError, ValueError):
        return "Détails masqués pour raisons de sécurité."


def _item_count(payload: Any) -> int:
    if isinstance(payload, Mapping):
        return sum(_item_count(value) for value in payload.values())
    if isinstance(payload, (list, tuple, set)):
        return len(payload)
    return 0


def _record_result(name: str, code: Any, detail: Any, payload: Any, context: Mapping[str, Any]) -> ModuleRecord:
    if isinstance(code, bool) or not isinstance(code, int) or code not in STATUS_BY_CODE:
        code = 1
    safe = _safe_detail(
        detail,
        home=Path(context["home"]),
        source_username=context.get("source_username") or context.get("target_username"),
        source_hostname=context.get("source_hostname") or context.get("target_hostname"),
        source_fedora_version=context.get("source_fedora_version"),
        rules=dict(context["rules"]),
    )
    return ModuleRecord(name, STATUS_BY_CODE[code], safe, _item_count(payload))


def _print_records(records: Sequence[ModuleRecord], *, prefix: str = "") -> None:
    if prefix:
        print(prefix, file=sys.stderr)
    for record in records:
        count = f" ({record.item_count} élément(s))" if record.item_count else ""
        detail = f" — {record.detail}" if record.detail else ""
        print(f"[{record.status}] {record.name}{count}{detail}", file=sys.stderr)


def _manifest_path(project_root: Path, manifest_path: str | os.PathLike[str] | None, *, for_export: bool) -> Path:
    target = Path(manifest_path) if manifest_path is not None else project_root / "sava-manifest.json"
    if not target.is_absolute():
        target = project_root / target
    target = target.absolute()
    if for_export:
        if target.parent.resolve(strict=False) != project_root.resolve(strict=True):
            raise OrchestratorError("export manifest must be stored in the portable project directory")
        if target.name != "sava-manifest.json":
            raise OrchestratorError("export must publish the single sava-manifest.json artifact")
    return target


def _read_regular_file(path: Path, *, max_bytes: int = MAX_MANIFEST_BYTES) -> bytes:
    try:
        return read_bounded_regular_file(path, max_bytes=max_bytes)
    except JsonSafetyError as exc:
        raise OrchestratorError("manifest could not be read safely") from exc


def _validate_manifest_depth(value: Any) -> None:
    """Reject deeply nested containers before recursive validation/serialization."""

    try:
        validate_container_depth(value, max_containers=MAX_MANIFEST_NESTING_DEPTH)
    except JsonSafetyError as exc:
        raise OrchestratorError("manifest exceeds the safe nesting limit") from exc


def _parse_manifest(data: bytes) -> dict[str, Any]:
    try:
        value = parse_json_bytes(data, max_containers=MAX_MANIFEST_NESTING_DEPTH)
    except JsonNestingError as exc:
        raise OrchestratorError("manifest exceeds the safe nesting limit") from exc
    except JsonSafetyError as exc:
        raise OrchestratorError("manifest is not valid UTF-8 JSON") from exc
    if not isinstance(value, dict):
        raise OrchestratorError("manifest root must be an object")
    return value


def _validate_manifest(manifest: Any, sync: dict[str, Any], rules: dict[str, Any]) -> tuple[str, ...]:
    if not isinstance(manifest, dict):
        raise OrchestratorError("manifest root must be an object")
    schema_version = manifest.get("schema_version")
    if isinstance(schema_version, bool) or schema_version != 1:
        raise OrchestratorError("unsupported manifest schema version")
    if not isinstance(manifest.get("source"), dict) or not isinstance(manifest.get("modules"), dict):
        raise OrchestratorError("manifest is missing required schema objects")
    if not isinstance(manifest.get("dotfiles"), list):
        raise OrchestratorError("manifest dotfiles field must be a list")
    order = _configured_module_order(sync)
    module_data = manifest["modules"]
    if any(not isinstance(name, str) or name not in order for name in module_data):
        raise OrchestratorError("manifest contains an unsupported module name")
    _validate_manifest_depth(manifest)
    try:
        findings = audit_manifest(manifest, rules=rules, sync_rules=sync)
    except RecursionError as exc:
        raise OrchestratorError("manifest exceeds the safe nesting limit") from exc
    if findings:
        # Only the rule identifier is printed; finding locations or values are
        # intentionally kept out of this generic import rejection.
        rules_found = sorted({finding.rule for finding in findings})
        raise SecurityAbort("manifest security audit failed: " + ", ".join(rules_found))
    return order


def _load_manifest_file(path: Path, sync: dict[str, Any], rules: dict[str, Any]) -> tuple[dict[str, Any], tuple[str, ...]]:
    try:
        # A portable aggregate can be larger than any individual source
        # configuration file; it has its own independent size ceiling.
        runtime = sync.get("runtime")
        max_bytes = (
            runtime.get("max_manifest_bytes", MAX_MANIFEST_BYTES)
            if isinstance(runtime, Mapping)
            else MAX_MANIFEST_BYTES
        )
        if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 1:
            max_bytes = MAX_MANIFEST_BYTES
        else:
            max_bytes = min(max_bytes, MAX_MANIFEST_BYTES)
        data = _read_regular_file(path, max_bytes=max_bytes)
        manifest = _parse_manifest(data)
        order = _validate_manifest(manifest, sync, rules)
        return manifest, order
    except OrchestratorError:
        raise
    except RecursionError as exc:
        # Keep any residual recursive validation failure on the same safe
        # import path; no module has been applied at this point.
        raise OrchestratorError("manifest exceeds the safe nesting limit") from exc


def _backup_manifest(parent_fd: int, name: str, home: Path, previous: os.stat_result) -> None:
    from scripts.lib import dotfiles_engine as engine

    home_fd = engine._open_home_directory_fd(home)
    try:
        archive = engine._open_parent_directory(
            home_fd, (".local", "state", "sava", "manifests"), create=True
        )
        if archive is None:
            raise OrchestratorError("manifest backup directory unavailable")
        try:
            engine._copy_existing_to_backup_at(
                parent_fd, name, archive, f"sava-{secrets.token_hex(16)}.json",
                max_bytes=MAX_MANIFEST_BYTES,
                expected_source_signature=engine._file_signature(previous),
            )
            if engine._file_signature(os.stat(name, dir_fd=parent_fd, follow_symlinks=False)) != engine._file_signature(previous):
                raise OrchestratorError("manifest changed during backup")
        finally:
            os.close(archive)
    finally:
        os.close(home_fd)


def _atomic_publish_manifest(
    manifest: dict[str, Any],
    target: Path,
    *,
    backup_home: Path | None = None,
    sync: dict[str, Any],
    rules: dict[str, Any],
    source_username: str | None,
    source_hostname: str | None,
) -> None:
    # ``os.replace`` accepts both directory-fd keywords on supported Python
    # versions, but is not itself registered in ``supports_dir_fd``.  CPython
    # records the equivalent rename operation there, so probe that capability.
    dir_fd_support = getattr(os, "supports_dir_fd", None)
    follow_symlink_support = getattr(os, "supports_follow_symlinks", None)
    required_dir_fd = {os.open, os.mkdir, os.stat, os.unlink, os.rmdir, os.rename}
    directory_flag = getattr(os, "O_DIRECTORY", 0)
    nofollow_flag = getattr(os, "O_NOFOLLOW", 0)
    nonblock_flag = getattr(os, "O_NONBLOCK", 0)
    if (
        not isinstance(dir_fd_support, (set, frozenset))
        or not required_dir_fd.issubset(dir_fd_support)
        or not isinstance(follow_symlink_support, (set, frozenset))
        or os.stat not in follow_symlink_support
        or any(not isinstance(flag, int) or flag == 0 for flag in (directory_flag, nofollow_flag, nonblock_flag))
        or not callable(getattr(os, "fchmod", None))
    ):
        raise OrchestratorError("safe manifest publication is unavailable")

    parent = Path(os.path.abspath(os.fspath(target.parent)))
    if target.name in {"", ".", ".."}:
        raise OrchestratorError("manifest destination is invalid")

    parent_fd: int | None = None
    staging_fd: int | None = None
    staging_name: str | None = None
    staged_file_created = False
    try:
        # Walk every path component from /, refusing symlinks. Once the final
        # descriptor is open, later renames of the project path cannot redirect
        # any staging, validation, publication, fsync, or cleanup operation.
        directory_flags = (
            os.O_RDONLY
            | directory_flag
            | nofollow_flag
            | nonblock_flag
            | getattr(os, "O_CLOEXEC", 0)
        )
        parent_fd = os.open(os.sep, directory_flags)
        components = parent.parts[1:] if parent.is_absolute() else parent.parts
        for component in components:
            if component in {"", ".", "..", os.sep}:
                raise OrchestratorError("portable project directory is unavailable")
            next_fd = os.open(component, directory_flags, dir_fd=parent_fd)
            previous_fd = parent_fd
            parent_fd = next_fd
            os.close(previous_fd)

        def validate_destination() -> None:
            assert parent_fd is not None
            try:
                metadata = os.stat(target.name, dir_fd=parent_fd, follow_symlinks=False)
            except FileNotFoundError:
                return
            if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
                raise OrchestratorError("manifest destination is not a regular file")

        validate_destination()
        try:
            _validate_manifest_depth(manifest)
            canonical = canonical_json(manifest)
        except SanitizationError as exc:
            raise OrchestratorError("manifest could not be serialized safely") from exc
        try:
            findings = audit_manifest(
                manifest,
                rules=rules,
                sync_rules=sync,
                source_username=source_username,
                source_hostname=source_hostname,
            )
        except RecursionError as exc:
            raise OrchestratorError("manifest exceeds the safe nesting limit") from exc
        if findings:
            raise SecurityAbort("manifest security audit failed; no data was published")

        # mkdir-at plus a random name avoids resolving the project path again.
        # A few collision retries keep the operation bounded and deterministic.
        for _attempt in range(8):
            candidate = f".sava-stage-{secrets.token_hex(16)}"
            try:
                os.mkdir(candidate, 0o700, dir_fd=parent_fd)
            except FileExistsError:
                continue
            staging_name = candidate
            break
        if staging_name is None:
            raise OSError("private staging directory could not be created")

        staging_fd = os.open(staging_name, directory_flags, dir_fd=parent_fd)
        os.fchmod(staging_fd, 0o700)
        stage_file_name = "sava-manifest.json"
        stage_flags = (
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | nofollow_flag
            | nonblock_flag
            | getattr(os, "O_CLOEXEC", 0)
        )
        descriptor = os.open(stage_file_name, stage_flags, 0o600, dir_fd=staging_fd)
        staged_file_created = True
        try:
            os.fchmod(descriptor, 0o600)
            payload = canonical.encode("utf-8")
            if len(payload) > MAX_MANIFEST_BYTES:
                raise OrchestratorError("manifest exceeds the safe size limit")
            offset = 0
            while offset < len(payload):
                try:
                    written = os.write(descriptor, payload[offset:])
                except InterruptedError:
                    continue
                if written <= 0:
                    raise OSError("manifest write did not progress")
                offset += written
            os.fsync(descriptor)
        finally:
            os.close(descriptor)

        read_flags = os.O_RDONLY | nofollow_flag | nonblock_flag | getattr(os, "O_CLOEXEC", 0)
        validation_fd = os.open(stage_file_name, read_flags, dir_fd=staging_fd)
        try:
            staged_metadata = os.fstat(validation_fd)
            if not stat.S_ISREG(staged_metadata.st_mode) or staged_metadata.st_size > MAX_MANIFEST_BYTES:
                raise OrchestratorError("staged manifest is not a bounded regular file")
            staged_bytes = bytearray()
            while True:
                block = os.read(
                    validation_fd,
                    min(64 * 1024, MAX_MANIFEST_BYTES + 1 - len(staged_bytes)),
                )
                if not block:
                    break
                staged_bytes.extend(block)
                if len(staged_bytes) > MAX_MANIFEST_BYTES:
                    raise OrchestratorError("staged manifest exceeds the safe size limit")
        finally:
            os.close(validation_fd)

        staged = _parse_manifest(bytes(staged_bytes))
        _validate_manifest(staged, sync, rules)
        try:
            staged_findings = audit_manifest(
                staged,
                rules=rules,
                sync_rules=sync,
                source_username=source_username,
                source_hostname=source_hostname,
            )
        except RecursionError as exc:
            raise OrchestratorError("manifest exceeds the safe nesting limit") from exc
        if staged_findings or canonical_json(staged) != canonical:
            raise SecurityAbort("staged manifest failed its security audit")

        # Recheck the entry immediately before replacement. Rename replaces a
        # symlink entry itself and never follows it, while this check preserves
        # the established policy of rejecting symlink/non-regular destinations.
        validate_destination()
        if backup_home is not None:
            try:
                previous = os.stat(target.name, dir_fd=parent_fd, follow_symlinks=False)
            except FileNotFoundError:
                previous = None
            if previous is not None:
                _backup_manifest(parent_fd, target.name, backup_home, previous)
        os.replace(
            stage_file_name,
            target.name,
            src_dir_fd=staging_fd,
            dst_dir_fd=parent_fd,
        )
        staged_file_created = False
        try:
            os.fsync(parent_fd)
        except OSError:
            # Replacement is atomic; directory fsync is best effort on filesystems
            # that do not support it.
            pass
    except OrchestratorError:
        raise
    except (OSError, SanitizationError, UnicodeError) as exc:
        raise OrchestratorError("manifest could not be staged or published safely") from exc
    finally:
        # Clean the private staging entry through the already-open descriptors.
        # Never resolve the project or staging paths again during cleanup.
        if staging_fd is not None:
            if staged_file_created:
                try:
                    os.unlink("sava-manifest.json", dir_fd=staging_fd)
                except OSError:
                    pass
            try:
                os.close(staging_fd)
            except OSError:
                pass
        if staging_name is not None and parent_fd is not None:
            try:
                os.rmdir(staging_name, dir_fd=parent_fd)
            except OSError:
                pass
        if parent_fd is not None:
            try:
                os.close(parent_fd)
            except OSError:
                pass


def _call_collect(module: ModuleType, context: Mapping[str, Any]) -> tuple[dict[str, Any], int, str]:
    collector = getattr(module, "collect", None)
    if not callable(collector):
        raise OrchestratorError("module does not implement collect(context)")
    result = collector(context)
    if not isinstance(result, tuple) or len(result) != 3:
        raise OrchestratorError("module returned an invalid collection result")
    payload, code, detail = result
    if payload is None and code == 10:
        payload = {}
    if not isinstance(payload, dict):
        raise OrchestratorError("module returned an invalid payload")
    if isinstance(code, bool) or not isinstance(code, int) or code not in STATUS_BY_CODE:
        code = 1
    return payload, code, detail if isinstance(detail, str) else ""


def _call_apply(module: ModuleType, payload: Mapping[str, Any], context: Mapping[str, Any]) -> tuple[int, str]:
    applier = getattr(module, "apply", None)
    if not callable(applier):
        return 10, "module has no apply implementation"
    result = applier(payload, context)
    if not isinstance(result, tuple) or len(result) != 2:
        return 1, "module returned an invalid apply result"
    code, detail = result
    if isinstance(code, bool) or not isinstance(code, int) or code not in STATUS_BY_CODE:
        return 1, "module returned an invalid status code"
    return code, detail if isinstance(detail, str) else ""


def _sanitize_export_manifest(
    manifest: dict[str, Any],
    *,
    home: Path,
    source_fedora_version: str | int | None,
    source_username: str | None,
    source_hostname: str | None,
    rules: dict[str, Any],
    sync: dict[str, Any],
) -> dict[str, Any]:
    try:
        sanitized_modules = sanitize_value(
            manifest.get("modules", {}),
            home=home,
            fedora_version=source_fedora_version,
            rules=rules,
            source_username=source_username,
            source_hostname=source_hostname,
            _path=("modules",),
        )
        sanitized_dotfiles = sanitize_value(
            manifest.get("dotfiles", []),
            home=home,
            fedora_version=source_fedora_version,
            rules=rules,
            source_username=source_username,
            source_hostname=source_hostname,
        )
    except (SanitizationError, TypeError, ValueError) as exc:
        raise SecurityAbort("collected values could not be sanitized safely") from exc
    sanitized = {
        "schema_version": 1,
        "source": dict(manifest.get("source", {})),
        "modules": sanitized_modules,
        "dotfiles": sanitized_dotfiles,
    }
    if not isinstance(sanitized_modules, dict) or not isinstance(sanitized_dotfiles, list):
        raise OrchestratorError("sanitized manifest fields are invalid")
    findings = audit_manifest(
        sanitized,
        rules=rules,
        sync_rules=sync,
        source_username=source_username,
        source_hostname=source_hostname,
    )
    if findings:
        rules_found = sorted({finding.rule for finding in findings})
        raise SecurityAbort("manifest security audit blocked export: " + ", ".join(rules_found))
    return sanitized


def run_export(
    *,
    project_root: str | os.PathLike[str] | None = None,
    manifest_path: str | os.PathLike[str] | None = None,
    home: str | os.PathLike[str] | None = None,
    dry_run: bool = False,
    only: Sequence[str] | None = None,
    skip: Sequence[str] | None = None,
    no_sudo: bool = True,
    no_gui: bool = False,
    verbose: bool = False,
    module_registry: Mapping[str, ModuleType] | None = None,
    source_username: str | None = None,
    source_hostname: str | None = None,
    source_fedora_version: str | int | None = None,
    source_arch: str | None = None,
    source_os_family: str | None = None,
    shell_name: str | None = None,
) -> int:
    """Collect, sanitize, audit, then atomically publish one manifest.

    ``home`` and the source identity arguments are injectable for synthetic
    tests. The command-line entry point defaults to the current user's home;
    tests and CI should always pass a temporary fixture directory.
    """

    root = Path(project_root).resolve() if project_root is not None else PROJECT_ROOT
    if not root.is_dir():
        print("sava: project directory is unavailable", file=sys.stderr)
        return 1
    try:
        sync, rules = _load_configuration(root)
        module_order = _configured_module_order(sync)
        selected = _parse_name_list(only, module_order)
        skipped = _parse_name_list(skip, module_order)
        destination = _manifest_path(root, manifest_path, for_export=True)
        current_home = Path(home).expanduser().resolve() if home is not None else Path.home().resolve()
        detected_user, detected_host = _load_identity()
        username = source_username if source_username is not None else detected_user
        hostname = source_hostname if source_hostname is not None else detected_host
        metadata = _source_metadata(
            source_fedora_version=source_fedora_version,
            arch=source_arch,
            os_family=source_os_family,
        )
        _validate_fedora_target(metadata["os_family"], metadata["fedora_release"])
        context = _make_context(
            project_root=root,
            home=current_home,
            dry_run=dry_run,
            # Export is read-only and never escalates privileges.
            no_sudo=True,
            no_gui=no_gui,
            verbose=verbose,
            source_username=username,
            source_hostname=hostname,
            source_fedora_version=metadata["fedora_release"],
            target_fedora_version=metadata["fedora_release"],
            arch=metadata["arch"],
            sync=sync,
            rules=rules,
            shell_name=shell_name,
        )
        modules_payload: dict[str, Any] = {}
        dotfiles: list[dict[str, Any]] = []
        records: list[ModuleRecord] = []
        overall_failure = False
        overall_partial = False
        for name in module_order:
            if not _selected(name, selected, skipped):
                records.append(ModuleRecord(name, "SKIPPED", "non sélectionné"))
                continue
            module_settings = sync.get("modules", {}).get(name, {})
            if isinstance(module_settings, Mapping) and module_settings.get("enabled") is False:
                modules_payload[name] = {}
                records.append(ModuleRecord(name, "SKIPPED", "désactivé par configuration"))
                continue
            try:
                module = module_registry[name] if module_registry is not None and name in module_registry else _load_module(name, root)
            except FileNotFoundError:
                modules_payload[name] = {}
                records.append(ModuleRecord(name, "SKIPPED", "module non disponible dans cette version"))
                continue
            except Exception:
                modules_payload[name] = {}
                records.append(ModuleRecord(name, "FAILED", "chargement du module impossible"))
                overall_failure = True
                continue
            try:
                payload, code, detail = _call_collect(module, context)
            except Exception:
                modules_payload[name] = {}
                records.append(ModuleRecord(name, "FAILED", "collecte interrompue sans détail sensible"))
                overall_failure = True
                continue
            record = _record_result(name, code, detail, payload, context)
            records.append(record)
            if code == 1:
                overall_failure = True
                modules_payload[name] = {}
                continue
            if code == 20:
                overall_partial = True
            if code == 10:
                modules_payload[name] = {}
                continue
            if name == "dotfiles_and_shell":
                payload = dict(payload)
                candidate = payload.pop("dotfiles", [])
                if not isinstance(candidate, list):
                    modules_payload[name] = {}
                    records[-1] = ModuleRecord(name, "FAILED", "format dotfiles invalide")
                    overall_failure = True
                    continue
                dotfiles = candidate
            modules_payload[name] = payload

        if overall_failure:
            _print_records(records, prefix="Export incomplet; le manifeste existant est conservé.")
            return 1

        manifest = {
            "schema_version": 1,
            "source": metadata,
            "modules": modules_payload,
            "dotfiles": dotfiles,
        }
        sanitized = _sanitize_export_manifest(
            manifest,
            home=current_home,
            source_fedora_version=metadata["fedora_release"],
            source_username=username,
            source_hostname=hostname,
            rules=rules,
            sync=sync,
        )
        if not dry_run:
            _atomic_publish_manifest(
                sanitized,
                destination,
                backup_home=current_home,
                sync=sync,
                rules=rules,
                source_username=username,
                source_hostname=hostname,
            )
        prefix = "Export partiel publié (code 20)." if overall_partial else "Export terminé."
        _print_records(records, prefix="Export simulé; aucun fichier publié." if dry_run else prefix)
        return 1 if overall_failure else (20 if overall_partial else 0)
    except SecurityAbort as exc:
        print(f"sava: {exc}", file=sys.stderr)
        return 2
    except OrchestratorError as exc:
        print(f"sava: {exc}", file=sys.stderr)
        return 1
    except (OSError, TypeError, ValueError, SanitizationError):
        print("sava: export stopped safely; no manifest was published", file=sys.stderr)
        return 1


def _gnome_report_rows(context: Mapping[str, Any]) -> list[str]:
    diagnostics = context.get("gnome_diagnostics")
    rows = []
    if not isinstance(diagnostics, (list, tuple)):
        return rows
    for entry in diagnostics:
        if not isinstance(entry, (tuple, list)) or len(entry) != 2:
            continue
        index, reason = entry
        if type(index) is not int or not 1 <= index <= 10000 or not isinstance(reason, str):
            continue
        safe = _record_result("gnome", 20, reason, {}, context).detail
        if safe:
            rows.append(f"- Extension {index} — {safe}")
    return rows


def _report_text(
    records: Sequence[ModuleRecord], *, source_release: str, target_release: str | None,
    unavailable: Sequence[str] = (), gnome_rows: Sequence[str] = (),
) -> str:
    lines = [
        "# Rapport de restauration Sava",
        "",
        f"Version Fedora source : {source_release or 'inconnue'}",
        f"Version Fedora cible : {target_release or 'inconnue'}",
        "",
        "| Module | État | Éléments | Détail expurgé |",
        "|---|---|---:|---|",
    ]
    for record in records:
        detail = record.detail.replace("|", "\\|") if record.detail else "—"
        lines.append(f"| {record.name} | {record.status} | {record.item_count} | {detail} |")
    if gnome_rows:
        lines.extend(["", "## Extensions GNOME (ordre du manifeste)", "", *gnome_rows])
    if unavailable:
        lines.extend(["", "## Paquets absents des dépôts Fedora vérifiés", ""])
        lines.extend(f"- `{package}`" for package in unavailable)
    lines.extend(
        [
            "",
            "Les identifiants, secrets et données privées ne sont pas inclus dans ce rapport.",
            "",
        ]
    )
    return "\n".join(lines)


def _atomic_write_report(path: Path, text: str) -> None:
    # ``os.replace`` accepts dir-fd keywords but is not itself registered in
    # ``supports_dir_fd``; CPython records the equivalent rename capability.
    dir_fd_support = getattr(os, "supports_dir_fd", None)
    follow_symlink_support = getattr(os, "supports_follow_symlinks", None)
    dir_fd_functions = tuple(
        getattr(os, name, None) for name in ("open", "mkdir", "stat", "unlink", "rename")
    )
    fsync_function = getattr(os, "fsync", None)
    replace_function = getattr(os, "replace", None)
    directory_flag = getattr(os, "O_DIRECTORY", 0)
    nofollow_flag = getattr(os, "O_NOFOLLOW", 0)
    nonblock_flag = getattr(os, "O_NONBLOCK", 0)
    if (
        not isinstance(dir_fd_support, (set, frozenset))
        or any(not callable(function) for function in dir_fd_functions)
        or not set(dir_fd_functions).issubset(dir_fd_support)
        or not isinstance(follow_symlink_support, (set, frozenset))
        or getattr(os, "stat", None) not in follow_symlink_support
        or any(not isinstance(flag, int) or flag == 0 for flag in (directory_flag, nofollow_flag, nonblock_flag))
        or not callable(getattr(os, "fchmod", None))
        or not callable(fsync_function)
        or not callable(replace_function)
    ):
        raise OrchestratorError("safe restore report publication is unavailable")

    parent = Path(os.path.abspath(os.fspath(path.parent)))
    destination_name = path.name
    if destination_name in {"", ".", ".."}:
        raise OrchestratorError("restore report destination is invalid")

    parent_fd: int | None = None
    descriptor: int | None = None
    temporary_name: str | None = None
    try:
        directory_flags = (
            os.O_RDONLY
            | directory_flag
            | nofollow_flag
            | nonblock_flag
            | getattr(os, "O_CLOEXEC", 0)
        )
        parent_fd = os.open(os.sep, directory_flags)
        for component in parent.parts[1:]:
            if component in {"", ".", "..", os.sep}:
                raise OrchestratorError("restore report parent is unavailable")
            try:
                next_fd = os.open(component, directory_flags, dir_fd=parent_fd)
            except FileNotFoundError:
                try:
                    os.mkdir(component, 0o700, dir_fd=parent_fd)
                except FileExistsError:
                    # A concurrent creator is safe only if the new entry is an
                    # actual directory; the no-follow open below verifies it.
                    pass
                next_fd = os.open(component, directory_flags, dir_fd=parent_fd)
            previous_fd = parent_fd
            parent_fd = next_fd
            os.close(previous_fd)

        def validate_destination() -> None:
            assert parent_fd is not None
            try:
                metadata = os.stat(destination_name, dir_fd=parent_fd, follow_symlinks=False)
            except FileNotFoundError:
                return
            if not stat.S_ISREG(metadata.st_mode):
                raise OrchestratorError("restore report destination is not a regular file")

        validate_destination()
        temporary_flags = (
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | nofollow_flag
            | nonblock_flag
            | getattr(os, "O_CLOEXEC", 0)
        )
        for _attempt in range(8):
            candidate = f".sava-report-{secrets.token_hex(16)}"
            try:
                descriptor = os.open(candidate, temporary_flags, 0o600, dir_fd=parent_fd)
            except FileExistsError:
                continue
            temporary_name = candidate
            break
        if temporary_name is None or descriptor is None:
            raise OSError("private report staging file could not be created")

        try:
            os.fchmod(descriptor, 0o600)
            payload = text[:MAX_REPORT_BYTES].encode("utf-8")
            offset = 0
            while offset < len(payload):
                try:
                    written = os.write(descriptor, payload[offset:])
                except InterruptedError:
                    continue
                if written <= 0:
                    raise OSError("report write did not progress")
                offset += written
            os.fsync(descriptor)
        finally:
            descriptor_to_close = descriptor
            try:
                os.close(descriptor_to_close)
            finally:
                descriptor = None

        validate_destination()
        os.replace(
            temporary_name,
            destination_name,
            src_dir_fd=parent_fd,
            dst_dir_fd=parent_fd,
        )
        temporary_name = None
        try:
            os.fsync(parent_fd)
        except OSError:
            # The report is already atomically visible; directory durability
            # is best effort on filesystems that do not support this fsync.
            pass
    except OrchestratorError:
        raise
    except (OSError, UnicodeError, NotImplementedError, TypeError, AttributeError) as exc:
        raise OrchestratorError("restore report could not be written safely") from exc
    finally:
        if descriptor is not None:
            try:
                os.close(descriptor)
            except OSError:
                pass
        if temporary_name is not None and parent_fd is not None:
            try:
                os.unlink(temporary_name, dir_fd=parent_fd)
            except OSError:
                pass
        if parent_fd is not None:
            try:
                os.close(parent_fd)
            except OSError:
                pass


def run_import(
    *,
    project_root: str | os.PathLike[str] | None = None,
    manifest_path: str | os.PathLike[str] | None = None,
    report_path: str | os.PathLike[str] | None = None,
    home: str | os.PathLike[str] | None = None,
    dry_run: bool = False,
    only: Sequence[str] | None = None,
    skip: Sequence[str] | None = None,
    no_sudo: bool = False,
    no_gui: bool = False,
    verbose: bool = False,
    pull_models: bool = False,
    check_firmware: bool = False,
    module_registry: Mapping[str, ModuleType] | None = None,
    target_fedora_version: str | int | None = None,
    target_username: str | None = None,
    target_hostname: str | None = None,
    shell_name: str | None = None,
) -> int:
    """Validate and apply a manifest, continuing through independent modules."""

    root = Path(project_root).resolve() if project_root is not None else PROJECT_ROOT
    try:
        sync, rules = _load_configuration(root)
        order = _configured_module_order(sync)
        selected = _parse_name_list(only, order)
        skipped = _parse_name_list(skip, order)
        source_path = Path(manifest_path) if manifest_path is not None else root / "sava-manifest.json"
        if not source_path.is_absolute():
            source_path = root / source_path
        manifest, order = _load_manifest_file(source_path, sync, rules)
        current_home = Path(home).expanduser().resolve() if home is not None else Path.home().resolve()
        if target_username is None:
            try:
                target_username = pwd.getpwuid(os.getuid()).pw_name
            except (KeyError, OSError, AttributeError):
                target_username = getpass.getuser()
        if target_hostname is None:
            try:
                target_hostname = socket.gethostname()
            except OSError:
                target_hostname = None
        target_release = str(target_fedora_version) if target_fedora_version is not None else _target_fedora_version()
        target_os_release = _os_release_values()
        target_id = target_os_release.get("ID", "").casefold()
        target_like = target_os_release.get("ID_LIKE", "").casefold()
        target_family = "Fedora" if target_id in {"fedora", "ultramarine"} or "fedora" in target_like else "unknown"
        if target_release is None:
            raise OrchestratorError("could not determine the target Fedora release")
        _validate_fedora_target(target_family, target_release)
        source_release_value = manifest.get("source", {}).get("fedora_release")
        source_release = str(source_release_value) if source_release_value is not None else "unknown"
        context = _make_context(
            project_root=root,
            home=current_home,
            dry_run=dry_run,
            no_sudo=no_sudo,
            no_gui=no_gui,
            verbose=verbose,
            source_username=None,
            source_hostname=None,
            source_fedora_version=source_release,
            target_fedora_version=target_release,
            arch=platform.machine(),
            sync=sync,
            rules=rules,
            pull_models=pull_models,
            shell_name=shell_name,
        )
        context["target_username"] = target_username
        context["target_hostname"] = target_hostname
        context["manifest_path"] = source_path
        context["report_path"] = Path(report_path) if report_path is not None else root / "RESTORE_REPORT.md"
        records: list[ModuleRecord] = []
        overall_failure = False
        overall_partial = False
        if target_release and source_release not in {"unknown", target_release}:
            print(f"Migration inter-version : Fedora {source_release} → Fedora {target_release}", file=sys.stderr)

        modules = manifest.get("modules", {})
        for name in order:
            if not _selected(name, selected, skipped):
                records.append(ModuleRecord(name, "SKIPPED", "non sélectionné"))
                continue
            payload = modules.get(name)
            if payload is None:
                records.append(ModuleRecord(name, "SKIPPED", "absent du manifeste"))
                continue
            if not isinstance(payload, dict):
                records.append(ModuleRecord(name, "FAILED", "structure du module invalide"))
                overall_failure = True
                continue
            if name == "dotfiles_and_shell":
                payload = dict(payload)
                payload["dotfiles"] = manifest.get("dotfiles", [])
            if not payload:
                # Export stores an empty object when a module was unavailable,
                # disabled, or had nothing portable to collect. Treat that
                # sentinel as an omitted module so older/partial manifests do
                # not turn harmless omissions into failed imports.
                records.append(ModuleRecord(name, "SKIPPED", "aucune donnée portable déclarée"))
                continue
            try:
                module = module_registry[name] if module_registry is not None and name in module_registry else _load_module(name, root)
            except FileNotFoundError:
                records.append(ModuleRecord(name, "SKIPPED", "module non disponible dans cette version"))
                continue
            except Exception:
                records.append(ModuleRecord(name, "FAILED", "chargement du module impossible"))
                overall_failure = True
                continue
            try:
                code, detail = _call_apply(module, payload, context)
            except Exception:
                code, detail = 1, "application interrompue sans détail sensible"
            record = _record_result(name, code, detail, payload, context)
            records.append(record)
            if code == 1:
                overall_failure = True
            elif code == 20:
                overall_partial = True

        if check_firmware:
            if dry_run:
                records.append(ModuleRecord("firmware_check", "SKIPPED", "vérification non exécutée en dry-run"))
            elif shutil.which("fwupdmgr") is None:
                records.append(ModuleRecord("firmware_check", "SKIPPED", "fwupdmgr absent"))
            else:
                result = context["run_command"](["fwupdmgr", "get-updates"], timeout=60)
                if result.returncode == 0:
                    records.append(ModuleRecord("firmware_check", "OK", "vérification informative terminée"))
                else:
                    records.append(ModuleRecord("firmware_check", "PARTIAL", "vérification informative indisponible"))
                    overall_partial = True

        _print_records(records, prefix="Simulation d’import; aucun changement ni rapport écrit." if dry_run else "Restauration terminée.")
        if not dry_run:
            unavailable = [
                package for package in context.get("dnf_unavailable", ())
                if isinstance(package, str) and re.fullmatch(r"[A-Za-z0-9_+][A-Za-z0-9_.+-]{0,199}", package)
                and _record_result("dnf", 20, package, {}, context).detail == package
            ]
            report = _report_text(records, source_release=source_release, target_release=target_release,
                                  unavailable=unavailable, gnome_rows=_gnome_report_rows(context))
            _atomic_write_report(Path(context["report_path"]), report)
        return 1 if overall_failure else (20 if overall_partial else 0)
    except SecurityAbort as exc:
        print(f"sava: import stopped safely: {exc}", file=sys.stderr)
        return 2
    except OrchestratorError as exc:
        print(f"sava: import stopped safely: {exc}", file=sys.stderr)
        return 1
    except (OSError, TypeError, ValueError, SanitizationError):
        print("sava: import stopped safely; manifest or configuration is invalid", file=sys.stderr)
        return 1


def _cli_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Export or restore portable Sava configuration.")
    subparsers = parser.add_subparsers(dest="operation", required=True)
    export_parser = subparsers.add_parser("export", help="collect and atomically publish sava-manifest.json")
    import_parser = subparsers.add_parser("import", help="validate and apply sava-manifest.json")
    for command in (export_parser, import_parser):
        command.add_argument("--dry-run", action="store_true", help="plan the operation without publishing or applying changes")
        command.add_argument("--only", action="append", metavar="MODULES", help="limit operation to comma-separated modules")
        command.add_argument("--skip", action="append", metavar="MODULES", help="skip comma-separated modules")
        command.add_argument("--manifest", type=Path, help="manifest path (export requires sava-manifest.json in this folder)")
        command.add_argument("--no-sudo", action="store_true", help="skip privileged operations; never prompts for sudo")
        command.add_argument("--no-gui", action="store_true", help="skip operations requiring a graphical session")
        command.add_argument("--non-interactive", action="store_true", default=True, help="disable all interactive prompts (default)")
        command.add_argument("--verbose", action="store_true", help="enable additional redacted diagnostics")
    import_parser.add_argument("--pull-models", action="store_true", help="allow explicit large model downloads")
    import_parser.add_argument("--check-firmware", action="store_true", help="run an informational firmware check after restore")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _cli_parser()
    arguments = parser.parse_args(argv)
    if arguments.operation == "export":
        return run_export(
            manifest_path=arguments.manifest,
            dry_run=arguments.dry_run,
            only=arguments.only,
            skip=arguments.skip,
            no_sudo=arguments.no_sudo,
            no_gui=arguments.no_gui,
            verbose=arguments.verbose,
        )
    return run_import(
        manifest_path=arguments.manifest,
        dry_run=arguments.dry_run,
        only=arguments.only,
        skip=arguments.skip,
        no_sudo=arguments.no_sudo,
        no_gui=arguments.no_gui,
        verbose=arguments.verbose,
        pull_models=arguments.pull_models,
        check_firmware=arguments.check_firmware,
    )


if __name__ == "__main__":
    raise SystemExit(main())
