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
import json
import os
import platform
import pwd
import re
import shutil
import socket
import stat
import sys
import tempfile
import tomllib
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
    from scripts.lib.runtime import make_command_runner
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
    from runtime import make_command_runner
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
MAX_MANIFEST_BYTES = 16 * 1024 * 1024
MAX_REPORT_BYTES = 1024 * 1024
_REPO_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")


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
        with path.open("rb") as stream:
            data = tomllib.load(stream)
    except (OSError, tomllib.TOMLDecodeError) as exc:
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


def verified_install_repository_ids(
    project_root: str | os.PathLike[str] | None = None,
    module_registry: Mapping[str, ModuleType] | None = None,
) -> list[str]:
    """Return only DNF repository IDs approved by the Fedora module gate.

    This read-only preflight exists for ``install.sh``. It never falls back to
    parsing repository files itself, and an unavailable module, malformed
    result, or empty policy result fails closed as an empty list.
    """

    root = Path(project_root).resolve() if project_root is not None else PROJECT_ROOT
    try:
        sync, rules = _load_configuration(root)
        module = (
            module_registry["dnf"]
            if module_registry is not None and "dnf" in module_registry
            else _load_module("dnf", root)
        )
        validator = getattr(module, "verified_fedora_repository_ids", None)
        if not callable(validator):
            return []
        # This context points HOME at the portable project and exposes only
        # read-only, non-privileged DNF inspection to the validator.
        context = _make_context(
            project_root=root,
            home=root,
            dry_run=True,
            no_sudo=True,
            no_gui=True,
            verbose=False,
            source_username=None,
            source_hostname=None,
            source_fedora_version=None,
            target_fedora_version=None,
            arch=None,
            sync=sync,
            rules=rules,
        )
        raw_ids = validator(context)
        if not isinstance(raw_ids, (list, tuple)) or not raw_ids:
            return []
        result: list[str] = []
        for repo_id in raw_ids:
            if not isinstance(repo_id, str) or not _REPO_ID_RE.fullmatch(repo_id):
                return []
            if repo_id not in result:
                result.append(repo_id)
        return sorted(result)
    except Exception:
        # A failed trust check is an expected skip condition, never a reason
        # to run a package transaction with default-enabled repositories.
        return []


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
        cleaned = re.sub(r"[^A-Za-zÀ-ÿ0-9 _.,:;()/+-]", "", cleaned)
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
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    descriptor: int | None = None
    try:
        descriptor = os.open(path, flags)
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > max_bytes:
            raise OrchestratorError("manifest is not a regular file or exceeds the size limit")
        chunks: list[bytes] = []
        total = 0
        while True:
            block = os.read(descriptor, min(65536, max_bytes + 1 - total))
            if not block:
                break
            chunks.append(block)
            total += len(block)
            if total > max_bytes:
                raise OrchestratorError("manifest exceeds the configured size limit")
        return b"".join(chunks)
    except OrchestratorError:
        raise
    except OSError as exc:
        raise OrchestratorError("manifest could not be read safely") from exc
    finally:
        if descriptor is not None:
            os.close(descriptor)


def _json_no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise OrchestratorError("manifest contains duplicate JSON keys")
        result[key] = value
    return result


def _parse_manifest(data: bytes) -> dict[str, Any]:
    try:
        text = data.decode("utf-8", errors="strict")
        value = json.loads(
            text,
            object_pairs_hook=_json_no_duplicates,
            parse_constant=lambda _value: (_ for _ in ()).throw(OrchestratorError("manifest contains a non-finite value")),
        )
    except OrchestratorError:
        raise
    except (UnicodeError, json.JSONDecodeError, TypeError, ValueError) as exc:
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
    findings = audit_manifest(manifest, rules=rules, sync_rules=sync)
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
        max_bytes = sync.get("runtime", {}).get("max_manifest_bytes", MAX_MANIFEST_BYTES)
        if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 1:
            max_bytes = MAX_MANIFEST_BYTES
        data = _read_regular_file(path, max_bytes=max_bytes)
        manifest = _parse_manifest(data)
        order = _validate_manifest(manifest, sync, rules)
        return manifest, order
    except OrchestratorError:
        raise


def _atomic_publish_manifest(
    manifest: dict[str, Any],
    target: Path,
    *,
    sync: dict[str, Any],
    rules: dict[str, Any],
    source_username: str | None,
    source_hostname: str | None,
) -> None:
    parent = target.parent
    if not parent.is_dir():
        raise OrchestratorError("portable project directory is unavailable")
    try:
        metadata = target.lstat()
        if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
            raise OrchestratorError("manifest destination is not a regular file")
    except FileNotFoundError:
        pass
    try:
        canonical = canonical_json(manifest)
    except SanitizationError as exc:
        raise OrchestratorError("manifest could not be serialized safely") from exc
    findings = audit_manifest(
        manifest,
        rules=rules,
        sync_rules=sync,
        source_username=source_username,
        source_hostname=source_hostname,
    )
    if findings:
        raise SecurityAbort("manifest security audit failed; no data was published")

    staging_dir: Path | None = None
    try:
        staging_dir = Path(tempfile.mkdtemp(prefix=".sava-stage-", dir=parent))
        os.chmod(staging_dir, 0o700)
        stage_file = staging_dir / "sava-manifest.json"
        descriptor = os.open(stage_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0), 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(canonical)
            stream.flush()
            os.fsync(stream.fileno())

        staged = _parse_manifest(_read_regular_file(stage_file, max_bytes=MAX_MANIFEST_BYTES))
        _validate_manifest(staged, sync, rules)
        staged_findings = audit_manifest(
            staged,
            rules=rules,
            sync_rules=sync,
            source_username=source_username,
            source_hostname=source_hostname,
        )
        if staged_findings or canonical_json(staged) != canonical:
            raise SecurityAbort("staged manifest failed its security audit")
        os.replace(stage_file, target)
        try:
            directory_fd = os.open(parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        except OSError:
            # The replacement is already atomic. Directory fsync is best effort
            # on filesystems that do not support it.
            pass
    except OrchestratorError:
        raise
    except (OSError, SanitizationError, UnicodeError) as exc:
        raise OrchestratorError("manifest could not be staged or published safely") from exc
    finally:
        if staging_dir is not None:
            shutil.rmtree(staging_dir, ignore_errors=True)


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
                sync=sync,
                rules=rules,
                source_username=username,
                source_hostname=hostname,
            )
        _print_records(records, prefix="Export simulé; aucun fichier publié." if dry_run else "Export terminé.")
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


def _report_text(records: Sequence[ModuleRecord], *, source_release: str, target_release: str | None) -> str:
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
    lines.extend(
        [
            "",
            "Les identifiants, secrets et données privées ne sont pas inclus dans ce rapport.",
            "",
        ]
    )
    return "\n".join(lines)


def _atomic_write_report(path: Path, text: str) -> None:
    parent = path.parent
    parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.exists() or path.is_symlink():
        metadata = path.lstat()
        if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
            raise OrchestratorError("restore report destination is not a regular file")
    descriptor: int | None = None
    temporary: Path | None = None
    try:
        descriptor, name = tempfile.mkstemp(prefix=".sava-report-", dir=parent)
        temporary = Path(name)
        os.fchmod(descriptor, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8", newline="\n") as stream:
            descriptor = None
            stream.write(text[:MAX_REPORT_BYTES])
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        temporary = None
    finally:
        if descriptor is not None:
            os.close(descriptor)
        if temporary is not None:
            try:
                temporary.unlink()
            except FileNotFoundError:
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
            report = _report_text(records, source_release=source_release, target_release=target_release)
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
    subparsers.add_parser("trusted-install-repositories", help="read-only fail-closed DNF5 preflight for install.sh")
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
    if arguments.operation == "trusted-install-repositories":
        repositories = verified_install_repository_ids()
        if not repositories:
            print("sava: trusted Fedora repositories unavailable; prerequisite package install skipped", file=sys.stderr)
            return 77
        print(",".join(repositories))
        return 0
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
