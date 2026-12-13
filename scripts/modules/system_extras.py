#!/usr/bin/env python3
"""Collect portable user unit names, allowlisted unit text, and font names."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from collections.abc import Mapping, Sequence
from pathlib import Path, PurePosixPath
from typing import Any

try:
    from scripts.lib.dotfiles_engine import DotfileEngineError, apply_files, collect_allowed_files
    from scripts.lib.sanitizer import audit_value, sanitize_value
except ImportError:  # Running the module file directly.
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from scripts.lib.dotfiles_engine import DotfileEngineError, apply_files, collect_allowed_files  # type: ignore[no-redef]
    from scripts.lib.sanitizer import audit_value, sanitize_value  # type: ignore[no-redef]


_UNIT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.@:-]{0,255}\.(?:service|socket|timer)$")
_UNIT_LIST_SUMMARY_RE = re.compile(r"^(?P<count>[0-9]+) unit files? listed\.?$")
_FONT_NAME_RE = re.compile(r"^[^\x00-\x1f\x7f]{1,128}$")
_MAX_OUTPUT_BYTES = 2 * 1024 * 1024
_MAX_ITEMS = 10000


def _settings(context: Mapping[str, Any]) -> Mapping[str, Any]:
    sync = context.get("sync", {})
    modules = sync.get("modules", {}) if isinstance(sync, Mapping) else {}
    result = modules.get("system_extras", {}) if isinstance(modules, Mapping) else {}
    return result if isinstance(result, Mapping) else {}


def _available(context: Mapping[str, Any], name: str) -> bool:
    override = context.get("available_tools")
    if isinstance(override, Mapping):
        return override.get(name) is True
    if isinstance(override, Sequence) and not isinstance(override, (str, bytes, bytearray)):
        return name in override
    return shutil.which(name) is not None


def _runner(context: Mapping[str, Any], argv: Sequence[str]) -> Any:
    runner = context.get("run_command")
    if not callable(runner):
        raise RuntimeError("command runner unavailable")
    return runner(list(argv), privileged=False, timeout=60)


def _result(result: Any) -> tuple[int, str]:
    code = getattr(result, "returncode", 1)
    stdout = getattr(result, "stdout", "")
    if isinstance(stdout, bytes):
        stdout = stdout.decode("utf-8", errors="replace")
    if isinstance(code, bool) or not isinstance(code, int) or not isinstance(stdout, str):
        raise ValueError("command result invalid")
    if len(stdout.encode("utf-8", errors="replace")) > _MAX_OUTPUT_BYTES:
        raise ValueError("command output too large")
    return code, stdout


def _identities(context: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "source_username": context.get("source_username") if isinstance(context.get("source_username"), str) else None,
        "source_hostname": context.get("source_hostname") if isinstance(context.get("source_hostname"), str) else None,
    }


def _allowed_paths(context: Mapping[str, Any], key: str, suffixes: set[str]) -> tuple[list[str], bool]:
    raw = _settings(context).get(key, [])
    if not isinstance(raw, Sequence) or isinstance(raw, (str, bytes, bytearray)):
        return [], True
    sync = context.get("sync", {})
    dotfiles = sync.get("dotfiles", {}) if isinstance(sync, Mapping) else {}
    global_allow = dotfiles.get("allow", []) if isinstance(dotfiles, Mapping) else []
    global_set = {item for item in global_allow if isinstance(item, str)} if isinstance(global_allow, list) else set()
    allowed: list[str] = []
    invalid = False
    for item in raw:
        if not isinstance(item, str) or item not in global_set or item.startswith(("/", "~")):
            invalid = True
            continue
        path = PurePosixPath(item)
        if path.as_posix() != item or any(part in {"", ".", ".."} for part in path.parts):
            invalid = True
            continue
        if len(path.parts) != 4 or path.parts[:3] != (".config", "systemd", "user"):
            invalid = True
            continue
        if path.suffix.casefold() not in suffixes:
            invalid = True
            continue
        allowed.append(item)
    return sorted(set(allowed)), invalid


def _unit_names(output: str, context: Mapping[str, Any]) -> tuple[list[str], bool]:
    names: set[str] = set()
    malformed = False
    summary_count: int | None = None
    for line in output.splitlines():
        line = line.strip()
        if not line:
            continue
        summary = _UNIT_LIST_SUMMARY_RE.fullmatch(line)
        if summary:
            count = int(summary.group("count"))
            if summary_count is not None and summary_count != count:
                malformed = True
            summary_count = count
            continue
        fields = line.split()
        if len(fields) < 2 or fields[1].casefold() != "enabled":
            malformed = True
            continue
        name = fields[0]
        if not _UNIT_NAME_RE.fullmatch(name) or "/" in name or ".." in name:
            malformed = True
            continue
        cleaned = sanitize_value(
            name,
            home=context.get("home"),
            rules=context.get("rules"),
            source_username=context.get("source_username"),
            source_hostname=context.get("source_hostname"),
        )
        if not isinstance(cleaned, str) or not _UNIT_NAME_RE.fullmatch(cleaned) or audit_value(
            cleaned,
            rules=context.get("rules"),
            source_username=context.get("source_username"),
            source_hostname=context.get("source_hostname"),
        ):
            malformed = True
            continue
        names.add(cleaned)
        if len(names) > _MAX_ITEMS:
            return [], True
    if summary_count is not None and summary_count != len(names):
        malformed = True
    return sorted(names, key=str.casefold), malformed


def _font_names(output: str, context: Mapping[str, Any]) -> tuple[list[str], bool]:
    names: set[str] = set()
    malformed = False
    for line in output.splitlines():
        # fc-list's family-only format may return comma-separated localized aliases.
        for raw in line.split(","):
            name = raw.strip()
            if not name or not _FONT_NAME_RE.fullmatch(name):
                malformed = True
                continue
            cleaned = sanitize_value(
                name,
                home=context.get("home"),
                rules=context.get("rules"),
                source_username=context.get("source_username"),
                source_hostname=context.get("source_hostname"),
            )
            if not isinstance(cleaned, str) or not _FONT_NAME_RE.fullmatch(cleaned) or audit_value(
                cleaned,
                rules=context.get("rules"),
                source_username=context.get("source_username"),
                source_hostname=context.get("source_hostname"),
            ):
                malformed = True
                continue
            names.add(cleaned)
            if len(names) > _MAX_ITEMS:
                return [], True
    return sorted(names, key=str.casefold), malformed


def collect(context: Mapping[str, Any]) -> tuple[dict[str, Any], int, str]:
    """Use bounded CLI output and exact paths; never walk a home directory."""

    payload: dict[str, Any] = {"enabled_user_units": [], "user_unit_files": [], "font_names": []}
    partial = False
    attempted = 0

    if _settings(context).get("collect_user_service_names", True) and _available(context, "systemctl"):
        attempted += 1
        try:
            code, stdout = _result(
                _runner(context, ["systemctl", "--user", "list-unit-files", "--state=enabled", "--no-legend", "--no-pager"])
            )
            if code == 0:
                payload["enabled_user_units"], malformed = _unit_names(stdout, context)
                partial = partial or malformed
            else:
                partial = True
        except (OSError, RuntimeError, subprocess.SubprocessError, TypeError, ValueError):
            partial = True

    if _settings(context).get("collect_font_names", True) and _available(context, "fc-list"):
        attempted += 1
        try:
            code, stdout = _result(_runner(context, ["fc-list", "--format=%{family}\\n"]))
            if code == 0:
                payload["font_names"], malformed = _font_names(stdout, context)
                partial = partial or malformed
            else:
                partial = True
        except (OSError, RuntimeError, subprocess.SubprocessError, TypeError, ValueError):
            partial = True

    paths, invalid_config = _allowed_paths(context, "user_unit_file_allow", {".service", ".socket", ".timer"})
    partial = partial or invalid_config
    home = context.get("home")
    if paths and isinstance(home, (str, os.PathLike)) and os.fspath(home):
        skipped: list[tuple[str, str]] = []
        try:
            payload["user_unit_files"] = collect_allowed_files(
                home,
                allowlist=paths,
                on_skip=lambda path, reason: skipped.append((path, reason)),
                sync_path=context.get("sync_path"),
                rules_path=context.get("rules_path"),
                **_identities(context),
            )
            partial = partial or bool(skipped)
        except (DotfileEngineError, OSError, TypeError, ValueError):
            partial = True
    elif paths:
        partial = True

    has_values = any(payload[key] for key in payload)
    if not attempted and not has_values:
        return payload, 10, "Aucun outil système compatible ni fichier autorisé disponible."
    if partial:
        return payload, 20, "Collecte des unités, réglages système ou noms de polices partielle."
    return payload, 0, (
        f"{len(payload['enabled_user_units'])} unité(s) user, "
        f"{len(payload['user_unit_files'])} fichier(s) texte et "
        f"{len(payload['font_names'])} nom(s) de police collecté(s)."
    )


def _validate_units(raw: Any) -> tuple[list[str], bool]:
    if not isinstance(raw, list):
        return [], True
    names: set[str] = set()
    invalid = False
    for name in raw:
        if not isinstance(name, str) or not _UNIT_NAME_RE.fullmatch(name) or "/" in name or ".." in name:
            invalid = True
            continue
        names.add(name)
    return sorted(names, key=str.casefold), invalid


def apply(payload: Mapping[str, Any], context: Mapping[str, Any]) -> tuple[int, str]:
    """Restore configured user text and enable declared units without starting them."""

    if not isinstance(payload, Mapping):
        return 1, "Manifeste système invalide."
    units, invalid = _validate_units(payload.get("enabled_user_units", []))
    files = payload.get("user_unit_files", [])
    if not isinstance(files, list):
        return 1, "Liste d’unités user invalide."
    paths, invalid_paths = _allowed_paths(context, "user_unit_file_allow", {".service", ".socket", ".timer"})
    if invalid or invalid_paths:
        return 1, "Le manifeste système contient une valeur hors politique."

    dry_run = bool(context.get("dry_run", False))
    partial = False
    operations = 0
    if files:
        if not paths:
            return 1, "Aucun chemin de service user n’est autorisé."
        home = context.get("home")
        if not isinstance(home, (str, os.PathLike)) or not os.fspath(home):
            partial = True
        else:
            try:
                results = apply_files(
                    files,
                    home,
                    dry_run=dry_run,
                    allowlist=paths,
                    backup_root=context.get("backup_root"),
                    sync_path=context.get("sync_path"),
                    rules_path=context.get("rules_path"),
                    fedora_version=context.get("target_fedora_version"),
                )
                operations += len(results)
                partial = partial or any(item.get("status") == "FAILED" for item in results)
            except (DotfileEngineError, OSError, TypeError, ValueError):
                return 1, "Les fichiers système ont échoué aux contrôles de sécurité."

    if units:
        if not _available(context, "systemctl"):
            partial = True
        else:
            can_enable = False
            installed: list[str] = []
            try:
                code, stdout = _result(
                    _runner(context, ["systemctl", "--user", "list-unit-files", "--state=enabled", "--no-legend", "--no-pager"])
                )
                if code == 0:
                    installed, malformed = _unit_names(stdout, context)
                    can_enable = not malformed
                    partial = partial or malformed
                else:
                    partial = True
            except (OSError, RuntimeError, subprocess.SubprocessError, TypeError, ValueError):
                partial = True
            missing = sorted(set(units) - set(installed), key=str.casefold) if can_enable else []
            operations += len(missing)
            if can_enable and not dry_run:
                for unit in missing:
                    try:
                        result = _runner(context, ["systemctl", "--user", "enable", "--no-ask-password", "--no-reload", unit])
                        code = getattr(result, "returncode", 1)
                    except (OSError, RuntimeError, subprocess.SubprocessError):
                        code = 1
                    if isinstance(code, bool) or not isinstance(code, int) or code != 0:
                        partial = True

    if partial:
        return 20, f"{operations} fichier(s) ou unité(s) traité(s); restauration partielle."
    if dry_run:
        return 0, f"Simulation : {operations} fichier(s) ou unité(s) planifié(s), aucun changement effectué."
    if not operations:
        return 10, "Aucun fichier ou service user à restaurer; les noms de polices restent informatifs."
    return 0, f"{operations} fichier(s) ou unité(s) appliqué(s) ou déjà activé(s)."


if __name__ == "__main__":
    raise SystemExit("Ce module est lancé par l’orchestrateur Sava.")
