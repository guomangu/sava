#!/usr/bin/env python3
"""Collect editor extension IDs and explicitly allowlisted text settings."""

from __future__ import annotations

import os
import json
import re
import shutil
import subprocess
from collections.abc import Mapping, Sequence
from pathlib import Path, PurePosixPath
from typing import Any

try:
    from scripts.lib.dotfiles_engine import DotfileEngineError, apply_files, collect_allowed_files
    from scripts.lib.sanitizer import SanitizationError, _sensitive_key, audit_value, canonical_json, sanitize_value
except ImportError:  # Running the module file directly.
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from scripts.lib.dotfiles_engine import DotfileEngineError, apply_files, collect_allowed_files  # type: ignore[no-redef]
    from scripts.lib.sanitizer import (  # type: ignore[no-redef]
        SanitizationError,
        _sensitive_key,
        audit_value,
        canonical_json,
        sanitize_value,
    )


_EDITOR_COMMANDS = {
    "code": "code",
    "codium": "codium",
    "cursor": "cursor",
    "windsurf": "windsurf",
    "antigravity": "antigravity",
}
_EXTENSION_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,255}$")
_SENSITIVE_JSON_KEY_RE = re.compile(
    r"(?:password|passwd|secret|token|credential|api[_-]?key|access[_-]?key|"
    r"refresh[_-]?token|authorization|cookie|private[_-]?key)",
    re.IGNORECASE,
)
_MAX_OUTPUT_BYTES = 2 * 1024 * 1024
_MAX_IDENTIFIERS = 10000
_SKIP_REASONS = (
    "content_audit",
    "unreadable_or_oversized",
    "symlink_or_nonfile",
    "binary",
    "denylisted",
    "empty_after_policy",
)


def _settings(context: Mapping[str, Any]) -> Mapping[str, Any]:
    sync = context.get("sync", {})
    modules = sync.get("modules", {}) if isinstance(sync, Mapping) else {}
    result = modules.get("ide_and_editors", {}) if isinstance(modules, Mapping) else {}
    return result if isinstance(result, Mapping) else {}


def _command_names(context: Mapping[str, Any]) -> tuple[str, ...]:
    raw = _settings(context).get("editor_cli_names", tuple(_EDITOR_COMMANDS))
    if not isinstance(raw, Sequence) or isinstance(raw, (str, bytes, bytearray)):
        return tuple(_EDITOR_COMMANDS)
    names = tuple(name for name in raw if isinstance(name, str) and name in _EDITOR_COMMANDS)
    return tuple(dict.fromkeys(names))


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


def _extension_id(line: str) -> str | None:
    value = line.strip()
    if "@" in value:
        # Some editor CLIs append versions. Versions are intentionally omitted.
        value = value.rsplit("@", 1)[0]
    if len(value) > 256 or not _EXTENSION_ID_RE.fullmatch(value):
        return None
    return value


def _parse_extension_list(output: str) -> tuple[list[str], bool]:
    identifiers: set[str] = set()
    malformed = False
    lines = output.splitlines()
    if len(lines) > _MAX_IDENTIFIERS:
        return [], True
    for line in lines:
        if not line.strip():
            continue
        identifier = _extension_id(line)
        if identifier is None:
            malformed = True
            continue
        identifiers.add(identifier)
    return sorted(identifiers, key=str.casefold), malformed


def _allowed_settings(context: Mapping[str, Any]) -> tuple[list[str], bool]:
    raw = _settings(context).get("editor_settings_allow", [])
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
        if path.suffix.casefold() not in {".json", ".lua", ".toml", ".vim"} and item != ".vimrc":
            invalid = True
            continue
        if item not in allowed:
            allowed.append(item)
    return sorted(allowed), invalid


def _identities(context: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "source_username": context.get("source_username") if isinstance(context.get("source_username"), str) else None,
        "source_hostname": context.get("source_hostname") if isinstance(context.get("source_hostname"), str) else None,
    }


def _skip_reason_counts(
    skipped: Sequence[tuple[str, str]],
    *,
    json_value_rejected: int = 0,
) -> dict[str, int]:
    counts: dict[str, int] = {}
    for _path, reason in skipped:
        safe_reason = reason if reason in _SKIP_REASONS else "other_rejected"
        counts[safe_reason] = counts.get(safe_reason, 0) + 1
    if json_value_rejected:
        counts["json_value_rejected"] = json_value_rejected
    return counts


def _skip_reason_summary(counts: Mapping[str, int]) -> str:
    order = (*_SKIP_REASONS, "json_value_rejected", "other_rejected")
    return ", ".join(f"{reason}={counts[reason]}" for reason in order if counts.get(reason, 0))


def _sanitize_json_entries(
    entries: Sequence[Mapping[str, Any]],
    context: Mapping[str, Any],
    *,
    collecting: bool,
) -> tuple[list[dict[str, Any]], int]:
    """Remove unsafe JSON subtrees and audit every retained document."""

    safe_entries: list[dict[str, Any]] = []
    rejected = 0
    dropped = object()
    home = context.get("home") if collecting else None
    fedora_version = context.get("source_fedora_version") if collecting else None
    identities = _identities(context) if collecting else {}
    rules = context.get("rules")

    def audit_args() -> dict[str, Any]:
        return {"rules": rules, **identities}

    def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = value
        return result

    def sanitize_node(value: Any) -> tuple[Any, int]:
        removed = 0
        if isinstance(value, dict):
            cleaned_object: dict[str, Any] = {}
            blocked_keys: set[str] = set()
            for raw_key, child in value.items():
                if not isinstance(raw_key, str):
                    removed += 1
                    continue
                if _SENSITIVE_JSON_KEY_RE.search(raw_key) or _sensitive_key(raw_key, rules if isinstance(rules, dict) else {}):
                    removed += 1
                    continue
                try:
                    key = sanitize_value(
                        raw_key,
                        home=home,
                        fedora_version=fedora_version,
                        rules=rules,
                        **identities,
                    )
                    if not isinstance(key, str) or audit_value(key, **audit_args()):
                        removed += 1
                        continue
                except (SanitizationError, TypeError, ValueError):
                    removed += 1
                    continue

                clean_child, child_removed = sanitize_node(child)
                removed += child_removed
                if clean_child is dropped:
                    continue
                try:
                    if audit_value({key: clean_child}, **audit_args()):
                        removed += 1
                        continue
                except (SanitizationError, TypeError, ValueError):
                    removed += 1
                    continue
                if key in blocked_keys:
                    removed += 1
                    continue
                if key in cleaned_object:
                    del cleaned_object[key]
                    blocked_keys.add(key)
                    removed += 2
                    continue
                cleaned_object[key] = clean_child
            if value and not cleaned_object and removed:
                return dropped, removed
            return cleaned_object, removed

        if isinstance(value, list):
            cleaned_list: list[Any] = []
            for child in value:
                clean_child, child_removed = sanitize_node(child)
                removed += child_removed
                if clean_child is not dropped:
                    cleaned_list.append(clean_child)
            if value and not cleaned_list and removed:
                return dropped, removed
            return cleaned_list, removed

        try:
            cleaned_value = sanitize_value(
                value,
                home=home,
                fedora_version=fedora_version,
                rules=rules,
                **identities,
            )
            if audit_value(cleaned_value, **audit_args()):
                return dropped, 1
            return cleaned_value, 0
        except (SanitizationError, TypeError, ValueError):
            return dropped, 1

    for entry in entries:
        if not isinstance(entry, Mapping) or not isinstance(entry.get("path"), str) or not isinstance(entry.get("content"), str):
            rejected += 1
            continue
        if PurePosixPath(entry["path"]).suffix.casefold() != ".json":
            safe_entries.append(dict(entry))
            continue
        try:
            document = json.loads(entry["content"], object_pairs_hook=unique_object)
            clean, removed = sanitize_node(document)
            rejected += removed
            if clean is dropped:
                continue
            # Re-audit the complete retained document before canonicalization.
            # Findings are used only as a boolean and are never logged.
            findings = audit_value(clean, **audit_args())
            if findings:
                rejected += len(findings)
                continue
            cleaned_entry = dict(entry)
            cleaned_entry["content"] = canonical_json(clean)
            safe_entries.append(cleaned_entry)
        except (json.JSONDecodeError, RecursionError, SanitizationError, TypeError, ValueError):
            rejected += 1
    return safe_entries, rejected


def collect(context: Mapping[str, Any]) -> tuple[dict[str, Any], int, str]:
    """Collect only CLI extension IDs and exact configured text files."""

    payload: dict[str, Any] = {"extensions": {}, "settings": []}
    partial = False
    attempted = 0
    for editor in _command_names(context):
        if not _available(context, editor):
            continue
        attempted += 1
        try:
            code, stdout = _result(_runner(context, [editor, "--list-extensions", "--show-versions"]))
            # A few compatible CLIs do not implement --show-versions.
            if code != 0:
                code, stdout = _result(_runner(context, [editor, "--list-extensions"]))
            if code != 0:
                partial = True
                continue
            identifiers, malformed = _parse_extension_list(stdout)
            payload["extensions"][editor] = identifiers
            partial = partial or malformed
        except (OSError, RuntimeError, subprocess.SubprocessError, TypeError, ValueError):
            partial = True

    settings_paths, invalid_config = _allowed_settings(context)
    partial = partial or invalid_config
    skipped: list[tuple[str, str]] = []
    rejected_json = 0
    home = context.get("home")
    if isinstance(home, (str, os.PathLike)) and os.fspath(home) and settings_paths:
        deferred_json = [
            path for path in settings_paths if PurePosixPath(path).suffix.casefold() == ".json"
        ]
        try:
            raw_settings = collect_allowed_files(
                home,
                allowlist=settings_paths,
                defer_json_audit=deferred_json,
                on_skip=lambda path, reason: skipped.append((path, reason)),
                sync_path=context.get("sync_path"),
                rules_path=context.get("rules_path"),
                **_identities(context),
            )
            safe_settings, rejected_json = _sanitize_json_entries(raw_settings, context, collecting=True)
            payload["settings"] = safe_settings
            partial = partial or bool(rejected_json)
        except (DotfileEngineError, OSError, TypeError, ValueError):
            partial = True
    elif settings_paths and home is None:
        partial = True

    # A successfully normalized file with no portable setting is an expected
    # omission. Other skip reasons, including content_audit for an absolute
    # path outside the source home, are genuine partial collection.
    nonportable = sum(reason == "empty_after_policy" for _path, reason in skipped)
    rejected_settings = len(skipped) - nonportable
    partial = partial or bool(rejected_settings)
    reason_counts = _skip_reason_counts(skipped, json_value_rejected=rejected_json)
    reason_summary = _skip_reason_summary(reason_counts)
    if partial:
        detail = f"{len(payload['extensions'])} CLI éditeur(s) et {len(payload['settings'])} réglage(s) texte traité(s); collecte partielle."
        if reason_summary:
            detail += f" Raisons: {reason_summary}. Contenus refusés non journalisés."
        else:
            detail += " Une étape n’a pas abouti; aucune sortie brute ou valeur n’est journalisée."
        return payload, 20, detail
    if not attempted and not payload["settings"] and not rejected_settings and not invalid_config:
        detail = "Aucun éditeur compatible ni réglage autorisé disponible."
        if reason_summary:
            detail += f" Omissions: {reason_summary}."
        return payload, 10, detail
    detail = f"{len(payload['extensions'])} CLI éditeur(s) et {len(payload['settings'])} réglage(s) texte collecté(s)."
    if nonportable:
        detail += f" Omissions: {reason_summary}."
    return payload, 0, detail


def _validate_extensions(value: Any) -> tuple[dict[str, list[str]], bool]:
    if not isinstance(value, Mapping):
        return {}, True
    normalized: dict[str, list[str]] = {}
    invalid = False
    for editor, raw_ids in value.items():
        if not isinstance(editor, str) or editor not in _EDITOR_COMMANDS or not isinstance(raw_ids, list):
            invalid = True
            continue
        identifiers: set[str] = set()
        for raw in raw_ids:
            identifier = _extension_id(raw) if isinstance(raw, str) else None
            if identifier is None or identifier != raw:
                invalid = True
                continue
            identifiers.add(identifier)
        normalized[editor] = sorted(identifiers, key=str.casefold)
    return normalized, invalid


def apply(payload: Mapping[str, Any], context: Mapping[str, Any]) -> tuple[int, str]:
    """Restore allowlisted settings and missing extension IDs idempotently."""

    if not isinstance(payload, Mapping):
        return 1, "Manifeste éditeur invalide."
    extensions, invalid = _validate_extensions(payload.get("extensions", {}))
    settings = payload.get("settings", [])
    if not isinstance(settings, list):
        return 1, "Liste de réglages éditeur invalide."
    settings, rejected_json = _sanitize_json_entries(settings, context, collecting=False)
    allowed, invalid_allow = _allowed_settings(context)
    if invalid or invalid_allow:
        return 1, "Le manifeste éditeur contient une valeur hors politique."

    overall_partial = bool(rejected_json)
    operations = 0
    dry_run = bool(context.get("dry_run", False))
    if settings:
        if not allowed:
            return 1, "Aucun chemin texte éditeur n’est autorisé."
        home = context.get("home")
        if not isinstance(home, (str, os.PathLike)) or not os.fspath(home):
            overall_partial = True
        else:
            try:
                results = apply_files(
                    settings,
                    home,
                    dry_run=dry_run,
                    allowlist=allowed,
                    backup_root=context.get("backup_root"),
                    sync_path=context.get("sync_path"),
                    rules_path=context.get("rules_path"),
                    fedora_version=context.get("target_fedora_version"),
                )
                operations += len(results)
                overall_partial = overall_partial or any(item.get("status") == "FAILED" for item in results)
            except (DotfileEngineError, OSError, TypeError, ValueError):
                return 1, "Les réglages éditeur ont échoué aux contrôles de sécurité."

    for editor, identifiers in extensions.items():
        if not identifiers:
            continue
        if not _available(context, editor):
            overall_partial = True
            continue
        try:
            code, stdout = _result(_runner(context, [editor, "--list-extensions", "--show-versions"]))
            if code != 0:
                code, stdout = _result(_runner(context, [editor, "--list-extensions"]))
            if code != 0:
                overall_partial = True
                continue
            installed, malformed = _parse_extension_list(stdout)
            overall_partial = overall_partial or malformed
            missing = sorted(set(identifiers) - set(installed), key=str.casefold)
        except (OSError, RuntimeError, subprocess.SubprocessError, TypeError, ValueError):
            overall_partial = True
            continue
        if not missing:
            continue
        operations += len(missing)
        if dry_run:
            continue
        for identifier in missing:
            try:
                result = _runner(context, [editor, "--install-extension", identifier])
                install_code = getattr(result, "returncode", 1)
            except (OSError, RuntimeError, subprocess.SubprocessError):
                install_code = 1
            if isinstance(install_code, bool) or not isinstance(install_code, int) or install_code != 0:
                overall_partial = True

    if overall_partial:
        return 20, f"{operations} réglage(s) ou extension(s) traité(s); restauration partielle."
    if dry_run:
        return 0, f"Simulation : {operations} réglage(s) ou extension(s) planifié(s), aucune écriture effectuée."
    if not operations:
        return 10, "Aucun réglage ou extension à restaurer."
    return 0, f"{operations} réglage(s) ou extension(s) appliqué(s) ou déjà présents."


if __name__ == "__main__":
    raise SystemExit("Ce module est lancé par l’orchestrateur Sava.")
