#!/usr/bin/env python3
"""Collect and restore allowlisted, portable shell and dotfile settings."""

from __future__ import annotations

import os
import re
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from scripts.lib.policy_config import PolicyConfigError, load_sync_config

try:
    from scripts.lib.dotfiles_engine import (
        DotfileEngineError,
        apply_files,
        collect_allowed_files,
    )
except ImportError:  # Running the module file directly.
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from scripts.lib.dotfiles_engine import (  # type: ignore[no-redef]
        DotfileEngineError,
        apply_files,
        collect_allowed_files,
    )


_SHELL_NAME_RE = re.compile(r"^[a-zA-Z0-9_.+-]{1,64}$")
_SKIP_REASONS = (
    "content_audit",
    "unreadable_or_oversized",
    "symlink_or_nonfile",
    "binary",
    "denylisted",
    "empty_after_policy",
)


def _skip_reason_counts(skipped: Sequence[tuple[str, str]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for _path, reason in skipped:
        safe_reason = reason if reason in _SKIP_REASONS else "other_rejected"
        counts[safe_reason] = counts.get(safe_reason, 0) + 1
    return counts


def _skip_reason_summary(counts: Mapping[str, int]) -> str:
    order = (*_SKIP_REASONS, "other_rejected")
    return ", ".join(f"{reason}={counts[reason]}" for reason in order if counts.get(reason, 0))


def _home(context: Mapping[str, Any]) -> str | os.PathLike[str] | None:
    """Use only the explicit home provided by the caller; never infer HOME."""

    value = context.get("home")
    return value if isinstance(value, (str, os.PathLike)) and os.fspath(value) else None


def _module_settings(context: Mapping[str, Any]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key in ("sync_path", "rules_path"):
        value = context.get(key)
        if isinstance(value, (str, os.PathLike)):
            result[key] = value
    return result


def _sync_configuration(context: Mapping[str, Any]) -> Mapping[str, Any]:
    supplied = context.get("sync")
    if isinstance(supplied, Mapping):
        return supplied
    configured_path = context.get("sync_path")
    path = (
        Path(configured_path)
        if isinstance(configured_path, (str, os.PathLike))
        else Path(__file__).resolve().parents[2] / "config" / "sync.toml"
    )
    try:
        return load_sync_config(path)
    except PolicyConfigError:
        return {}


def _generic_dotfile_allowlist(context: Mapping[str, Any]) -> list[str]:
    """Exclude IDE-owned files only by exact intersection with dotfile allow."""

    sync = _sync_configuration(context)
    if not sync:
        raise DotfileEngineError("Sava dotfiles policy is unavailable")
    dotfiles = sync.get("dotfiles", {})
    if not isinstance(dotfiles, Mapping):
        raise DotfileEngineError("Sava dotfiles allowlist is invalid")
    global_allow = dotfiles.get("allow", [])
    if not isinstance(global_allow, list):
        raise DotfileEngineError("Sava dotfiles allowlist is invalid")
    if any(not isinstance(path, str) for path in global_allow):
        raise DotfileEngineError("Sava dotfiles allowlist is invalid")
    exact_allow = list(global_allow)
    modules = sync.get("modules", {})
    if not isinstance(modules, Mapping):
        raise DotfileEngineError("Sava module policy is invalid")
    ide = modules.get("ide_and_editors", {}) if isinstance(modules, Mapping) else {}
    if not isinstance(ide, Mapping):
        raise DotfileEngineError("Sava IDE allowlist is invalid")
    settings = ide.get("editor_settings_allow", []) if isinstance(ide, Mapping) else []
    if not isinstance(settings, list) or any(not isinstance(path, str) for path in settings):
        raise DotfileEngineError("Sava IDE allowlist is invalid")
    ide_allow = set(settings)
    excluded = set(exact_allow) & ide_allow
    return [path for path in exact_allow if path not in excluded]


def _shell_name(context: Mapping[str, Any]) -> str | None:
    raw = context.get("shell")
    if not isinstance(raw, str) or not raw:
        return None
    name = Path(raw).name
    return _valid_shell_name(name)


def _valid_shell_name(value: Any) -> str | None:
    if not isinstance(value, str) or not _SHELL_NAME_RE.fullmatch(value):
        return None
    return value


def collect(context: Mapping[str, Any]) -> tuple[dict[str, Any], int, str]:
    """Return sanitized dotfile entries and a neutral shell name.

    The HOME value and source identities must be explicitly injected by the
    orchestrator. No directory walk or fallback to the process HOME occurs.
    """

    home = _home(context)
    if home is None:
        return {"shell": None, "dotfiles": []}, 10, "Home source indisponible."

    skipped: list[tuple[str, str]] = []
    try:
        entries = collect_allowed_files(
            home,
            allowlist=_generic_dotfile_allowlist(context),
            on_skip=lambda path, reason: skipped.append((path, reason)),
            source_username=_identity(context, "source_username"),
            source_hostname=_identity(context, "source_hostname"),
            **_module_settings(context),
        )
    except (OSError, ValueError, TypeError):
        # Exception messages may contain paths or values from user files.
        return {"shell": _shell_name(context), "dotfiles": []}, 1, "Collecte des préférences indisponible."

    payload = {"shell": _shell_name(context), "dotfiles": entries}
    reason_counts = _skip_reason_counts(skipped)
    nonportable = reason_counts.get("empty_after_policy", 0)
    rejected = sum(count for reason, count in reason_counts.items() if reason != "empty_after_policy")
    reasons = _skip_reason_summary(reason_counts)
    if rejected:
        detail = f"{len(entries)} fichier(s) collecté(s); {rejected} fichier(s) refusé(s) par les contrôles de sécurité."
        if reasons:
            detail += f" Raisons: {reasons}."
        return payload, 20, detail
    detail = f"{len(entries)} fichier(s) de configuration autorisé(s) collecté(s)."
    if nonportable:
        detail += f" Omissions: {reasons}; aucun contenu brut conservé."
    return payload, 0, detail


def _identity(context: Mapping[str, Any], key: str) -> str | None:
    value = context.get(key)
    return value if isinstance(value, str) and value else None


def apply(payload: Mapping[str, Any], context: Mapping[str, Any]) -> tuple[int, str]:
    """Safely restore allowlisted text files without changing account shells."""

    home = _home(context)
    if home is None:
        return 10, "Home cible indisponible."
    if not isinstance(payload, Mapping):
        return 1, "Manifeste dotfiles invalide."
    entries = payload.get("dotfiles", [])
    if not isinstance(entries, Sequence) or isinstance(entries, (str, bytes, bytearray)):
        return 1, "Liste de dotfiles invalide."

    shell_note: str | None = None
    source_shell = payload.get("shell")
    target_shell = _valid_shell_name(context.get("shell"))
    if source_shell is not None:
        valid_source_shell = _valid_shell_name(source_shell)
        if valid_source_shell is None:
            shell_note = "Le shell déclaré est invalide; aucun changement de compte n’a été effectué."
        elif target_shell is None:
            shell_note = "Le shell cible est indisponible; aucun changement de compte n’a été effectué."
        elif valid_source_shell.casefold() != target_shell.casefold():
            shell_note = "Le shell déclaré diffère de la cible; aucun changement de compte n’a été effectué."

    settings = _module_settings(context)
    kwargs: dict[str, Any] = {
        "dry_run": bool(context.get("dry_run", False)),
        "fedora_version": context.get("target_fedora_version"),
    }
    backup_root = context.get("backup_root")
    if isinstance(backup_root, (str, os.PathLike)):
        kwargs["backup_root"] = backup_root
    kwargs.update(settings)

    try:
        results = apply_files(entries, home, **kwargs)
    except (OSError, ValueError, TypeError):
        # Never copy exception text to logs: the engine may refer to a target path.
        return 1, "Restauration des préférences refusée par les contrôles de sécurité."

    counts: dict[str, int] = {}
    for item in results:
        state = item.get("status", "FAILED") if isinstance(item, Mapping) else "FAILED"
        counts[str(state)] = counts.get(str(state), 0) + 1
    failed = counts.get("FAILED", 0)
    if failed:
        summary = f"{failed} fichier(s) non appliqué(s); {counts.get('APPLIED', 0)} appliqué(s)."
        if shell_note:
            summary += f" {shell_note}"
        return 20, summary
    if bool(context.get("dry_run", False)):
        summary = f"Simulation : {len(results)} fichier(s) planifié(s), aucune écriture effectuée."
        if shell_note:
            summary += f" {shell_note}"
            return 20, summary
        return 0, summary
    summary = (
        f"{counts.get('APPLIED', 0)} appliqué(s), "
        f"{counts.get('UNCHANGED', 0)} déjà conforme(s)."
    )
    if shell_note:
        return 20, f"{summary} {shell_note}"
    return 0, summary
