#!/usr/bin/env python3
"""Collect only explicitly configured Topgrade repository destinations.

No repository is traversed, opened, or queried. Branches and remotes are
intentionally omitted: Sava has no explicit public-origin policy, and private
SSH or credential-bearing URLs must never enter the portable manifest.
"""

from __future__ import annotations

import os
import re
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path, PurePosixPath
from typing import Any

_ROOT = Path(__file__).resolve().parents[2]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from scripts.lib.dotfiles_engine import DotfileEngineError, collect_allowed_files  # noqa: E402
from scripts.lib.sanitizer import SanitizationError, audit_value, sanitize_text  # noqa: E402
from scripts.lib.toml_safety import TomlSafetyError, parse_toml_text  # noqa: E402

_PATH_COMPONENT_RE = re.compile(r"^[A-Za-z0-9._+-]{1,100}$")
_DENIED_COMPONENTS = {
    ".aws", ".cache", ".config", ".gnupg", ".kube", ".local", ".mozilla",
    ".pki", ".ssh", ".var", "desktop", "documents", "downloads", "movies",
    "music", "pictures", "public", "videos",
}


def _settings(context: Mapping[str, Any]) -> Mapping[str, Any]:
    sync = context.get("sync", {})
    modules = sync.get("modules", {}) if isinstance(sync, Mapping) else {}
    value = modules.get("git_repos", {}) if isinstance(modules, Mapping) else {}
    return value if isinstance(value, Mapping) else {}


def _topgrade_allowlist(context: Mapping[str, Any]) -> list[str]:
    raw = _settings(context).get("topgrade_config_allow", [])
    if not isinstance(raw, Sequence) or isinstance(raw, (str, bytes, bytearray)):
        return []
    result: list[str] = []
    for path in raw:
        if (
            isinstance(path, str)
            and path == ".config/topgrade.toml"
            and path not in result
        ):
            result.append(path)
    return result


def _identity(context: Mapping[str, Any], key: str) -> str | None:
    value = context.get(key)
    return value if isinstance(value, str) and value else None


def _valid_destination(value: Any, context: Mapping[str, Any]) -> str | None:
    if not isinstance(value, str) or not value or len(value) > 512:
        return None
    explicit_home = context.get("home")
    if not isinstance(explicit_home, (str, os.PathLike)) or not os.fspath(explicit_home):
        return None
    rules = context.get("rules") if isinstance(context.get("rules"), dict) else None
    try:
        normalized = sanitize_text(
            value,
            home=explicit_home,
            fedora_version=context.get("source_fedora_version"),
            rules=rules,
            source_username=_identity(context, "source_username"),
            source_hostname=_identity(context, "source_hostname"),
        )
    except (SanitizationError, TypeError, ValueError):
        return None
    if audit_value(
        normalized,
        rules=rules,
        source_username=_identity(context, "source_username"),
        source_hostname=_identity(context, "source_hostname"),
    ):
        return None
    if normalized.startswith("{{HOME}}/"):
        relative = normalized[len("{{HOME}}/"):]
    elif normalized.startswith("~/"):
        relative = normalized[2:]
    else:
        relative = normalized
    if not relative or relative.startswith(("/", "~")) or "\\" in relative or "\x00" in relative:
        return None
    parts = relative.split("/")
    if any(part in {"", ".", ".."} or not _PATH_COMPONENT_RE.fullmatch(part) for part in parts):
        return None
    if any(part.casefold() in _DENIED_COMPONENTS for part in parts):
        return None
    canonical = PurePosixPath(*parts).as_posix()
    return canonical if canonical == relative else None


def collect(context: Mapping[str, Any]) -> tuple[dict[str, Any], int, str]:
    """Read only the exact Topgrade TOML file named by project policy."""
    payload: dict[str, Any] = {"repositories": []}
    settings = _settings(context)
    if not settings.get("enabled", True):
        return payload, 10, "Module dépôts Git désactivé."
    allowlist = _topgrade_allowlist(context)
    home = context.get("home")
    if not allowlist or not isinstance(home, (str, os.PathLike)) or not os.fspath(home):
        return payload, 10, "Configuration Topgrade non allowlistée ou home indisponible."

    project = context.get("project_root", _ROOT)
    if not isinstance(project, (str, os.PathLike)):
        project = _ROOT
    sync_path = context.get("sync_path", Path(project) / "config" / "sync.toml")
    rules_path = context.get("rules_path", Path(project) / "config" / "sanitize-rules.toml")
    skipped: list[tuple[str, str]] = []
    try:
        files = collect_allowed_files(
            home,
            allowlist=allowlist,
            sync_path=sync_path,
            rules_path=rules_path,
            source_username=_identity(context, "source_username"),
            source_hostname=_identity(context, "source_hostname"),
            on_skip=lambda path, reason: skipped.append((path, reason)),
        )
    except (OSError, ValueError, TypeError, DotfileEngineError):
        return payload, 20, "Configuration Topgrade indisponible ou refusée par l’allowlist."
    if not files:
        if skipped:
            return payload, 20, "Configuration Topgrade ignorée par les contrôles de sécurité."
        return payload, 10, "Aucune configuration Topgrade présente; aucun dépôt exploré."

    content = files[0].get("content")
    if not isinstance(content, str):
        return payload, 20, "Configuration Topgrade illisible; aucune valeur conservée."
    try:
        document = parse_toml_text(content)
    except TomlSafetyError:
        return payload, 20, "Configuration Topgrade illisible; aucune valeur conservée."
    git_section = document.get("git", {})
    if not isinstance(git_section, Mapping):
        return payload, 20, "Section Git Topgrade invalide; aucune valeur conservée."
    raw_repositories = git_section.get("repos", [])
    if not isinstance(raw_repositories, list):
        return payload, 20, "Liste Topgrade de dépôts invalide; aucune valeur conservée."

    repositories: set[str] = set()
    partial = bool(skipped)
    for item in raw_repositories:
        # Topgrade stores destinations, not trustworthy public remotes. A
        # structured entry with an origin is intentionally not accepted here.
        if not isinstance(item, str):
            partial = True
            continue
        destination = _valid_destination(item, context)
        if destination is None:
            partial = True
            continue
        repositories.add(destination)
    payload["repositories"] = [{"path": path} for path in sorted(repositories)]
    if partial:
        return payload, 20, "Une partie des destinations Topgrade a été omise par la politique de sécurité."
    return payload, 0, f"{len(repositories)} destination(s) Topgrade collectée(s); aucune origine ou donnée de dépôt n’est lue."


def apply(payload: Mapping[str, Any], context: Mapping[str, Any]) -> tuple[int, str]:
    """Do not clone without an explicitly approved, public HTTPS origin."""
    settings = _settings(context)
    if not settings.get("enabled", True) or not settings.get("collect_topgrade_repository_declarations", True):
        return 10, "Module dépôts Git désactivé sur la cible."
    if not isinstance(payload, Mapping) or set(payload) != {"repositories"}:
        return 1, "Manifeste des dépôts Git invalide."
    raw_repositories = payload.get("repositories")
    if not isinstance(raw_repositories, list):
        return 1, "Liste des dépôts Git invalide."
    paths: set[str] = set()
    for entry in raw_repositories:
        if not isinstance(entry, Mapping) or set(entry) != {"path"}:
            return 1, "Déclaration de dépôt Git invalide ou non autorisée."
        path = _valid_destination(entry.get("path"), context)
        if path is None or path in paths:
            return 1, "Destination de dépôt Git invalide ou dupliquée."
        paths.add(path)
    if not paths:
        return 10, "Aucun dépôt Git déclaré."
    if bool(context.get("dry_run", False)):
        return 0, f"Simulation : {len(paths)} destination(s) vérifiée(s); aucun dépôt cloné ni exploré."
    return 20, f"{len(paths)} destination(s) déclarée(s), mais aucune origine publique sûre n’est fournie; aucun clone effectué."


if __name__ == "__main__":
    raise SystemExit("Ce module est lancé par l’orchestrateur Sava.")
