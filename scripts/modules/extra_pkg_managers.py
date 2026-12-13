#!/usr/bin/env python3
"""Inventory only safe package names from optional package managers."""

from __future__ import annotations

import re
import shutil
import subprocess
import tomllib
from collections.abc import Mapping
from os import PathLike
from pathlib import Path
from typing import Any


_ROOT = Path(__file__).resolve().parents[2]
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+._-]{0,127}$")
_EXCLUDED = {"snapd", "core", "core18", "core20", "core22", "core24"}
_EMPTY_RE = re.compile(r"(?i)^no (?:apps?|casks?|formulae|packages?|snaps?)(?: are)?(?: installed| found)?(?: yet)?[.!]?$|^none[.!]?$")
_MAX_OUTPUT = 2 * 1024 * 1024
_EMPTY: dict[str, list[str]] = {
    "brew_formulae": [],
    "brew_casks": [],
    "snap_packages": [],
    "appman_packages": [],
}


def _section() -> dict[str, Any]:
    try:
        with (_ROOT / "config" / "sync.toml").open("rb") as stream:
            section = tomllib.load(stream).get("modules", {}).get("extra_pkg_managers", {})
    except (OSError, tomllib.TOMLDecodeError):
        return {}
    return section if isinstance(section, dict) else {}


def _enabled() -> bool:
    section = _section()
    return bool(section.get("enabled", True)) if section else False


def _safe_name(value: Any) -> str | None:
    if not isinstance(value, str) or not _NAME_RE.fullmatch(value):
        return None
    if value.casefold() in _EXCLUDED:
        return None
    return value


def _available(context: Mapping[str, Any], tool: str) -> bool:
    declared = context.get("available_tools")
    if isinstance(declared, (set, frozenset, list, tuple)):
        return tool in declared
    return shutil.which(tool) is not None


def _run(
    context: Mapping[str, Any], argv: list[str], *, privileged: bool = False
) -> tuple[int, str]:
    runner = context.get("run_command")
    if not callable(runner):
        return 127, ""
    try:
        result = runner(argv, privileged=privileged, timeout=60)
    except (OSError, subprocess.SubprocessError, TimeoutError):
        return 1, ""
    code = getattr(result, "returncode", 1)
    output = getattr(result, "stdout", "")
    if isinstance(output, bytes):
        output = output.decode("utf-8", errors="replace")
    if not isinstance(output, str) or len(output.encode("utf-8", errors="replace")) > _MAX_OUTPUT:
        return 1, ""
    return (code if isinstance(code, int) else 1), output


def _names(output: str, *, kind: str) -> tuple[list[str], bool]:
    result: set[str] = set()
    malformed = False
    for line in output.splitlines():
        stripped = line.strip()
        if not stripped or _EMPTY_RE.fullmatch(stripped):
            continue
        fields = stripped.split()
        if not fields:
            continue
        if all(set(field) <= {"-", "=", "+"} for field in fields):
            continue
        if fields[0].casefold() in {"name", "package", "package(s)", "installed", "snap", "app"}:
            continue
        if kind in {"brew_formulae", "brew_casks"} and len(fields) != 1:
            malformed = True
            continue
        if kind == "appman" and len(fields) < 4:
            malformed = True
            continue
        if kind == "snap" and (
            len(fields) < 5
            or not re.fullmatch(r"(?:\d+|-)", fields[2])
            or (fields[3] != "-" and "/" not in fields[3])
        ):
            malformed = True
            continue
        safe = _safe_name(fields[0])
        if safe:
            result.add(safe)
        else:
            malformed = True
    return sorted(result, key=str.casefold), malformed


def _inventory(
    context: Mapping[str, Any], *, include_disabled: bool = False
) -> tuple[dict[str, list[str]], set[str], bool]:
    payload = {field: [] for field in _EMPTY}
    available: set[str] = set()
    incomplete = False
    options = _section()
    commands = (
        ("brew", "brew_formulae", "collect_homebrew_bundle", ["brew", "leaves"], "brew_formulae"),
        ("brew", "brew_casks", "collect_homebrew_bundle", ["brew", "list", "--cask"], "brew_casks"),
        ("snap", "snap_packages", "collect_snap_package_names", ["snap", "list", "--color=never"], "snap"),
        ("appman", "appman_packages", "collect_appman_names", ["appman", "-f", "--byname"], "appman"),
    )
    for tool, field, option, argv, format_kind in commands:
        if not include_disabled and not bool(options.get(option, True)):
            continue
        if not _available(context, tool):
            continue
        available.add(tool)
        code, output = _run(context, argv)
        if code == 0:
            payload[field], malformed = _names(output, kind=format_kind)
            incomplete |= malformed
        else:
            incomplete = True
    return payload, available, incomplete


def collect(context: Mapping[str, Any]) -> tuple[dict[str, Any], int, str]:
    """List direct formula/app IDs; discard all versions, publishers, and paths."""
    if not _enabled():
        return dict(_EMPTY), 10, "Module des gestionnaires supplémentaires désactivé."
    payload, available, incomplete = _inventory(context)
    if not available:
        return payload, 10, "Homebrew, Snap et AppMan absents; collecte ignorée."
    count = sum(map(len, payload.values()))
    if incomplete:
        return payload, 20, f"Inventaire des gestionnaires partiel; {count} nom(s) sûr(s) conservé(s)."
    return payload, 0, f"{count} nom(s) de paquets collecté(s)."


def _validate(payload: Mapping[str, Any]) -> dict[str, list[str]] | None:
    result: dict[str, list[str]] = {}
    for field in _EMPTY:
        raw = payload.get(field, [])
        if not isinstance(raw, list):
            return None
        names = [_safe_name(item) for item in raw]
        if any(name is None for name in names):
            return None
        result[field] = sorted(set(names), key=str.casefold)  # type: ignore[arg-type]
    return result


def _appman_configured(context: Mapping[str, Any]) -> bool:
    value = context.get("home")
    if not isinstance(value, (str, PathLike)) or not str(value):
        return False
    home = Path(value)
    if not home.is_absolute() or ".." in home.parts or home == Path("/"):
        return False
    config = home / ".config" / "appman" / "appman-config"
    try:
        return config.is_file() and not config.is_symlink()
    except OSError:
        return False


def apply(payload: Mapping[str, Any], context: Mapping[str, Any]) -> tuple[int, str]:
    """Install missing names non-interactively; never create manager config."""
    if not isinstance(payload, Mapping):
        return 1, "Manifeste des gestionnaires invalide."
    requested = _validate(payload)
    if requested is None:
        return 1, "Le manifeste contient un nom de paquet non autorisé."
    if not _enabled():
        return 10, "Module des gestionnaires supplémentaires désactivé."
    if not sum(map(len, requested.values())):
        return 10, "Aucun paquet supplémentaire déclaré."
    installed, available, incomplete = _inventory(context, include_disabled=True)
    if not available:
        return 10, "Aucun gestionnaire supplémentaire disponible sur la cible."
    plans: list[tuple[list[str], bool]] = []
    for field, tool in (
        ("brew_formulae", "brew"),
        ("brew_casks", "brew"),
        ("snap_packages", "snap"),
        ("appman_packages", "appman"),
    ):
        wanted = requested[field]
        if not wanted:
            continue
        if tool not in available:
            incomplete = True
            continue
        missing = [name for name in wanted if name not in installed[field]]
        if field == "brew_formulae":
            plans.extend((["brew", "install", "--quiet", name], False) for name in missing)
        elif field == "brew_casks":
            plans.extend((["brew", "install", "--cask", "--quiet", name], False) for name in missing)
        elif tool == "snap":
            plans.extend((["snap", "install", name], True) for name in missing)
        elif missing:
            if not _appman_configured(context):
                incomplete = True
            else:
                plans.extend((["appman", "-i", name], False) for name in missing)
    if bool(context.get("dry_run", False)):
        return (20 if incomplete else 0), f"Simulation : {len(plans)} installation(s) prévues; aucune écriture effectuée."

    completed = 0
    for argv, privileged in plans:
        code, _output = _run(context, argv, privileged=privileged)
        if code == 0:
            completed += 1
        else:
            incomplete = True
    if incomplete:
        return 20, f"Restauration partielle des gestionnaires; {completed} installation(s) réussie(s)."
    return 0, f"{completed} paquet(s) installé(s); éléments déjà présents conservés."


if __name__ == "__main__":
    raise SystemExit("Ce module est lancé par l’orchestrateur Sava.")
