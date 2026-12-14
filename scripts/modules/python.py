#!/usr/bin/env python3
"""Portable Python tool identifiers, never package-manager configuration."""

from __future__ import annotations

import re
import shutil
import subprocess
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from scripts.lib.json_safety import JsonSyntaxError, parse_json_text
from scripts.lib.policy_config import PolicyConfigError, load_sync_config


_ROOT = Path(__file__).resolve().parents[2]
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_MAX_OUTPUT = 2 * 1024 * 1024
_FIELDS = ("uv_tools", "pipx_tools", "poetry_plugins")
_EMPTY_OUTPUT = re.compile(r"(?i)^(?:no (?:python )?(?:tools?|packages?|plugins?) (?:are )?installed|no tools found|none)[.!]?$")


def _section() -> dict[str, Any]:
    try:
        section = load_sync_config(_ROOT / "config" / "sync.toml").get("modules", {}).get("python", {})
    except PolicyConfigError:
        return {}
    return section if isinstance(section, dict) else {}


def _enabled() -> bool:
    section = _section()
    return bool(section.get("enabled", True)) if section else False


def _safe_name(value: Any) -> str | None:
    if not isinstance(value, str) or not _NAME_RE.fullmatch(value):
        return None
    return value


def _available(context: Mapping[str, Any], tool: str) -> bool:
    declared = context.get("available_tools")
    if isinstance(declared, (set, frozenset, list, tuple)):
        return tool in declared
    return shutil.which(tool) is not None


def _run(context: Mapping[str, Any], argv: list[str]) -> tuple[int, str]:
    runner = context.get("run_command")
    if not callable(runner):
        return 127, ""
    try:
        result = runner(argv, privileged=False, timeout=60)
    except (OSError, subprocess.SubprocessError, TimeoutError):
        return 1, ""
    code = getattr(result, "returncode", 1)
    output = getattr(result, "stdout", "")
    if isinstance(output, bytes):
        output = output.decode("utf-8", errors="replace")
    if not isinstance(output, str) or len(output.encode("utf-8", errors="replace")) > _MAX_OUTPUT:
        return 1, ""
    return (code if isinstance(code, int) else 1), output


def _names_from_document(document: Any, *, key: str | None = None) -> list[str]:
    candidates: list[Any] = []
    if isinstance(document, list):
        candidates = document
    elif isinstance(document, dict):
        if key and isinstance(document.get(key), dict):
            candidates = list(document[key].keys())
        elif key and isinstance(document.get(key), list):
            candidates = document[key]
        elif key and key in document:
            candidates = [document[key]]
        elif key == "tools" and isinstance(document.get("tools"), dict):
            candidates = list(document["tools"].keys())
        else:
            # uv and pipx JSON formats use names as keys or as object fields.
            candidates = list(document.keys())
    result: set[str] = set()
    for item in candidates:
        name: Any = item
        if isinstance(item, dict):
            name = item.get("name") or item.get("package")
            if name is None and isinstance(item.get("metadata"), dict):
                metadata = item["metadata"]
                main = metadata.get("main_package")
                if isinstance(main, dict):
                    name = main.get("package")
        safe = _safe_name(name)
        if safe:
            result.add(safe)
    return sorted(result, key=str.casefold)


def _parse_uv(output: str) -> list[str]:
    try:
        document = parse_json_text(output, max_bytes=_MAX_OUTPUT, max_containers=128)
    except JsonSyntaxError:
        names = {
            safe
            for line in output.splitlines()
            if len(fields := line.strip().split()) >= 2
            and fields[1].startswith("v")
            and (safe := _safe_name(fields[0])) is not None
        }
        return sorted(names, key=str.casefold)
    if isinstance(document, dict) and "tools" in document:
        document = document["tools"]
    if not isinstance(document, (list, dict)):
        raise ValueError("unrecognized uv data")
    if isinstance(document, dict) and any(
        _safe_name(key) is None or not isinstance(value, (dict, list))
        for key, value in document.items()
    ):
        raise ValueError("unrecognized uv data")
    return _names_from_document(document)


def _parse_pipx(output: str) -> tuple[list[str], dict[str, list[str]], bool]:
    document = parse_json_text(output, max_bytes=_MAX_OUTPUT, max_containers=128)
    if not isinstance(document, dict):
        raise ValueError("invalid pipx data")
    venvs = document.get("venvs")
    if not isinstance(venvs, dict):
        raise ValueError("invalid pipx data")
    result: set[str] = set()
    injected: dict[str, list[str]] = {}
    filtered = False
    for declared, data in venvs.items():
        name = declared
        if isinstance(data, dict):
            metadata = data.get("metadata")
            if isinstance(metadata, dict):
                main = metadata.get("main_package")
                if isinstance(main, dict) and isinstance(main.get("package"), str):
                    name = main["package"]
        safe = _safe_name(name)
        if safe:
            result.add(safe)
            packages: set[str] = set()
            metadata = data.get("metadata") if isinstance(data, dict) else None
            injected_data = metadata.get("injected_packages") if isinstance(metadata, dict) else None
            if isinstance(injected_data, dict):
                for injected_name, details in injected_data.items():
                    candidate = details.get("package") if isinstance(details, dict) else injected_name
                    safe_injected = _safe_name(candidate)
                    if safe_injected:
                        packages.add(safe_injected)
                    else:
                        filtered = True
            elif injected_data:
                filtered = True
            injected[safe] = sorted(packages, key=str.casefold)
        else:
            filtered = True
    return sorted(result, key=str.casefold), injected, filtered


def _parse_poetry(output: str) -> list[str]:
    try:
        document = parse_json_text(output, max_bytes=_MAX_OUTPUT, max_containers=128)
    except JsonSyntaxError:
        # Poetry versions without JSON output expose one plugin per table row.
        # Retain only the first safe identifier on each line.
        result = set()
        for line in output.splitlines():
            fields = line.strip().split()
            if not fields:
                continue
            candidate = fields[0]
            if candidate.casefold() in {"name", "plugin", "plugins", "poetry", "---", "─"}:
                continue
            if len(fields) < 2 or not re.match(r"^[vV]?(?:\d+|\()[^\s]*", fields[1]):
                continue
            safe = _safe_name(candidate)
            if safe is not None:
                result.add(safe)
        return sorted(result, key=str.casefold)
    if isinstance(document, dict):
        if "plugins" in document:
            document = document["plugins"]
        elif "data" in document:
            document = document["data"]
        else:
            raise ValueError("unrecognized Poetry data")
        if isinstance(document, dict):
            return sorted(
                {name for item in document if (name := _safe_name(item)) is not None},
                key=str.casefold,
            )
    if not isinstance(document, list):
        raise ValueError("unrecognized Poetry data")
    return sorted(
        {
            safe
            for item in document
            if isinstance(item, dict)
            for raw in (item.get("name") or item.get("package"),)
            if (safe := _safe_name(raw)) is not None
        },
        key=str.casefold,
    )


def _known_empty(output: str, tool: str) -> bool:
    stripped = output.strip()
    if not stripped:
        return True
    try:
        document = parse_json_text(stripped, max_bytes=_MAX_OUTPUT, max_containers=128)
    except JsonSyntaxError:
        return bool(_EMPTY_OUTPUT.fullmatch(stripped))
    if tool == "uv":
        if isinstance(document, dict) and "tools" in document:
            document = document["tools"]
        return isinstance(document, (list, dict)) and len(document) == 0
    if tool == "pipx":
        return isinstance(document, dict) and isinstance(document.get("venvs"), dict) and not document["venvs"]
    if tool == "poetry":
        entries = document.get("plugins", document.get("data", [])) if isinstance(document, dict) else document
        return isinstance(entries, (list, dict)) and len(entries) == 0
    return False


def _unrecognized_output(output: str, tool: str) -> bool:
    stripped = output.strip()
    if not stripped or _EMPTY_OUTPUT.fullmatch(stripped):
        return False
    try:
        document = parse_json_text(stripped, max_bytes=_MAX_OUTPUT, max_containers=128)
    except JsonSyntaxError:
        document = None
        if tool == "uv":
            for line in stripped.splitlines():
                value = line.strip()
                if not value or value.startswith("-"):
                    continue
                fields = value.split()
                if len(fields) >= 2 and fields[1].startswith("v") and _safe_name(fields[0]):
                    continue
                return True
            return False
        if tool == "poetry":
            for line in stripped.splitlines():
                value = line.strip()
                if (
                    not value
                    or value.casefold() in {"poetry plugins", "plugin", "plugins", "name version", "name", "version"}
                    or set(value) <= {"-", "="}
                ):
                    continue
                fields = value.split()
                if len(fields) >= 2 and re.match(r"^[vV]?(?:\d+|\()[^\s]*", fields[1]) and _safe_name(fields[0]):
                    continue
                return True
            return False
        return False
    if tool == "uv":
        if isinstance(document, dict) and "tools" in document:
            document = document["tools"]
        if isinstance(document, list):
            return any(
                (_safe_name(item.get("name") or item.get("package")) is None)
                if isinstance(item, dict)
                else _safe_name(item) is None
                for item in document
            )
        return not isinstance(document, dict) or any(
            _safe_name(key) is None or not isinstance(value, (dict, list))
            for key, value in document.items()
        )
    if tool == "poetry":
        entries = document.get("plugins", document.get("data")) if isinstance(document, dict) else document
        if not isinstance(entries, (list, dict)):
            return True
        if isinstance(entries, dict):
            return any(_safe_name(key) is None for key in entries)
        return any(
            not isinstance(item, dict)
            or _safe_name(item.get("name") or item.get("package")) is None
            for item in entries
        )
    return False


def _inventory(
    context: Mapping[str, Any], *, include_disabled: bool = False
) -> tuple[dict[str, Any], set[str], bool]:
    inventory: dict[str, Any] = {field: [] for field in _FIELDS}
    inventory["pipx_injected"] = {}
    available: set[str] = set()
    incomplete = False
    commands = (
        ("uv", "uv_tools", "collect_uv_tools", ["uv", "tool", "list"], _parse_uv),
        ("pipx", "pipx_tools", "collect_pipx_tools", ["pipx", "list", "--json"], _parse_pipx),
        (
            "poetry",
            "poetry_plugins",
            "collect_poetry_plugins",
            ["poetry", "self", "show", "plugins", "--format=json"],
            _parse_poetry,
        ),
    )
    options = _section()
    for tool, field, option, argv, parser in commands:
        if not include_disabled and not bool(options.get(option, True)):
            continue
        if not _available(context, tool):
            continue
        available.add(tool)
        code, output = _run(context, argv)
        if tool == "poetry" and code != 0:
            code, output = _run(context, ["poetry", "self", "show", "plugins"])
        if code != 0:
            incomplete = True
            continue
        try:
            parsed = parser(output)
            if tool == "pipx":
                inventory["pipx_tools"], inventory["pipx_injected"], filtered = parsed
                incomplete |= filtered
            else:
                inventory[field] = parsed
            has_names = (
                bool(parsed[0]) or any(parsed[1].values())
                if tool == "pipx"
                else bool(parsed)
            )
            if _unrecognized_output(output, tool) or (
                not has_names and output.strip() and not _known_empty(output, tool)
            ):
                incomplete = True
        except (TypeError, ValueError):
            incomplete = True
    return inventory, available, incomplete


def collect(context: Mapping[str, Any]) -> tuple[dict[str, Any], int, str]:
    """List installed Python CLI tools and Poetry plugin names only."""
    empty = {field: [] for field in _FIELDS}
    empty["pipx_injected"] = {}
    if not _enabled():
        return empty, 10, "Module Python désactivé."
    inventory, available, incomplete = _inventory(context)
    if not available:
        return inventory, 10, "Gestionnaires Python absents; collecte ignorée."
    count = sum(len(inventory[field]) for field in _FIELDS)
    count += sum(len(items) for items in inventory["pipx_injected"].values())
    if incomplete:
        return inventory, 20, f"Inventaire Python partiel; {count} identifiant(s) sûr(s) conservé(s)."
    return inventory, 0, f"{count} outil(s) ou extension(s) Python collecté(s)."


def apply(payload: Mapping[str, Any], context: Mapping[str, Any]) -> tuple[int, str]:
    """Install declared identifiers only; never restore Python configuration."""
    if not isinstance(payload, Mapping):
        return 1, "Manifeste Python invalide."
    packages: dict[str, list[str]] = {}
    for field in _FIELDS:
        raw = payload.get(field, [])
        if not isinstance(raw, list):
            return 1, "Liste Python invalide."
        clean = [_safe_name(item) for item in raw]
        if any(item is None for item in clean):
            return 1, "Le manifeste contient un identifiant Python non autorisé."
        packages[field] = sorted(set(clean), key=str.casefold)  # type: ignore[arg-type]
    if not _enabled():
        return 10, "Module Python désactivé."
    requested = sum(map(len, packages.values()))

    installed, available, incomplete = _inventory(context, include_disabled=True)
    plans: list[tuple[str, list[str], list[list[str]]]] = []
    for tool, field in (("uv", "uv_tools"), ("pipx", "pipx_tools"), ("poetry", "poetry_plugins")):
        wanted = packages[field]
        if not wanted:
            continue
        if tool not in available:
            incomplete = True
            continue
        missing = [item for item in wanted if item not in installed[field]]
        if tool == "uv":
            commands = [["uv", "tool", "install", "--no-progress", item] for item in missing]
        elif tool == "pipx":
            commands = [["pipx", "install", item] for item in missing]
        else:
            commands = [["poetry", "self", "add", "--no-interaction", item] for item in missing]
        plans.append((tool, missing, commands))
    injected_payload = payload.get("pipx_injected", {})
    if not isinstance(injected_payload, Mapping):
        return 1, "Liste d’extensions pipx invalide."
    injected: dict[str, list[str]] = {}
    for tool_name, raw_names in injected_payload.items():
        safe_tool = _safe_name(tool_name)
        if safe_tool is None or not isinstance(raw_names, list):
            return 1, "Liste d’extensions pipx invalide."
        safe_names = [_safe_name(name) for name in raw_names]
        if any(name is None for name in safe_names):
            return 1, "Le manifeste contient un identifiant pipx non autorisé."
        injected[safe_tool] = sorted(set(safe_names), key=str.casefold)  # type: ignore[arg-type]
    requested += sum(map(len, injected.values()))
    if not requested:
        return 10, "Aucun outil Python déclaré."
    if not available:
        return 10, "Gestionnaires Python absents sur la cible."
    if injected and "pipx" not in available:
        incomplete = True
    if bool(context.get("dry_run", False)):
        count = sum(len(missing) for _, missing, _ in plans)
        current_injected = installed.get("pipx_injected", {})
        count += sum(
            1
            for tool_name, names in injected.items()
            for name in names
            if not (
                isinstance(current_injected, Mapping)
                and name in current_injected.get(tool_name, [])
            )
        )
        code = 20 if incomplete else 0
        return code, f"Simulation : {count} outil(s) Python à installer; aucune écriture effectuée."

    installed_count = 0
    failed_tools: set[tuple[str, str]] = set()
    for tool, missing, commands in plans:
        for item, argv in zip(missing, commands):
            code, _output = _run(context, argv)
            if code == 0:
                installed_count += 1
            else:
                incomplete = True
                failed_tools.add((tool, item))
    if "pipx" in available:
        current_injected = installed.get("pipx_injected", {})
        for tool_name, names in injected.items():
            if tool_name not in installed.get("pipx_tools", []) and ("pipx", tool_name) in failed_tools:
                incomplete = True
                continue
            present = set(current_injected.get(tool_name, [])) if isinstance(current_injected, Mapping) else set()
            for name in names:
                if name in present:
                    continue
                code, _output = _run(context, ["pipx", "inject", tool_name, name])
                if code == 0:
                    installed_count += 1
                else:
                    incomplete = True
    if incomplete:
        return 20, f"Restauration Python partielle; {installed_count} outil(s) installé(s)."
    return 0, f"{installed_count} outil(s) Python installé(s); déjà présents conservés."


if __name__ == "__main__":
    raise SystemExit("Ce module est lancé par l’orchestrateur Sava.")
