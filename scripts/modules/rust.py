#!/usr/bin/env python3
"""Collect Rust toolchain identifiers without exporting Cargo configuration."""

from __future__ import annotations

import re
import shutil
import subprocess
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from scripts.lib.policy_config import PolicyConfigError, load_sync_config


_ROOT = Path(__file__).resolve().parents[2]
_TOOLCHAIN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$")
_COMPONENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$")
_TARGET_RE = re.compile(r"^[a-z0-9_]+-[a-z0-9_]+(?:-[a-z0-9_]+)*$")
_CRATE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$")
_KNOWN_EMPTY_RE = re.compile(
    r"(?i)^(?:no (?:installed )?(?:toolchains?|targets?|components?|crates?|packages?)(?: are)?(?: installed)?|no active toolchain|none)[.!]?$"
)
_HEADERS = {"toolchains", "targets", "components", "installed", "name", "component", "target", "toolchain"}
_EMPTY: dict[str, Any] = {
    "toolchains": [],
    "default_toolchain": None,
    "cargo_crates": [],
}
_MAX_OUTPUT = 2 * 1024 * 1024


def _section() -> dict[str, Any]:
    try:
        section = load_sync_config(_ROOT / "config" / "sync.toml").get("modules", {}).get("rust", {})
    except PolicyConfigError:
        return {}
    return section if isinstance(section, dict) else {}


def _enabled() -> bool:
    section = _section()
    return bool(section.get("enabled", True)) if section else False


def _safe(value: Any, pattern: re.Pattern[str]) -> str | None:
    return value if isinstance(value, str) and pattern.fullmatch(value) else None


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


def _parse_name_lines(output: str, pattern: re.Pattern[str]) -> list[str]:
    if _KNOWN_EMPTY_RE.fullmatch(output.strip()):
        return []
    names: set[str] = set()
    for line in output.splitlines():
        fields = line.strip().split()
        if not fields or fields[0].casefold().rstrip(":") in _HEADERS:
            continue
        candidate = fields[0]
        safe = _safe(candidate, pattern)
        if safe:
            names.add(safe)
    return sorted(names, key=str.casefold)


def _parse_default(output: str) -> str | None:
    if _KNOWN_EMPTY_RE.fullmatch(output.strip()):
        return None
    for line in output.splitlines():
        candidate = line.strip().split()[0] if line.strip() else ""
        safe = _safe(candidate, _TOOLCHAIN_RE)
        if safe:
            return safe
    return None


def _parse_crates(output: str) -> list[str]:
    crates: set[str] = set()
    for line in output.splitlines():
        match = re.match(r"^\s*([A-Za-z0-9][A-Za-z0-9_-]{0,127})\s+v[0-9][^:]*:", line)
        if match:
            safe = _safe(match.group(1), _CRATE_RE)
            if safe:
                crates.add(safe)
    return sorted(crates, key=str.casefold)


def _unrecognized_name_lines(
    output: str,
    pattern: re.Pattern[str],
    annotations: set[str],
) -> bool:
    for line in output.splitlines():
        fields = line.strip().split()
        if not fields or _KNOWN_EMPTY_RE.fullmatch(line.strip()):
            continue
        if fields[0].casefold().rstrip(":") in _HEADERS:
            continue
        if _safe(fields[0], pattern) is None:
            return True
        if len(fields) > 1:
            annotation = " ".join(fields[1:]).casefold()
            if annotation not in annotations:
                return True
    return False


def _unrecognized_crate_output(output: str) -> bool:
    for line in output.splitlines():
        if not line.strip() or line[:1].isspace():
            continue
        if re.match(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,127}\s+v[0-9][^:]*:", line):
            continue
        if _KNOWN_EMPTY_RE.fullmatch(line.strip()):
            continue
        return True
    return False


def _inventory(
    context: Mapping[str, Any], *, include_disabled: bool = False
) -> tuple[dict[str, Any], set[str], bool]:
    result: dict[str, Any] = {"toolchains": [], "default_toolchain": None, "cargo_crates": []}
    available: set[str] = set()
    incomplete = False
    options = _section()
    rustup_enabled = include_disabled or bool(options.get("collect_rustup_toolchains", True))
    target_enabled = include_disabled or bool(options.get("collect_targets_and_components", True))
    if rustup_enabled and _available(context, "rustup"):
        available.add("rustup")
        code, output = _run(context, ["rustup", "toolchain", "list", "--installed"])
        if code == 0:
            toolchains = _parse_name_lines(output, _TOOLCHAIN_RE)
            if _unrecognized_name_lines(
                output,
                _TOOLCHAIN_RE,
                {"(default)", "(active)", "(active, default)", "(default, active)"},
            ):
                incomplete = True
        else:
            toolchains = []
            incomplete = True
        code, output = _run(context, ["rustup", "show", "active-toolchain"])
        default = _parse_default(output) if code == 0 else None
        if code != 0:
            incomplete = True
        elif output.strip() and default is None and not _KNOWN_EMPTY_RE.fullmatch(output.strip()):
            incomplete = True
        if default is not None and default not in toolchains:
            toolchains.append(default)
        ordered_toolchains = sorted(set(toolchains), key=str.casefold)
        if len(ordered_toolchains) > 64:
            incomplete = True
        retained_toolchains = ordered_toolchains[:64]
        if default is not None and default not in retained_toolchains:
            # Keep the active default in the bounded manifest. Rust's payload
            # validator requires it to have a corresponding toolchain record.
            retained_toolchains = sorted(
                [*ordered_toolchains[:63], default], key=str.casefold
            )
        records: list[dict[str, Any]] = []
        for name in retained_toolchains:
            targets: list[str] = []
            components: list[str] = []
            if target_enabled:
                target_code, target_output = _run(
                    context, ["rustup", "target", "list", "--installed", "--toolchain", name]
                )
                component_code, component_output = _run(
                    context, ["rustup", "component", "list", "--installed", "--toolchain", name]
                )
                if target_code == 0:
                    targets = _parse_name_lines(target_output, _TARGET_RE)
                    if _unrecognized_name_lines(target_output, _TARGET_RE, {"(installed)"}):
                        incomplete = True
                else:
                    incomplete = True
                if component_code == 0:
                    components = _parse_name_lines(component_output, _COMPONENT_RE)
                    if _unrecognized_name_lines(component_output, _COMPONENT_RE, {"(installed)"}):
                        incomplete = True
                else:
                    incomplete = True
            records.append({"name": name, "targets": targets, "components": components})
        result["toolchains"] = records
        result["default_toolchain"] = default
    if (include_disabled or bool(options.get("collect_cargo_crate_names", True))) and _available(context, "cargo"):
        available.add("cargo")
        code, output = _run(context, ["cargo", "install", "--list"])
        if code == 0:
            result["cargo_crates"] = _parse_crates(output)
            if _unrecognized_crate_output(output):
                incomplete = True
        else:
            incomplete = True
    return result, available, incomplete


def collect(context: Mapping[str, Any]) -> tuple[dict[str, Any], int, str]:
    """Export toolchain, target, component, and crate names only."""
    if not _enabled():
        return dict(_EMPTY), 10, "Module Rust désactivé."
    payload, available, incomplete = _inventory(context)
    if not available:
        return payload, 10, "rustup et Cargo absents; collecte ignorée."
    count = len(payload["toolchains"]) + len(payload["cargo_crates"])
    count += sum(len(item["targets"]) + len(item["components"]) for item in payload["toolchains"])
    if incomplete:
        return payload, 20, f"Inventaire Rust partiel; {count} identifiant(s) sûr(s) conservé(s)."
    return payload, 0, f"{count} identifiant(s) Rust collecté(s)."


def _validate(payload: Mapping[str, Any]) -> tuple[list[dict[str, Any]], str | None, list[str]] | None:
    raw_toolchains = payload.get("toolchains", [])
    raw_crates = payload.get("cargo_crates", [])
    default = payload.get("default_toolchain")
    if not isinstance(raw_toolchains, list) or not isinstance(raw_crates, list):
        return None
    if default is not None and _safe(default, _TOOLCHAIN_RE) is None:
        return None
    records: list[dict[str, Any]] = []
    for raw in raw_toolchains:
        if not isinstance(raw, Mapping):
            return None
        name = _safe(raw.get("name"), _TOOLCHAIN_RE)
        targets = raw.get("targets", [])
        components = raw.get("components", [])
        if name is None or not isinstance(targets, list) or not isinstance(components, list):
            return None
        safe_targets = [_safe(item, _TARGET_RE) for item in targets]
        safe_components = [_safe(item, _COMPONENT_RE) for item in components]
        if any(item is None for item in safe_targets + safe_components):
            return None
        records.append(
            {
                "name": name,
                "targets": sorted(set(safe_targets), key=str.casefold),
                "components": sorted(set(safe_components), key=str.casefold),
            }
        )
    crates = [_safe(item, _CRATE_RE) for item in raw_crates]
    if any(item is None for item in crates):
        return None
    if default is not None and default not in {item["name"] for item in records}:
        return None
    return records, default, sorted(set(crates), key=str.casefold)


def apply(payload: Mapping[str, Any], context: Mapping[str, Any]) -> tuple[int, str]:
    """Install missing Rust identifiers without editing Cargo configuration."""
    if not isinstance(payload, Mapping):
        return 1, "Manifeste Rust invalide."
    validated = _validate(payload)
    if validated is None:
        return 1, "Le manifeste contient un identifiant Rust non autorisé."
    if not _enabled():
        return 10, "Module Rust désactivé."
    records, default, crates = validated
    if not records and not crates:
        return 10, "Aucun outil Rust déclaré."
    current, available, incomplete = _inventory(context, include_disabled=True)
    if not available:
        return 10, "rustup et Cargo absents sur la cible."
    current_records = {item["name"]: item for item in current["toolchains"]}
    plans: list[tuple[list[str], bool]] = []
    expected = 0
    if records and "rustup" not in available:
        incomplete = True
    if "rustup" in available:
        for record in records:
            name = record["name"]
            existing = current_records.get(name)
            if existing is None:
                plans.append((["rustup", "toolchain", "install", name, "--profile", "minimal"], False))
                expected += 1
            for target in record["targets"]:
                if existing is None or target not in existing["targets"]:
                    plans.append((["rustup", "target", "add", target, "--toolchain", name], False))
                    expected += 1
            for component in record["components"]:
                if existing is None or component not in existing["components"]:
                    plans.append((["rustup", "component", "add", component, "--toolchain", name], False))
                    expected += 1
        if default is not None and current["default_toolchain"] != default:
            plans.append((["rustup", "default", default], False))
            expected += 1
    current_crates = set(current["cargo_crates"])
    if crates and "cargo" not in available:
        incomplete = True
    if "cargo" in available:
        for crate in crates:
            if crate not in current_crates:
                plans.append((["cargo", "install", crate], False))
                expected += 1
    if bool(context.get("dry_run", False)):
        return (20 if incomplete else 0), f"Simulation : {expected} élément(s) Rust à restaurer; aucune écriture effectuée."

    completed = 0
    for argv, _unused in plans:
        code, _output = _run(context, argv)
        if code == 0:
            completed += 1
        else:
            incomplete = True
    if incomplete:
        return 20, f"Restauration Rust partielle; {completed} action(s) réussie(s)."
    return 0, f"{completed} action(s) Rust effectuée(s); éléments déjà présents conservés."


if __name__ == "__main__":
    raise SystemExit("Ce module est lancé par l’orchestrateur Sava.")
