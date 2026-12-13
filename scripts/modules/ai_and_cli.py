#!/usr/bin/env python3
"""Restore allowlisted developer CLI extension identifiers without auth data.

Only names of supported plugins are serialized. GitHub hosts, kube/cloud
profiles, credentials and Ollama model names are never read or exported.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import os
from collections.abc import Mapping
from typing import Any

from scripts.lib.sanitizer import SanitizationError, audit_value, sanitize_text

_PLUGIN_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,80}$")
_GH_RE = re.compile(r"^cli/gh-[A-Za-z0-9][A-Za-z0-9_.-]{0,70}$")
_MAX_OUTPUT = 1_000_000
_PLUGIN_KINDS = {"gh_extensions", "krew_plugins", "helm_plugins"}


def _settings(context: Mapping[str, Any]) -> Mapping[str, Any]:
    sync = context.get("sync", {})
    modules = sync.get("modules", {}) if isinstance(sync, Mapping) else {}
    value = modules.get("ai_and_cli", {}) if isinstance(modules, Mapping) else {}
    return value if isinstance(value, Mapping) else {}


def _tool_available(context: Mapping[str, Any], name: str) -> bool:
    supplied = context.get("available_tools")
    if isinstance(supplied, Mapping):
        return bool(supplied.get(name, False))
    if isinstance(supplied, (set, frozenset, list, tuple)):
        return name in supplied
    return bool(shutil.which(name))


def _run(context: Mapping[str, Any], argv: list[str], timeout: int = 60) -> subprocess.CompletedProcess[str]:
    runner = context.get("run_command")
    if not callable(runner):
        return subprocess.CompletedProcess(argv, 127, "", "")
    try:
        result = runner(argv, privileged=False, timeout=timeout)
    except (OSError, subprocess.SubprocessError, TimeoutError, TypeError, ValueError):
        return subprocess.CompletedProcess(argv, 1, "", "")
    code = getattr(result, "returncode", 1)
    stdout = getattr(result, "stdout", "")
    if isinstance(stdout, bytes):
        stdout = stdout.decode("utf-8", errors="replace")
    if not isinstance(code, int) or not isinstance(stdout, str):
        return subprocess.CompletedProcess(argv, 1, "", "")
    if len(stdout.encode("utf-8", errors="replace")) > _MAX_OUTPUT:
        return subprocess.CompletedProcess(argv, 1, "", "")
    return subprocess.CompletedProcess(argv, code, stdout, "")


def _safe_id(value: Any, *, kind: str) -> str | None:
    if not isinstance(value, str) or len(value) > 90:
        return None
    if kind == "gh_extensions":
        return value if _GH_RE.fullmatch(value) else None
    return value if _PLUGIN_RE.fullmatch(value) else None


def _sanitized_ids(values: set[str], context: Mapping[str, Any], kind: str) -> tuple[list[str], bool]:
    output: set[str] = set()
    malformed = False
    rules = context.get("rules") if isinstance(context.get("rules"), dict) else None
    home = context.get("home")
    source_user = context.get("source_username") if isinstance(context.get("source_username"), str) else None
    source_host = context.get("source_hostname") if isinstance(context.get("source_hostname"), str) else None
    for raw in values:
        safe = _safe_id(raw, kind=kind)
        if safe is None:
            malformed = True
            continue
        try:
            clean = sanitize_text(
                safe,
                home=home if isinstance(home, (str, os.PathLike)) else "/",
                fedora_version=context.get("source_fedora_version"),
                rules=rules,
                source_username=source_user,
                source_hostname=source_host,
            )
        except (SanitizationError, TypeError, ValueError):
            malformed = True
            continue
        if clean != safe or audit_value(clean, rules=rules, source_username=source_user, source_hostname=source_host):
            malformed = True
            continue
        output.add(clean)
    return sorted(output, key=str.casefold), malformed


def _parse_gh(text: str) -> tuple[set[str], bool]:
    values: set[str] = set()
    malformed = False
    for line in text.splitlines():
        columns = line.strip().split()
        if not columns or columns[0].casefold() in {"name", "extension", "repository"}:
            continue
        # `gh extension list` includes repository coordinates on supported
        # versions. Keep only the official `cli/gh-*` namespace; never export
        # arbitrary account or private repository names.
        coordinate = next((item.strip("*(),") for item in columns if "/" in item), None)
        if coordinate is not None:
            if coordinate.startswith("cli/gh-"):
                values.add(coordinate)
            else:
                malformed = True
            continue
        # A local extension may be printed by its executable name only. The
        # suffix is safe as an ID but is anchored to the official owner.
        candidate = columns[0].strip("*(),")
        if candidate.startswith("gh-") and _PLUGIN_RE.fullmatch(candidate):
            values.add(f"cli/{candidate}")
        else:
            malformed = True
    return values, malformed


def _parse_name_table(text: str, *, kind: str) -> tuple[set[str], bool]:
    values: set[str] = set()
    malformed = False
    for line in text.splitlines():
        columns = line.strip().split()
        if not columns or columns[0].casefold() in {"name", "plugin", "plugins"}:
            continue
        candidate = columns[0].strip("*(),")
        if _PLUGIN_RE.fullmatch(candidate):
            values.add(candidate)
        else:
            malformed = True
    return values, malformed


def _empty() -> dict[str, list[str]]:
    # Ollama is intentionally absent from the schema: even model identifiers
    # are excluded, and no `ollama list` command is ever invoked.
    return {"gh_extensions": [], "krew_plugins": [], "helm_plugins": []}


def _collect_one(
    context: Mapping[str, Any],
    *,
    kind: str,
    executable: str,
    argv: list[str],
    parser: Any,
) -> tuple[list[str], bool]:
    if not _tool_available(context, executable):
        return [], False
    result = _run(context, argv)
    if result.returncode != 0:
        return [], True
    try:
        values, malformed = parser(result.stdout)
    except (TypeError, ValueError):
        return [], True
    sanitized, rejected = _sanitized_ids(values, context, kind)
    return sanitized, malformed or rejected


def collect(context: Mapping[str, Any]) -> tuple[dict[str, Any], int, str]:
    """List safe extension/plugin identifiers; do not query AI models."""
    payload = _empty()
    settings = _settings(context)
    if not settings.get("enabled", True):
        return payload, 10, "Module CLI désactivé."

    specs = (
        ("gh_extensions", "gh", ["gh", "extension", "list"], _parse_gh),
        ("krew_plugins", "kubectl", ["kubectl", "--kubeconfig=/dev/null", "krew", "list"], _parse_name_table),
        ("helm_plugins", "helm", ["helm", "--kubeconfig=/dev/null", "plugin", "list"], _parse_name_table),
    )
    enabled_specs = [
        spec for spec in specs
        if settings.get(
            {"gh_extensions": "collect_gh_extension_ids", "krew_plugins": "collect_krew_plugins", "helm_plugins": "collect_helm_plugins"}[spec[0]],
            True,
        )
    ]
    if not enabled_specs:
        return payload, 10, "Collecte des plugins désactivée par la configuration."
    available = sum(_tool_available(context, executable) for _key, executable, _argv, _parser in enabled_specs)
    if available == 0:
        return payload, 10, "Aucun outil CLI pris en charge n’est installé."

    failed = False
    for key, executable, argv, parser in enabled_specs:
        # Inject `kind` while keeping the parser small and deterministic.
        wrapped = parser if key == "gh_extensions" else lambda text, k=key: parser(text, kind=k)
        payload[key], partial = _collect_one(
            context,
            kind=key,
            executable=executable,
            argv=argv,
            parser=wrapped,
        )
        failed |= partial

    if failed:
        return payload, 20, "Une ou plusieurs listes de plugins sont indisponibles ou incomplètes."
    return payload, 0, "Identifiants de plugins collectés; profils, authentifications et modèles IA exclus."


def _validate_payload(payload: Mapping[str, Any]) -> dict[str, list[str]]:
    if set(payload) - _PLUGIN_KINDS:
        raise ValueError("unsupported field")
    normalized: dict[str, list[str]] = _empty()
    for kind in _PLUGIN_KINDS:
        raw = payload.get(kind, [])
        if not isinstance(raw, list):
            raise ValueError("invalid plugin list")
        safe: set[str] = set()
        for item in raw:
            value = _safe_id(item, kind=kind)
            if value is None or value in safe:
                raise ValueError("invalid plugin identifier")
            safe.add(value)
        normalized[kind] = sorted(safe, key=str.casefold)
    return normalized


def apply(payload: Mapping[str, Any], context: Mapping[str, Any]) -> tuple[int, str]:
    """Install eligible CLI plugins idempotently; never install Ollama models."""
    if not isinstance(payload, Mapping):
        return 1, "Manifeste CLI invalide."
    settings = _settings(context)
    if not settings.get("enabled", True):
        return 10, "Module CLI désactivé sur la cible."
    try:
        plugins = _validate_payload(payload)
    except (TypeError, ValueError):
        return 1, "Identifiant de plugin invalide ou non autorisé."

    policy_keys = {
        "gh_extensions": "collect_gh_extension_ids",
        "krew_plugins": "collect_krew_plugins",
        "helm_plugins": "collect_helm_plugins",
    }
    if any(plugins[key] and not settings.get(policy_keys[key], True) for key in _PLUGIN_KINDS):
        return 1, "Un plugin est désactivé par la configuration du module."

    requested = sum(len(items) for items in plugins.values())
    if requested == 0:
        return 10, "Aucun plugin déclaré."
    if bool(context.get("dry_run", False)):
        return 0, f"Simulation : {requested} plugin(s) vérifié(s), aucune installation ni commande exécutée."

    failures = 0
    unsupported = 0
    available_families = 0
    if plugins["gh_extensions"]:
        if not _tool_available(context, "gh"):
            pass
        else:
            available_families += 1
            existing, partial = _collect_one(
                context,
                kind="gh_extensions",
                executable="gh",
                argv=["gh", "extension", "list"],
                parser=_parse_gh,
            )
            if partial:
                failures += 1
                unsupported += len(plugins["gh_extensions"])
            else:
                installed = set(existing)
                for extension in plugins["gh_extensions"]:
                    if extension in installed:
                        continue
                    result = _run(context, ["gh", "extension", "install", extension], timeout=600)
                    if result.returncode != 0:
                        failures += 1

    if plugins["krew_plugins"]:
        if not _tool_available(context, "kubectl"):
            pass
        else:
            available_families += 1
            existing, partial = _collect_one(
                context,
                kind="krew_plugins",
                executable="kubectl",
                argv=["kubectl", "--kubeconfig=/dev/null", "krew", "list"],
                parser=lambda text: _parse_name_table(text, kind="krew_plugins"),
            )
            if partial:
                failures += 1
                unsupported += len(plugins["krew_plugins"])
            else:
                installed = set(existing)
                for plugin in plugins["krew_plugins"]:
                    if plugin in installed:
                        continue
                    result = _run(context, ["kubectl", "--kubeconfig=/dev/null", "krew", "install", plugin], timeout=600)
                    if result.returncode != 0:
                        failures += 1

    # Helm's local listing omits source URLs. Do not query or serialize plugin
    # provenance and do not invent a source when a declared plugin is missing.
    if plugins["helm_plugins"]:
        if not _tool_available(context, "helm"):
            pass
        else:
            available_families += 1
            existing, partial = _collect_one(
                context,
                kind="helm_plugins",
                executable="helm",
                argv=["helm", "--kubeconfig=/dev/null", "plugin", "list"],
                parser=lambda text: _parse_name_table(text, kind="helm_plugins"),
            )
            if partial:
                failures += 1
            missing = len(set(plugins["helm_plugins"]) - set(existing))
            unsupported += missing

    if available_families == 0:
        return 10, "Aucun outil CLI demandé n’est disponible sur la cible."
    if failures or unsupported:
        return 20, f"Restauration CLI partielle : {failures} échec(s), {unsupported} plugin(s) non restauré(s)."
    return 0, f"{requested} plugin(s) présent(s) ou installé(s) de manière idempotente."


if __name__ == "__main__":
    raise SystemExit("Ce module est lancé par l’orchestrateur Sava.")
