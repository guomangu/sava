#!/usr/bin/env python3
"""Portable declarations for user containers and explicitly allowlisted Quadlets.

This module never inspects a container or image, enters a container, or reads
container storage. Collection uses list commands only. Quadlet files are read
by the shared no-follow dotfiles engine and only when their exact paths are
allowlisted in the project configuration.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path, PurePosixPath
from typing import Any

_ROOT = Path(__file__).resolve().parents[2]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from scripts.lib.dotfiles_engine import (  # noqa: E402
    DotfileEngineError,
    apply_files,
    collect_allowed_files,
)
from scripts.lib.sanitizer import SanitizationError, audit_value, sanitize_text  # noqa: E402

_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$")
_IMAGE_RE = re.compile(r"^(?:registry\.fedoraproject\.org/(?:fedora|fedora-toolbox|fedora-minimal)|quay\.io/(?:fedora|toolbx-images)/[A-Za-z0-9._/-]+|docker\.io/library/[A-Za-z0-9._/-]+)(?::(?:[A-Za-z0-9_.-]{1,64}|\{\{FEDORA_VERSION\}\}))?$")
_QUADLET_SUFFIXES = {".container"}
_QUADLET_SECTIONS = {"Unit", "Install", "Container", "Service"}
_QUADLET_KEYS = {
    "Unit": {"After", "Before", "Wants", "Requires"},
    "Install": {"WantedBy", "RequiredBy", "Alias"},
    "Container": {"Image", "ContainerName", "Pull", "AutoUpdate", "Network"},
    "Service": {"Type", "Restart", "RestartSec", "TimeoutStartSec", "StartLimitIntervalSec", "StartLimitBurst"},
}
_FORBIDDEN_QUADLET_KEY_RE = re.compile(
    r"(?i)^(?:Environment(?:File)?|PassEnvironment|LoadCredential|SetCredential|Secret|Volume|Mount|Tmpfs|Device|AddDevice|PublishPort|ExposeHostPort|Exec|ExecStart|ExecStop|ExecStartPre|ExecStartPost|ExecStopPost|PodmanArgs|ContainerEnv|Env|User|Group|WorkingDir|Entrypoint|Command)$"
)
_SAFE_UNIT_VALUE_RE = re.compile(r"^[A-Za-z0-9_.:@%+/-]{1,256}(?:\s+[A-Za-z0-9_.:@%+/-]{1,256})*$")
_MAX_COMMAND_OUTPUT = 2 * 1024 * 1024
_STATUS_PARTIAL = 20
_STATUS_SKIPPED = 10


def _settings(context: Mapping[str, Any]) -> Mapping[str, Any]:
    sync = context.get("sync", {})
    modules = sync.get("modules", {}) if isinstance(sync, Mapping) else {}
    value = modules.get("containers", {}) if isinstance(modules, Mapping) else {}
    return value if isinstance(value, Mapping) else {}


def _tool_available(context: Mapping[str, Any], name: str) -> bool:
    supplied = context.get("available_tools")
    if isinstance(supplied, Mapping):
        return bool(supplied.get(name, False))
    if isinstance(supplied, (set, frozenset, list, tuple)):
        return name in supplied
    return bool(shutil.which(name))


def _paths(context: Mapping[str, Any]) -> tuple[Path | None, Path | None, Path | None]:
    home = context.get("home")
    root = context.get("project_root", _ROOT)
    if not isinstance(root, (str, os.PathLike)):
        root = _ROOT
    home_path = Path(home) if isinstance(home, (str, os.PathLike)) and os.fspath(home) else None
    project = Path(root)
    sync_path = context.get("sync_path", project / "config" / "sync.toml")
    rules_path = context.get("rules_path", project / "config" / "sanitize-rules.toml")
    return home_path, Path(sync_path), Path(rules_path)


def _allowed_quadlet_paths(context: Mapping[str, Any]) -> list[str]:
    raw = _settings(context).get("quadlet_file_allow", [])
    if not isinstance(raw, Sequence) or isinstance(raw, (str, bytes, bytearray)):
        return []
    result: list[str] = []
    for path in raw:
        if not isinstance(path, str) or "\\" in path or "\x00" in path:
            continue
        parts = path.split("/")
        pure = PurePosixPath(path)
        if (
            pure.is_absolute()
            or len(parts) != 4
            or parts[:3] != [".config", "containers", "systemd"]
            or any(part in {"", ".", ".."} for part in parts)
            or pure.suffix.casefold() not in _QUADLET_SUFFIXES
        ):
            continue
        if path not in result:
            result.append(path)
    return sorted(result)


def _quadlet_policy_incomplete(context: Mapping[str, Any]) -> bool:
    raw = _settings(context).get("quadlet_file_allow", [])
    if not isinstance(raw, Sequence) or isinstance(raw, (str, bytes, bytearray)):
        return True
    return len(_allowed_quadlet_paths(context)) != len(raw)


def _run(context: Mapping[str, Any], argv: list[str], *, timeout: int = 60) -> subprocess.CompletedProcess[str]:
    runner = context.get("run_command")
    if not callable(runner):
        return subprocess.CompletedProcess(argv, 127, "", "")
    try:
        result = runner(argv, privileged=False, timeout=timeout)
    except (OSError, subprocess.SubprocessError, TimeoutError, TypeError, ValueError):
        return subprocess.CompletedProcess(argv, 1, "", "")
    code = getattr(result, "returncode", 1)
    output = getattr(result, "stdout", "")
    if isinstance(output, bytes):
        output = output.decode("utf-8", errors="replace")
    if not isinstance(code, int) or not isinstance(output, str):
        return subprocess.CompletedProcess(argv, 1, "", "")
    if len(output.encode("utf-8", errors="replace")) > _MAX_COMMAND_OUTPUT:
        return subprocess.CompletedProcess(argv, 1, "", "")
    return subprocess.CompletedProcess(argv, code, output, "")


def _image_ref(value: Any) -> str | None:
    if not isinstance(value, str) or len(value) > 240:
        return None
    if not _IMAGE_RE.fullmatch(value) or "@" in value:
        return None
    return value


def _normalized_image(value: Any, context: Mapping[str, Any]) -> str | None:
    image = _image_ref(value)
    if image is None:
        return None
    source_release = context.get("source_fedora_version")
    try:
        image = sanitize_text(
            image,
            fedora_version=source_release,
            home=context.get("home") if isinstance(context.get("home"), (str, os.PathLike)) else "/",
            rules=_rules(context),
            source_username=_identity(context, "source_username"),
            source_hostname=_identity(context, "source_hostname"),
        )
    except (SanitizationError, TypeError, ValueError):
        return None
    if isinstance(source_release, (str, int)) and not isinstance(source_release, bool) and re.fullmatch(r"\d+(?:\.\d+)?", str(source_release)):
        image = re.sub(rf":{re.escape(str(source_release))}$", ":{{FEDORA_VERSION}}", image)
    if audit_value(image, rules=_rules(context), source_username=_identity(context, "source_username"), source_hostname=_identity(context, "source_hostname")):
        return None
    return image if _image_ref(image) is not None else None


def _normalized_name(value: Any, context: Mapping[str, Any]) -> str | None:
    if not isinstance(value, str) or not _NAME_RE.fullmatch(value):
        return None
    try:
        cleaned = sanitize_text(
            value,
            home="/",
            rules=_rules(context),
            source_username=_identity(context, "source_username"),
            source_hostname=_identity(context, "source_hostname"),
        )
    except (SanitizationError, TypeError, ValueError):
        return None
    if cleaned != value or not _NAME_RE.fullmatch(cleaned):
        return None
    if audit_value(cleaned, rules=_rules(context), source_username=_identity(context, "source_username"), source_hostname=_identity(context, "source_hostname")):
        return None
    return cleaned


def _distrobox_rows(text: str, context: Mapping[str, Any]) -> tuple[list[dict[str, str]], bool]:
    rows: dict[str, dict[str, str]] = {}
    malformed = False
    for line in text.splitlines():
        line = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", line).strip()
        if not line or set(line) <= {"-", "=", "|", " "}:
            continue
        if "|" in line:
            columns = [cell.strip() for cell in line.split("|")]
        else:
            columns = re.split(r"\s{2,}", line, maxsplit=3)
        if columns[0].casefold() in {"id", "name", "container id"}:
            continue
        if len(columns) < 2:
            # A nonempty, non-separator row with an unknown shape may contain
            # sensitive text. Discard it without reflecting its contents.
            malformed = True
            continue
        # Current distrobox output is ID | NAME | STATUS | IMAGE. Some versions
        # omit the ID; recognize that shape without ever invoking inspect.
        if len(columns) >= 4:
            name, image = columns[1], columns[3]
        elif len(columns) == 3:
            name, image = columns[0], columns[2]
        else:
            malformed = True
            continue
        safe_name = _normalized_name(name, context)
        if safe_name is None:
            malformed = True
            continue
        image_ref = _normalized_image(image, context)
        if image_ref is None:
            malformed = True
            continue
        rows[safe_name] = {"name": safe_name, "image": image_ref}
    return [rows[name] for name in sorted(rows)], malformed


def _distrobox_names(text: str) -> tuple[set[str], bool]:
    names: set[str] = set()
    malformed = False
    for line in text.splitlines():
        line = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", line).strip()
        if not line or set(line) <= {"-", "|", " "}:
            continue
        columns = [cell.strip() for cell in line.split("|")] if "|" in line else re.split(r"\s{2,}", line, maxsplit=3)
        if not columns or columns[0].casefold() in {"id", "name", "container id"}:
            continue
        candidate = columns[1] if len(columns) >= 4 else columns[0]
        if _normalized_name(candidate, {}) is not None:
            names.add(candidate)
        else:
            malformed = True
    return names, malformed


def _toolbox_columns(line: str) -> list[str]:
    if "\t" in line:
        return [part.strip() for part in line.rstrip().split("\t")]
    return [part.strip() for part in re.split(r"\s{2,}", line.strip()) if part.strip()]


def _toolbox_rows(text: str, context: Mapping[str, Any]) -> tuple[list[dict[str, str]], bool]:
    rows: dict[str, dict[str, str]] = {}
    malformed = False
    for line in text.splitlines():
        stripped = line.strip()
        lowered = stripped.casefold()
        if not stripped or "container id" in lowered or "container name" in lowered or lowered.startswith("name "):
            continue
        columns = _toolbox_columns(stripped)
        fallback = stripped.split()
        if not fallback:
            continue
        has_id = bool(re.fullmatch(r"[a-fA-F0-9]{12,64}", fallback[0]))
        if has_id:
            name = columns[1] if len(columns) >= 5 else (fallback[1] if len(fallback) > 1 else "")
            image = columns[-1] if len(columns) >= 5 else (fallback[-1] if len(fallback) > 4 else "")
        elif len(columns) >= 2:
            name, image = columns[0], columns[-1]
        else:
            name, image = fallback[0], ""
        safe_name = _normalized_name(name, context)
        if safe_name is None:
            malformed = True
            continue
        safe_image = _normalized_image(image, context)
        if safe_image is None:
            malformed = True
            continue
        rows[safe_name] = {"name": safe_name, "image": safe_image}
    return [rows[name] for name in sorted(rows)], malformed


def _toolbox_names(text: str) -> tuple[set[str], bool]:
    names: set[str] = set()
    malformed = False
    for line in text.splitlines():
        stripped = line.strip()
        lowered = stripped.casefold()
        if not stripped or "container id" in lowered or "container name" in lowered or lowered.startswith("name "):
            continue
        columns = _toolbox_columns(stripped)
        fallback = stripped.split()
        if not fallback:
            continue
        has_id = bool(re.fullmatch(r"[a-fA-F0-9]{12,64}", fallback[0]))
        candidate = columns[1] if has_id and len(columns) >= 2 else (fallback[1] if has_id and len(fallback) > 1 else (columns[0] if columns else fallback[0]))
        if _normalized_name(candidate, {}) is None:
            malformed = True
            continue
        names.add(candidate)
    return names, malformed


def _identity(context: Mapping[str, Any], key: str) -> str | None:
    value = context.get(key)
    return value if isinstance(value, str) and value else None


def _rules(context: Mapping[str, Any]) -> dict[str, Any] | None:
    value = context.get("rules")
    return value if isinstance(value, dict) else None


def _quadlet_content_is_safe(entry: Mapping[str, Any], context: Mapping[str, Any]) -> bool:
    text = entry.get("content")
    if not isinstance(text, str) or "\x00" in text or len(text.encode("utf-8")) > 1_048_576:
        return False
    findings = audit_value(
        text,
        rules=_rules(context),
        source_username=_identity(context, "source_username"),
        source_hostname=_identity(context, "source_hostname"),
    )
    if findings:
        return False
    section: str | None = None
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith(("#", ";")):
            return False
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1]
            if section not in _QUADLET_SECTIONS:
                return False
            continue
        if section is None or "=" not in line:
            return False
        key, value = (part.strip() for part in line.split("=", 1))
        if _FORBIDDEN_QUADLET_KEY_RE.fullmatch(key) or key not in _QUADLET_KEYS.get(section, set()):
            return False
        if key == "Image":
            if _image_ref(value.replace("{{FEDORA_VERSION}}", "45")) is None:
                # Only known public base registries are allowed. The version
                # placeholder is accepted without pinning the source release.
                return False
        elif key == "ContainerName":
            if not _NAME_RE.fullmatch(value):
                return False
        elif not _SAFE_UNIT_VALUE_RE.fullmatch(value):
            return False
    return True


def _normalize_quadlet_entry(entry: Mapping[str, Any], context: Mapping[str, Any]) -> dict[str, Any] | None:
    text = entry.get("content")
    if not isinstance(text, str):
        return None
    try:
        text = sanitize_text(
            text,
            home=context.get("home") if isinstance(context.get("home"), (str, os.PathLike)) else "/",
            fedora_version=context.get("source_fedora_version"),
            rules=_rules(context),
            source_username=_identity(context, "source_username"),
            source_hostname=_identity(context, "source_hostname"),
        )
    except (SanitizationError, TypeError, ValueError):
        return None
    release = context.get("source_fedora_version")
    if isinstance(release, (str, int)) and not isinstance(release, bool) and re.fullmatch(r"\d+(?:\.\d+)?", str(release)):
        text = re.sub(rf":{re.escape(str(release))}(?=\s|$)", ":{{FEDORA_VERSION}}", text)
    text = "\n".join(
        line for line in text.splitlines()
        if line.strip() and not line.lstrip().startswith(("#", ";"))
    ) + "\n"
    normalized = {**entry, "content": text}
    return normalized if _quadlet_content_is_safe(normalized, context) else None


def collect(context: Mapping[str, Any]) -> tuple[dict[str, Any], int, str]:
    """Collect only list-level container declarations and safe Quadlet text."""
    payload: dict[str, Any] = {"distrobox": [], "toolbox": [], "quadlets": []}
    if not _settings(context).get("enabled", True):
        return payload, _STATUS_SKIPPED, "Module conteneurs désactivé."

    attempts = 0
    failures = 0
    partial = False
    distrobox = _tool_available(context, "distrobox") if _settings(context).get("collect_distrobox_declarations", True) else False
    if distrobox:
        attempts += 1
        result = _run(context, ["distrobox", "list", "--no-color"])
        if result.returncode == 0:
            payload["distrobox"], malformed = _distrobox_rows(result.stdout, context)
            partial |= malformed
        else:
            failures += 1

    toolbox = _tool_available(context, "toolbox") if _settings(context).get("collect_toolbox_declarations", True) else False
    if toolbox:
        attempts += 1
        result = _run(context, ["toolbox", "list", "--containers"])
        if result.returncode == 0:
            payload["toolbox"], malformed = _toolbox_rows(result.stdout, context)
            partial |= malformed
        else:
            failures += 1

    configured_paths = (
        _allowed_quadlet_paths(context)
        if _settings(context).get("collect_quadlet_text_config", True)
        else []
    )
    partial |= _quadlet_policy_incomplete(context)
    if configured_paths:
        home, sync_path, rules_path = _paths(context)
        if home is None:
            partial = True
        else:
            attempts += 1
            skipped: list[tuple[str, str]] = []
            try:
                files = collect_allowed_files(
                    home,
                    allowlist=configured_paths,
                    sync_path=sync_path,
                    rules_path=rules_path,
                    source_username=_identity(context, "source_username"),
                    source_hostname=_identity(context, "source_hostname"),
                    on_skip=lambda path, reason: skipped.append((path, reason)),
                )
                safe_files = [
                    normalized
                    for entry in files
                    if (normalized := _normalize_quadlet_entry(entry, context)) is not None
                ]
                payload["quadlets"] = safe_files
                partial |= bool(skipped) or len(safe_files) != len(files)
            except (OSError, ValueError, TypeError, DotfileEngineError):
                partial = True
    if attempts == 0 and not partial:
        return payload, _STATUS_SKIPPED, "Aucun outil ou chemin Quadlet allowlisté disponible."
    if failures or partial:
        return payload, _STATUS_PARTIAL, "Inventaire des conteneurs incomplet; les contenus, images, volumes et variables sont exclus."
    return payload, 0, "Déclarations utilisateur collectées; aucun conteneur ni stockage n’a été inspecté."


def _validate_declarations(payload: Mapping[str, Any]) -> tuple[list[dict[str, str]], list[dict[str, str]], list[dict[str, Any]]]:
    if set(payload) - {"distrobox", "toolbox", "quadlets"}:
        raise ValueError("unsupported field")
    distrobox: list[dict[str, str]] = []
    toolbox: list[dict[str, str]] = []
    quadlets: list[dict[str, Any]] = []
    for key, destination in (("distrobox", distrobox), ("toolbox", toolbox)):
        raw = payload.get(key, [])
        if not isinstance(raw, list):
            raise ValueError("invalid declaration list")
        seen: set[str] = set()
        for item in raw:
            if not isinstance(item, Mapping) or set(item) - {"name", "image"}:
                raise ValueError("invalid declaration")
            name = item.get("name")
            image = _image_ref(item.get("image"))
            if not isinstance(name, str) or not _NAME_RE.fullmatch(name) or image is None or name in seen:
                raise ValueError("invalid declaration")
            seen.add(name)
            destination.append({"name": name, "image": image})
    raw_files = payload.get("quadlets", [])
    if not isinstance(raw_files, list):
        raise ValueError("invalid Quadlet list")
    for entry in raw_files:
        if not isinstance(entry, Mapping) or set(entry) - {"path", "content", "mode"}:
            raise ValueError("invalid Quadlet")
        path = entry.get("path")
        if not isinstance(path, str) or path not in _allowed_quadlet_paths({"sync": {"modules": {"containers": {"quadlet_file_allow": [path]}}}}):
            raise ValueError("invalid Quadlet path")
        if entry.get("mode", 0o600) not in {0o600, 0o644} or not _quadlet_content_is_safe(entry, {}):
            raise ValueError("unsafe Quadlet")
        quadlets.append({"path": path, "content": entry["content"], "mode": entry.get("mode", 0o600)})
    if len({entry["path"] for entry in quadlets}) != len(quadlets):
        raise ValueError("duplicate Quadlet")
    return distrobox, toolbox, quadlets


def apply(payload: Mapping[str, Any], context: Mapping[str, Any]) -> tuple[int, str]:
    """Restore allowlisted Quadlets and safe container declarations idempotently."""
    if not isinstance(payload, Mapping):
        return 1, "Manifeste conteneurs invalide."
    settings = _settings(context)
    if not settings.get("enabled", True):
        return _STATUS_SKIPPED, "Module conteneurs désactivé sur la cible."
    try:
        distroboxes, toolboxes, quadlets = _validate_declarations(payload)
    except (TypeError, ValueError):
        return 1, "Déclaration de conteneur invalide ou non autorisée."
    home, sync_path, rules_path = _paths(context)
    results: list[dict[str, Any]] = []
    failures = 0
    unsupported = 0
    dry_run = bool(context.get("dry_run", False))

    if quadlets and not settings.get("collect_quadlet_text_config", True):
        return 1, "Quadlet non autorisé par la configuration du module."
    if distroboxes and not settings.get("collect_distrobox_declarations", True):
        return 1, "Déclarations Distrobox non autorisées par la configuration du module."
    if toolboxes and not settings.get("collect_toolbox_declarations", True):
        return 1, "Déclarations Toolbox non autorisées par la configuration du module."

    if quadlets:
        if home is None:
            unsupported += len(quadlets)
        else:
            try:
                results = apply_files(
                    quadlets,
                    home,
                    backup_root=context.get("backup_root"),
                    dry_run=dry_run,
                    allowlist=_allowed_quadlet_paths(context),
                    sync_path=sync_path,
                    rules_path=rules_path,
                    fedora_version=context.get("target_fedora_version"),
                )
                failures += sum(item.get("status") == "FAILED" for item in results)
            except (OSError, ValueError, TypeError, DotfileEngineError):
                return 1, "Quadlet refusé par les contrôles de chemin ou de contenu."

    plans: list[tuple[str, dict[str, str]]] = [("distrobox", item) for item in distroboxes]
    plans.extend(("toolbox", item) for item in toolboxes)
    if dry_run:
        plan_count = len(plans) + sum(item.get("status", "").startswith("WOULD_") for item in results)
        return 0, f"Simulation : {plan_count} changement(s) planifié(s), aucune écriture ni commande de création."

    for kind, item in plans:
        executable = kind if _tool_available(context, kind) else None
        if executable is None:
            # An optional target tool can be absent without making another
            # available family fail. If every requested tool is absent, the
            # module returns SKIPPED below.
            continue
        image = item["image"].replace("{{FEDORA_VERSION}}", str(context.get("target_fedora_version") or ""))
        if not _image_ref(image):
            unsupported += 1
            continue
        list_argv = ["distrobox", "list", "--no-color"] if kind == "distrobox" else ["toolbox", "list", "--containers"]
        listing = _run(context, list_argv)
        if listing.returncode != 0:
            failures += 1
            continue
        if kind == "distrobox":
            existing_names, malformed = _distrobox_names(listing.stdout)
            if malformed:
                failures += 1
                continue
        else:
            existing_names, malformed = _toolbox_names(listing.stdout)
            if malformed:
                failures += 1
                continue
        if item["name"] in existing_names:
            continue
        if kind == "distrobox":
            argv = ["distrobox", "create", "--name", item["name"], "--image", image, "--yes"]
        else:
            argv = ["toolbox", "create", "--assumeyes", "--container", item["name"], "--image", image]
        result = _run(context, argv, timeout=600)
        if result.returncode not in {0}:
            failures += 1

    changed_quadlets = any(item.get("status") == "APPLIED" for item in results)
    if changed_quadlets:
        if not _tool_available(context, "systemctl"):
            failures += 1
        else:
            reload_result = _run(context, ["systemctl", "--user", "daemon-reload"])
            if reload_result.returncode != 0:
                failures += 1
    requested_tools = {kind for kind, _item in plans}
    available_tools = {kind for kind in requested_tools if _tool_available(context, kind)}
    has_quadlet_work = bool(results) or bool(quadlets and home is not None)
    if not available_tools and not has_quadlet_work and not failures and not unsupported:
        return _STATUS_SKIPPED, "Aucun outil conteneur demandé n’est disponible sur la cible."
    if failures or unsupported:
        return _STATUS_PARTIAL, f"Restauration partielle : {failures} échec(s), {unsupported} déclaration(s) non restaurée(s)."
    count = len(plans) + sum(item.get("status") in {"APPLIED", "UNCHANGED"} for item in results)
    return 0, f"{count} déclaration(s) vérifiée(s); restauration idempotente terminée."


if __name__ == "__main__":
    raise SystemExit("Ce module est lancé par l’orchestrateur Sava.")
