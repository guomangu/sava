#!/usr/bin/env python3
"""Flatpak app/remote inventory that keeps installation scope explicit."""

from __future__ import annotations

import ipaddress
import re
import shutil
import subprocess
import tomllib
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import unquote, urlsplit


_ROOT = Path(__file__).resolve().parents[2]
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,80}$")
_APP_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_-]*(?:\.[A-Za-z0-9_][A-Za-z0-9_-]*)+$")
_MAX_URL_LENGTH = 2048


def _enabled() -> bool:
    try:
        with (_ROOT / "config" / "sync.toml").open("rb") as stream:
            config = tomllib.load(stream)
    except (OSError, tomllib.TOMLDecodeError):
        return False
    section = config.get("modules", {}).get("flatpak", {})
    return bool(section.get("enabled", True)) if isinstance(section, dict) else False


def _permission_overrides_requested(context: Mapping[str, Any]) -> bool:
    sync = context.get("sync", {})
    modules = sync.get("modules", {}) if isinstance(sync, Mapping) else {}
    section = modules.get("flatpak", {}) if isinstance(modules, Mapping) else {}
    return isinstance(section, Mapping) and section.get("collect_permission_overrides") is True


def _available(context: Mapping[str, Any]) -> bool:
    override = context.get("available_tools")
    if isinstance(override, Mapping):
        return override.get("flatpak") is True
    return shutil.which("flatpak") is not None


def _run(
    context: Mapping[str, Any],
    argv: list[str],
    *,
    privileged: bool = False,
    timeout: int = 60,
) -> subprocess.CompletedProcess[str]:
    runner = context.get("run_command")
    if not callable(runner):
        return subprocess.CompletedProcess(argv, 127, "", "")
    try:
        result = runner(argv, privileged=privileged, timeout=timeout)
    except (OSError, subprocess.SubprocessError, TimeoutError):
        return subprocess.CompletedProcess(argv, 1, "", "")
    return subprocess.CompletedProcess(
        argv,
        getattr(result, "returncode", 1) if isinstance(getattr(result, "returncode", 1), int) else 1,
        getattr(result, "stdout", "") if isinstance(getattr(result, "stdout", ""), str) else "",
        getattr(result, "stderr", "") if isinstance(getattr(result, "stderr", ""), str) else "",
    )


def _safe_remote_url(value: str) -> str | None:
    if not value or len(value) > _MAX_URL_LENGTH or any(char.isspace() for char in value):
        return None
    try:
        parsed = urlsplit(value)
        host = parsed.hostname
        if (
            parsed.scheme.casefold() != "https"
            or not host
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
            or parsed.port not in {None, 443}
            or "@" in parsed.netloc
        ):
            return None
        if re.search(
            r"(?i)(?:access[_-]?token|api[_-]?key|auth(?:entication)?|credential|password|secret)",
            unquote(parsed.path),
        ):
            return None
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            normalized_host = host.rstrip(".").casefold()
            if "." not in normalized_host or normalized_host.endswith((".local", ".localhost", ".internal")):
                return None
            if not re.fullmatch(r"[A-Za-z0-9.-]+", normalized_host):
                return None
        else:
            if not ip.is_global:
                return None
    except ValueError:
        return None
    return value


def _columns(text: str, count: int) -> list[list[str]]:
    rows: list[list[str]] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or set(stripped) <= {"-", "="}:
            continue
        if "\t" in line:
            cells = [part.strip() for part in line.rstrip().split("\t")]
        else:
            cells = [part.strip() for part in re.split(r"\s{2,}", stripped, maxsplit=count - 1)]
            if len(cells) < count:
                cells = stripped.split(None, count - 1)
        if len(cells) >= count:
            rows.append(cells[:count])
    return rows


def _remote_rows(text: str, scope: str) -> list[dict[str, str]]:
    rows: dict[str, dict[str, str]] = {}
    for name, url in _columns(text, 2):
        if name.casefold() in {"name", "remote", "remote name"} or not _NAME_RE.fullmatch(name):
            continue
        safe_url = _safe_remote_url(url)
        if safe_url is None:
            # Do not export URLs with credentials, private hosts, query strings,
            # or unsupported schemes; those remotes stay informationally absent.
            continue
        rows[name] = {"name": name, "url": safe_url, "scope": scope}
    return [rows[name] for name in sorted(rows)]


def _app_rows(text: str, scope: str) -> list[dict[str, str]]:
    rows: dict[str, dict[str, str]] = {}
    for app_id, origin in _columns(text, 2):
        if app_id.casefold() in {"application", "application id", "ref"} or not _APP_RE.fullmatch(app_id):
            continue
        entry = {"id": app_id, "scope": scope}
        if origin not in {"", "-", "(unknown)"} and _NAME_RE.fullmatch(origin):
            entry["remote"] = origin
        rows[app_id] = entry
    return [rows[app_id] for app_id in sorted(rows)]


def _collect_scope(context: Mapping[str, Any], scope: str) -> tuple[list[dict[str, str]], list[dict[str, str]], bool]:
    flag = "--user" if scope == "user" else "--system"
    # Inventory commands are read-only and must not invoke sudo.
    privileged = False
    remotes = _run(context, ["flatpak", "remotes", flag, "--columns=name,url"], privileged=privileged)
    apps = _run(context, ["flatpak", "list", "--app", flag, "--columns=application,origin"], privileged=privileged)
    if remotes.returncode != 0 and apps.returncode != 0:
        return [], [], False
    remote_rows = _remote_rows(remotes.stdout, scope) if remotes.returncode == 0 else []
    app_rows = _app_rows(apps.stdout, scope) if apps.returncode == 0 else []
    return remote_rows, app_rows, remotes.returncode == 0 and apps.returncode == 0


def collect(context: Mapping[str, Any]) -> tuple[dict[str, Any], int, str]:
    """List installed Flatpak apps/remotes by scope without reading app data."""
    if not _enabled():
        return {"remotes": [], "apps": [], "permission_overrides": []}, 10, "module disabled"
    if not callable(context.get("run_command")):
        return {"remotes": [], "apps": [], "permission_overrides": []}, 10, "Flatpak unavailable"

    remotes: list[dict[str, str]] = []
    apps: list[dict[str, str]] = []
    partial = _permission_overrides_requested(context)
    any_available = False
    for scope in ("user", "system"):
        scope_remotes, scope_apps, complete = _collect_scope(context, scope)
        if complete:
            any_available = True
        else:
            # System inventory needs read-only privileges on some installations;
            # failure is summarized without exposing command output.
            partial = True
        remotes.extend(scope_remotes)
        apps.extend(scope_apps)
    remotes = sorted(remotes, key=lambda item: (item["scope"], item["name"]))
    apps = sorted(apps, key=lambda item: (item["scope"], item["id"]))
    payload = {
        "remotes": remotes,
        "apps": apps,
        # Override files can contain absolute machine paths and broad access
        # grants. This J2 collector deliberately does not read them.
        "permission_overrides": [],
    }
    if not any_available:
        if _available(context):
            return payload, 20, "Flatpak commands failed; inventory unavailable"
        return payload, 10, "Flatpak unavailable; inventory skipped"
    detail = f"{len(apps)} apps and {len(remotes)} safe remotes; permission overrides skipped for safety"
    if partial:
        if _permission_overrides_requested(context):
            detail += "; permission override collection is not supported by policy"
        if any_available and not _permission_overrides_requested(context):
            detail += "; some scopes unavailable"
        return payload, 20, detail
    # Permission overrides are deliberately omitted: the command can encode
    # host paths and broaden sandbox access. Their intentional omission is not
    # a failed inventory when both app/remotes scopes were collected.
    return payload, 0, detail


def _valid_payload(payload: Mapping[str, Any]) -> tuple[list[dict[str, str]], list[dict[str, str]]]:
    if set(payload) - {"remotes", "apps", "permission_overrides"}:
        raise ValueError("unknown Flatpak module fields")
    overrides = payload.get("permission_overrides", [])
    if not isinstance(overrides, list) or overrides:
        raise ValueError("unsupported Flatpak permission overrides")
    remotes: dict[tuple[str, str], dict[str, str]] = {}
    apps: dict[tuple[str, str], dict[str, str]] = {}
    raw_remotes = payload.get("remotes", [])
    raw_apps = payload.get("apps", [])
    if not isinstance(raw_remotes, list) or not isinstance(raw_apps, list):
        raise ValueError("invalid Flatpak manifest")
    for item in raw_remotes:
        if not isinstance(item, dict):
            raise ValueError("invalid Flatpak remote")
        if set(item) - {"name", "scope", "url"}:
            raise ValueError("unknown Flatpak remote fields")
        name, scope, url = item.get("name"), item.get("scope"), item.get("url")
        safe_url = _safe_remote_url(url) if isinstance(url, str) else None
        if scope not in {"user", "system"} or not isinstance(name, str) or not _NAME_RE.fullmatch(name) or not safe_url:
            raise ValueError("unsafe Flatpak remote")
        remotes[(scope, name)] = {"name": name, "scope": scope, "url": safe_url}
    for item in raw_apps:
        if not isinstance(item, dict):
            raise ValueError("invalid Flatpak app")
        if set(item) - {"id", "scope", "remote"}:
            raise ValueError("unknown Flatpak app fields")
        app_id, scope, remote = item.get("id"), item.get("scope"), item.get("remote")
        if scope not in {"user", "system"} or not isinstance(app_id, str) or not _APP_RE.fullmatch(app_id):
            raise ValueError("invalid Flatpak app")
        entry = {"id": app_id, "scope": scope}
        if isinstance(remote, str) and _NAME_RE.fullmatch(remote):
            entry["remote"] = remote
        elif remote is not None and remote != "":
            raise ValueError("invalid Flatpak app remote")
        apps[(scope, app_id)] = entry
    return list(remotes.values()), list(apps.values())


def apply(payload: Mapping[str, Any], context: Mapping[str, Any]) -> tuple[int, str]:
    """Restore apps only through already configured remotes in their scope."""
    try:
        remotes, apps = _valid_payload(payload)
    except ValueError:
        return 1, "invalid Flatpak manifest"
    if not callable(context.get("run_command")):
        return 10, "Flatpak unavailable"
    if context.get("dry_run"):
        user_count = sum(item["scope"] == "user" for item in apps)
        system_count = len(apps) - user_count
        detail = f"would check {len(remotes)} declared remotes and restore {len(apps)} apps ({user_count} user, {system_count} system)"
        detail += "; apps whose target remote is missing would be skipped; remotes are never auto-added"
        if context.get("no_sudo") and system_count:
            detail += "; system-scope apps would be skipped because --no-sudo is active"
            return 20, detail
        return 0, detail

    failures = 0
    skipped_system = False
    configured: dict[str, dict[str, str]] = {"user": {}, "system": {}}
    for scope in ("user", "system"):
        system = scope == "system"
        if system and context.get("no_sudo"):
            skipped_system = True
            continue
        flag = "--system" if system else "--user"
        result = _run(
            context,
            ["flatpak", "remotes", flag, "--columns=name,url"],
            privileged=False,
        )
        if result.returncode != 0:
            failures += 1
            continue
        configured[scope] = {item["name"]: item["url"] for item in _remote_rows(result.stdout, scope)}

    # Exported remotes are declarative hints only. Adding one could trust a
    # new GPG signing key, so Sava reports missing sources and never imports
    # their keys or disables Flatpak verification automatically.
    declared_urls = {
        (remote["scope"], remote["name"]): remote["url"]
        for remote in remotes
    }
    missing_declared = any(
        configured[remote["scope"]].get(remote["name"]) != remote["url"]
        for remote in remotes
        if remote["scope"] != "system" or not context.get("no_sudo")
    )
    if missing_declared:
        failures += 1

    for app in apps:
        system = app["scope"] == "system"
        if system and context.get("no_sudo"):
            skipped_system = True
            continue
        remote = app.get("remote")
        if (
            not remote
            or remote not in configured[app["scope"]]
            or declared_urls.get((app["scope"], remote)) != configured[app["scope"]].get(remote)
        ):
            failures += 1
            continue
        flag = "--system" if system else "--user"
        result = _run(
            context,
            ["flatpak", "install", flag, "--noninteractive", "-y", remote, app["id"]],
            privileged=system,
            timeout=max(60, int(context.get("command_timeout", 600))),
        )
        if result.returncode != 0:
            failures += 1
    if failures or skipped_system:
        return 20, "Flatpak restore incomplete; unavailable apps or system permissions may differ"
    return 0, f"{len(remotes)} remotes and {len(apps)} apps processed"
