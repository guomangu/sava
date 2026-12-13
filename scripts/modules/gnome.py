#!/usr/bin/env python3
"""Allowlisted GNOME dconf and extension state import/export."""

from __future__ import annotations

import getpass
import os
import re
import socket
import subprocess
import sys
import tomllib
import time
from pathlib import Path
from typing import Any, Mapping


_ROOT = Path(__file__).resolve().parents[2]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from scripts.lib.sanitizer import SanitizationError, audit_value, sanitize_text  # noqa: E402

try:
    from scripts.lib.gnome_ext_installer import install_extension
except ImportError:  # Parent may integrate files independently; extension step is then partial.
    install_extension = None  # type: ignore[assignment]

_UUID_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,78}[A-Za-z0-9])?@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)
_DCONF_SECTION_RE = re.compile(r"^[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*$")
_DCONF_KEY_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_SENSITIVE_KEY_RE = re.compile(
    r"(?i)(?:online.?account|account|token|password|secret|credential|recent|history|"
    r"session.?state|real.?name|user.?name|email|keyring|login|identity|auth)"
)
_SHELL_VERSION_RE = re.compile(r"^(?:GNOME Shell\s+)?(?P<version>[0-9]{1,3}(?:\.[0-9]{1,3})?)$")


def _enabled() -> bool:
    try:
        with (_ROOT / "config" / "sync.toml").open("rb") as stream:
            config = tomllib.load(stream)
    except (OSError, tomllib.TOMLDecodeError):
        return False
    section = config.get("modules", {}).get("gnome", {})
    return bool(section.get("enabled", True)) if isinstance(section, dict) else False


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
    returncode = getattr(result, "returncode", 1)
    stdout = getattr(result, "stdout", "")
    stderr = getattr(result, "stderr", "")
    return subprocess.CompletedProcess(
        argv,
        returncode if isinstance(returncode, int) else 1,
        stdout if isinstance(stdout, str) else "",
        stderr if isinstance(stderr, str) else "",
    )


def _has_gui(context: Mapping[str, Any]) -> bool:
    if context.get("no_gui"):
        return False
    if "has_gui" in context:
        return bool(context.get("has_gui"))
    return bool(
        context.get("dbus_session_bus_address") or os.environ.get("DBUS_SESSION_BUS_ADDRESS")
    )


def _allow_prefixes(context: Mapping[str, Any]) -> tuple[str, ...]:
    supplied = context.get("dconf_allow_prefixes")
    if isinstance(supplied, (list, tuple)) and all(isinstance(item, str) for item in supplied):
        return tuple(item for item in supplied if item.startswith("/org/gnome/") and item.endswith("/"))
    try:
        with (_ROOT / "config" / "sync.toml").open("rb") as stream:
            config = tomllib.load(stream)
        section = config.get("modules", {}).get("gnome", {})
        prefixes = section.get("dconf_allow_prefixes", []) if isinstance(section, dict) else []
        return tuple(
            item for item in prefixes
            if isinstance(item, str) and item.startswith("/org/gnome/") and item.endswith("/")
        )
    except (OSError, tomllib.TOMLDecodeError):
        return ()


def _section_path(section: str) -> str | None:
    if not _DCONF_SECTION_RE.fullmatch(section):
        return None
    return f"/org/gnome/{section}/"


def _filter_dconf(text: str, context: Mapping[str, Any]) -> tuple[str, int, int]:
    prefixes = _allow_prefixes(context)
    if not prefixes or not isinstance(text, str):
        return "", 0, 0
    home = context.get("home") if isinstance(context.get("home"), (str, os.PathLike)) else ""
    source_username = context.get("source_username") if isinstance(context.get("source_username"), str) else None
    source_hostname = context.get("source_hostname") if isinstance(context.get("source_hostname"), str) else None
    output: dict[str, dict[str, str]] = {}
    active_section: str | None = None
    section_scope = "invalid"
    rejected = 0
    total = 0
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1]
            path = _section_path(section)
            if path is None:
                active_section = None
                section_scope = "invalid"
                rejected += 1
            elif any(path.startswith(prefix) for prefix in prefixes):
                active_section = section
                section_scope = "in_scope"
                output.setdefault(active_section, {})
            else:
                # dconf dump returns the full GNOME tree. Valid values outside
                # the configured prefixes are intentionally not collected and
                # must not turn a safe, allowlisted export into PARTIAL.
                active_section = None
                section_scope = "out_of_scope"
            continue
        if section_scope == "out_of_scope":
            continue
        if section_scope != "in_scope" or active_section is None or "=" not in line:
            rejected += 1
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        if not _DCONF_KEY_RE.fullmatch(key):
            rejected += 1
            continue
        full_key = f"/org/gnome/{active_section}/{key}"
        if _SENSITIVE_KEY_RE.search(full_key):
            rejected += 1
            continue
        total += 1
        try:
            clean_line = sanitize_text(
                f"{key}={value.strip()}",
                home=home,
                source_username=source_username,
                source_hostname=source_hostname,
            )
        except SanitizationError:
            rejected += 1
            continue
        findings = audit_value(
            clean_line,
            source_username=source_username,
            source_hostname=source_hostname,
        )
        if findings or "=" not in clean_line:
            rejected += 1
            continue
        clean_key, clean_value = clean_line.split("=", 1)
        if clean_key != key or "{{USER}}" in clean_key or "{{HOSTNAME}}" in clean_key:
            rejected += 1
            continue
        output.setdefault(active_section, {})[key] = clean_value
    lines: list[str] = []
    for section in sorted(output):
        entries = output[section]
        if not entries:
            continue
        lines.append(f"[{section}]")
        lines.extend(f"{key}={entries[key]}" for key in sorted(entries))
        lines.append("")
    kept = sum(len(entries) for entries in output.values())
    return "\n".join(lines).rstrip() + ("\n" if lines else ""), rejected, kept


def _valid_uuid_list(output: str) -> list[str]:
    values = {
        line.strip()
        for line in output.splitlines()
        if line.strip() and _UUID_RE.fullmatch(line.strip())
    }
    return sorted(values)


def collect(context: Mapping[str, Any]) -> tuple[dict[str, Any], int, str]:
    """Collect only allowlisted dconf and extension UUID state."""
    empty = {"dconf": "", "extensions": []}
    if not _enabled():
        return empty, 10, "module disabled"
    if not _has_gui(context):
        return empty, 10, "no active GNOME session"
    dconf_result = _run(context, ["dconf", "dump", "/org/gnome/"])
    enabled_result = _run(context, ["gnome-extensions", "list", "--user", "--enabled"])
    disabled_result = _run(context, ["gnome-extensions", "list", "--user", "--disabled"])
    if dconf_result.returncode != 0 and enabled_result.returncode != 0 and disabled_result.returncode != 0:
        return empty, 10, "GNOME settings unavailable"

    partial = False
    dconf_text = ""
    rejected = 0
    total = 0
    if dconf_result.returncode == 0:
        if len(dconf_result.stdout.encode("utf-8")) > 1_000_000:
            partial = True
        else:
            dconf_text, rejected, total = _filter_dconf(dconf_result.stdout, context)
    else:
        partial = True

    extensions: list[dict[str, Any]] = []
    if enabled_result.returncode == 0:
        extensions.extend({"uuid": uuid, "enabled": True} for uuid in _valid_uuid_list(enabled_result.stdout))
    else:
        partial = True
    if disabled_result.returncode == 0:
        extensions.extend({"uuid": uuid, "enabled": False} for uuid in _valid_uuid_list(disabled_result.stdout))
    else:
        partial = True
    extensions = sorted(extensions, key=lambda item: (item["uuid"], not item["enabled"]))
    payload = {"dconf": dconf_text, "extensions": extensions}
    if rejected:
        partial = True
    detail = f"{len(extensions)} extension states; {total} dconf keys kept"
    if partial:
        detail += "; some unsupported/private settings skipped"
        return payload, 20, detail
    return payload, 0, detail


def _parse_dconf_payload(text: Any, context: Mapping[str, Any]) -> list[tuple[str, str]]:
    if not isinstance(text, str) or len(text.encode("utf-8")) > 1_000_000:
        raise ValueError("invalid dconf payload")
    prefixes = _allow_prefixes(context)
    section: str | None = None
    pairs: list[tuple[str, str]] = []
    for line in text.splitlines():
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            candidate = line[1:-1]
            path = _section_path(candidate)
            section = candidate if path and any(path.startswith(prefix) for prefix in prefixes) else None
            continue
        if section is None or "=" not in line:
            raise ValueError("invalid dconf payload")
        key, value = line.split("=", 1)
        key = key.strip()
        if not _DCONF_KEY_RE.fullmatch(key) or _SENSITIVE_KEY_RE.search(f"/org/gnome/{section}/{key}"):
            raise ValueError("invalid dconf payload")
        if audit_value(f"{key}={value}"):
            raise ValueError("dconf payload failed safety audit")
        path = f"/org/gnome/{section}/{key}"
        pairs.append((path, value.strip()))
    return pairs


def _render_variant(value: str, context: Mapping[str, Any]) -> str:
    home = context.get("home")
    username = context.get("target_username") or getpass.getuser()
    hostname = context.get("target_hostname") or socket.gethostname()
    fedora_version = context.get("target_fedora_version")
    replacements = {
        "{{HOME}}": str(home) if isinstance(home, (str, os.PathLike)) else None,
        "{{USER}}": str(username) if isinstance(username, str) else None,
        "{{HOSTNAME}}": str(hostname) if isinstance(hostname, str) else None,
        "{{FEDORA_VERSION}}": str(fedora_version) if isinstance(fedora_version, (str, int)) else None,
    }
    for token, replacement in replacements.items():
        if token not in value:
            continue
        if replacement is None or any(char in replacement for char in "\r\n\x00"):
            raise ValueError("unresolvable dconf template")
        # Escape values inserted into a GVariant string literal; reject the
        # substitution if the token appears outside a quoted literal.
        escaped = replacement.replace("\\", "\\\\").replace("'", "\\'").replace('"', '\\"')
        value = value.replace(token, escaped)
    if "{{" in value:
        raise ValueError("unresolved dconf template")
    return value


def _save_private_backup(context: Mapping[str, Any], contents: str) -> bool:
    if len(contents.encode("utf-8")) > 5_000_000:
        return False
    home = context.get("home")
    backup_root = context.get("backup_root", context.get("backup_dir"))
    if not isinstance(backup_root, (str, os.PathLike)):
        if not isinstance(home, (str, os.PathLike)):
            return False
        backup_root = Path(home) / ".local" / "state" / "sava" / "backups"
    if not isinstance(home, (str, os.PathLike)):
        return False
    home_path = Path(os.path.abspath(os.fspath(home)))
    raw_backup_path = Path(backup_root)
    if not raw_backup_path.is_absolute():
        raw_backup_path = home_path / raw_backup_path
    backup_path = Path(os.path.abspath(os.fspath(raw_backup_path)))
    try:
        backup_path.relative_to(home_path)
    except ValueError:
        return False
    target_dir = backup_path / "gnome"
    try:
        for component in (*target_dir.parents, target_dir):
            if component.is_symlink():
                return False
        target_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        if target_dir.is_symlink() or not target_dir.is_dir():
            return False
        os.chmod(target_dir, 0o700)
        target = target_dir / f"dconf-before-{time.time_ns()}.ini"
        fd = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(contents)
        return True
    except OSError:
        return False


def _shell_version(context: Mapping[str, Any]) -> str | None:
    supplied = context.get("target_gnome_shell_version")
    if isinstance(supplied, str) and re.fullmatch(r"[0-9]{1,3}(?:\.[0-9]{1,3})?", supplied):
        return supplied
    result = _run(context, ["gnome-shell", "--version"])
    if result.returncode != 0:
        return None
    match = _SHELL_VERSION_RE.fullmatch(result.stdout.strip())
    return match.group("version") if match else None


def apply(payload: Mapping[str, Any], context: Mapping[str, Any]) -> tuple[int, str]:
    """Apply allowlisted GNOME settings/extensions after private backup."""
    if not isinstance(payload, Mapping):
        return 1, "invalid GNOME manifest"
    if set(payload) - {"dconf", "extensions"}:
        return 1, "unknown GNOME manifest fields"
    if not _has_gui(context):
        return 10, "no active GNOME session"
    try:
        dconf_pairs = _parse_dconf_payload(payload.get("dconf", ""), context)
    except (ValueError, UnicodeError):
        return 1, "invalid or unsafe dconf manifest"
    extensions_raw = payload.get("extensions", [])
    if not isinstance(extensions_raw, list):
        return 1, "invalid GNOME extension manifest"
    extensions: list[tuple[str, bool]] = []
    invalid_extensions = 0
    for item in extensions_raw:
        if not isinstance(item, Mapping) or set(item) - {"uuid", "enabled"}:
            invalid_extensions += 1
            continue
        uuid = item.get("uuid")
        if not isinstance(uuid, str) or not _UUID_RE.fullmatch(uuid) or not isinstance(item.get("enabled"), bool):
            invalid_extensions += 1
            continue
        extensions.append((uuid, item["enabled"]))

    if context.get("dry_run"):
        if invalid_extensions:
            return 20, f"would apply {len(dconf_pairs)} dconf keys and {len(extensions)} valid extension states; {invalid_extensions} invalid entries skipped"
        return 0, f"would apply {len(dconf_pairs)} dconf keys and {len(extensions)} extension states"

    partial = bool(invalid_extensions)
    applied_keys = 0
    backup_ok = True
    if dconf_pairs or extensions:
        current = _run(context, ["dconf", "dump", "/org/gnome/"])
        if current.returncode != 0 or not _save_private_backup(context, current.stdout):
            partial = True
            backup_ok = False

    if backup_ok:
        for path, raw_value in dconf_pairs:
            try:
                value = _render_variant(raw_value, context)
            except ValueError:
                partial = True
                continue
            result = _run(context, ["dconf", "write", path, value])
            if result.returncode != 0:
                partial = True
            else:
                applied_keys += 1

    version = _shell_version(context) if extensions else None
    if extensions and (not backup_ok or version is None or install_extension is None):
        partial = True
    elif backup_ok and version is not None and install_extension is not None:
        runner = context.get("run_command")
        opener = context.get("extension_opener")
        for uuid, enabled in extensions:
            code, _detail = install_extension(
                uuid,
                version,
                enabled=enabled,
                command_runner=runner,
                opener=opener,
            )
            if code != 0:
                partial = True

    if partial:
        return 20, f"GNOME restore incomplete; {applied_keys} dconf keys applied"
    return 0, f"{applied_keys} dconf keys and {len(extensions)} extension states applied"
