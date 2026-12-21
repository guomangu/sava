#!/usr/bin/env python3
"""Allowlisted GNOME dconf and extension state import/export."""

from __future__ import annotations

import getpass
import os
import re
import socket
import stat
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any, Mapping


_ROOT = Path(__file__).resolve().parents[2]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from scripts.lib.sanitizer import SanitizationError, audit_value, sanitize_text  # noqa: E402
from scripts.lib.policy_config import PolicyConfigError, load_sync_config  # noqa: E402

try:
    from scripts.lib.gnome_ext_installer import install_extension
except ImportError:  # Parent may integrate files independently; extension step is then partial.
    install_extension = None  # type: ignore[assignment]

try:
    from scripts.lib.gnome_ext_installer import DIAGNOSTICS
except ImportError:
    DIAGNOSTICS = {}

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
        config = load_sync_config(_ROOT / "config" / "sync.toml")
    except PolicyConfigError:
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
        config = load_sync_config(_ROOT / "config" / "sync.toml")
        section = config.get("modules", {}).get("gnome", {})
        prefixes = section.get("dconf_allow_prefixes", []) if isinstance(section, dict) else []
        return tuple(
            item for item in prefixes
            if isinstance(item, str) and item.startswith("/org/gnome/") and item.endswith("/")
        )
    except PolicyConfigError:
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


def _private_backup_dirfd_supported() -> bool:
    """Return whether the required Unix no-follow dirfd operations exist."""

    if any(not hasattr(os, flag) for flag in ("O_NOFOLLOW", "O_DIRECTORY", "O_NONBLOCK")):
        return False
    required = (os.open, os.mkdir, os.stat, os.unlink)
    return (
        all(function in getattr(os, "supports_dir_fd", set()) for function in required)
        and os.stat in getattr(os, "supports_follow_symlinks", set())
        and callable(getattr(os, "fchmod", None))
        and callable(getattr(os, "fstat", None))
        and callable(getattr(os, "fsync", None))
        and callable(getattr(os, "write", None))
    )


def _private_backup_directory_flags() -> int:
    return os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)


def _open_private_backup_home(home: Path) -> int:
    """Open HOME one component at a time, refusing symlinks in its path."""

    descriptor = os.open("/", _private_backup_directory_flags())
    try:
        for component in home.parts[1:]:
            next_descriptor = os.open(
                component,
                _private_backup_directory_flags(),
                dir_fd=descriptor,
            )
            try:
                os.close(descriptor)
            except BaseException:
                try:
                    os.close(next_descriptor)
                except OSError:
                    pass
                raise
            descriptor = next_descriptor
        return descriptor
    except BaseException:
        try:
            os.close(descriptor)
        except OSError:
            pass
        raise


def _open_private_backup_directory(root_fd: int, components: tuple[str, ...]) -> int:
    """Walk/create backup directories relative to an already-open directory."""

    descriptor = os.dup(root_fd)
    try:
        for index, component in enumerate(components):
            created = False
            try:
                next_descriptor = os.open(
                    component,
                    _private_backup_directory_flags(),
                    dir_fd=descriptor,
                )
            except FileNotFoundError:
                try:
                    os.mkdir(component, 0o700, dir_fd=descriptor)
                    created = True
                except FileExistsError:
                    # A concurrent creator is accepted only if openat below
                    # confirms that it is a real, non-symlink directory.
                    pass
                next_descriptor = os.open(
                    component,
                    _private_backup_directory_flags(),
                    dir_fd=descriptor,
                )
            try:
                if created or index == len(components) - 1:
                    os.fchmod(next_descriptor, 0o700)
                os.close(descriptor)
            except BaseException:
                try:
                    os.close(next_descriptor)
                except OSError:
                    pass
                raise
            descriptor = next_descriptor
        return descriptor
    except BaseException:
        try:
            os.close(descriptor)
        except OSError:
            pass
        raise


def _save_private_backup(context: Mapping[str, Any], contents: str) -> bool:
    try:
        encoded = contents.encode("utf-8")
    except (AttributeError, UnicodeError):
        return False
    if len(encoded) > 5_000_000 or not _private_backup_dirfd_supported():
        return False
    home = context.get("home")
    backup_root = context.get("backup_root", context.get("backup_dir"))
    if not isinstance(home, (str, os.PathLike)):
        return False
    try:
        home_path = Path(os.path.abspath(os.fspath(home)))
        if not isinstance(backup_root, (str, os.PathLike)):
            backup_root = home_path / ".local" / "state" / "sava" / "backups"
        raw_backup_path = Path(backup_root)
        if not raw_backup_path.is_absolute():
            raw_backup_path = home_path / raw_backup_path
        backup_path = Path(os.path.abspath(os.fspath(raw_backup_path)))
        backup_path.relative_to(home_path)
        relative_components = backup_path.relative_to(home_path).parts + ("gnome",)
    except ValueError:
        return False
    except (OSError, TypeError):
        return False
    if any(component in {"", ".", ".."} for component in relative_components):
        return False

    home_fd: int | None = None
    target_dir_fd: int | None = None
    file_fd: int | None = None
    filename = f"dconf-before-{time.time_ns()}.ini"
    created_identity: tuple[int, int] | None = None
    created = False
    complete = False
    try:
        home_fd = _open_private_backup_home(home_path)
        target_dir_fd = _open_private_backup_directory(home_fd, relative_components)

        # Refuse any pre-existing entry, including symlinks and non-regular
        # files. O_EXCL below closes the check/open race without following it.
        try:
            os.stat(filename, dir_fd=target_dir_fd, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            return False

        flags = (
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | os.O_NOFOLLOW
            | os.O_NONBLOCK
            | getattr(os, "O_CLOEXEC", 0)
        )
        file_fd = os.open(filename, flags, 0o600, dir_fd=target_dir_fd)
        created = True
        metadata = os.fstat(file_fd)
        created_identity = (metadata.st_dev, metadata.st_ino)
        if not stat.S_ISREG(metadata.st_mode):
            raise OSError("backup target is not a regular file")
        os.fchmod(file_fd, 0o600)

        offset = 0
        while offset < len(encoded):
            written = os.write(file_fd, encoded[offset:])
            if written <= 0:
                raise OSError("short backup write")
            offset += written
        os.fsync(file_fd)
        os.close(file_fd)
        file_fd = None

        # The contents are durable before the backup is considered usable.
        # Directory fsync is best effort because some filesystems reject it.
        try:
            os.fsync(target_dir_fd)
        except OSError:
            pass
        complete = True
        return True
    except (OSError, TypeError, ValueError):
        return False
    finally:
        if created and not complete and target_dir_fd is not None:
            try:
                # Only remove the entry if it still names the inode created
                # by this operation; never unlink an unverified replacement.
                current = os.stat(filename, dir_fd=target_dir_fd, follow_symlinks=False)
                if created_identity == (current.st_dev, current.st_ino):
                    os.unlink(filename, dir_fd=target_dir_fd)
            except OSError:
                pass
        if file_fd is not None:
            try:
                os.close(file_fd)
            except OSError:
                pass
        if target_dir_fd is not None:
            try:
                os.close(target_dir_fd)
            except OSError:
                pass
        if home_fd is not None:
            try:
                os.close(home_fd)
            except OSError:
                pass


def _shell_version(context: Mapping[str, Any]) -> str | None:
    supplied = context.get("target_gnome_shell_version")
    if isinstance(supplied, str) and re.fullmatch(r"[0-9]{1,3}(?:\.[0-9]{1,3})?", supplied):
        return supplied
    result = _run(context, ["gnome-shell", "--version"])
    if result.returncode != 0:
        return None
    match = _SHELL_VERSION_RE.fullmatch(result.stdout.strip())
    return match.group("version") if match else None


def _queue_extension_states(context: Mapping[str, Any], pending: dict[str, bool]) -> bool:
    """Schedule freshly installed extensions that Shell discovers at next login."""
    plans = []
    for key, enabled in (("disabled-extensions", False), ("enabled-extensions", True)):
        get = ["gsettings", "get", "org.gnome.shell", key]
        result = _run(context, get)
        raw = result.stdout.strip()
        # Parse only the simple GVariant string array emitted for extension IDs.
        # Refuse unfamiliar syntax rather than dropping unrelated local IDs.
        if result.returncode or len(raw) > 65536:
            return False
        array = raw.removeprefix("@as ")
        if not array.startswith("[") or not array.endswith("]"):
            return False
        values = [] if array == "[]" else [part.strip() for part in array[1:-1].split(",")]
        if any(not re.fullmatch(r"'[A-Za-z0-9@_.+-]+'", part) for part in values):
            return False
        current = [part[1:-1] for part in values]
        desired = [item for item in current if pending.get(item, enabled) == enabled]
        desired.extend(item for item, state in pending.items() if state == enabled and item not in current)
        if current != desired:
            plans.append((get, raw, repr(desired)))

    for get, raw, value in plans:
        check = _run(context, get)
        if check.returncode or check.stdout.strip() != raw:
            return False
        if _run(context, ["gsettings", "set", *get[2:], value]).returncode:
            return False
    return True


def apply(payload: Mapping[str, Any], context: Mapping[str, Any]) -> tuple[int, str]:
    """Apply allowlisted GNOME settings/extensions after private backup."""
    diagnostics: list[tuple[int, str]] = []
    if isinstance(context, dict):
        context["gnome_diagnostics"] = diagnostics
    if not isinstance(payload, Mapping):
        return 1, "invalid GNOME manifest"
    if set(payload) - {"dconf", "extensions"}:
        return 1, "unknown GNOME manifest fields"
    if not _has_gui(context):
        if context.get("no_gui") or not (payload.get("extensions") or payload.get("dconf")):
            return 10, "no active GNOME session"
        return 20, "Session GNOME absente. Relancer ./import.sh --only gnome dans une session GNOME."
    try:
        dconf_pairs = _parse_dconf_payload(payload.get("dconf", ""), context)
    except (ValueError, UnicodeError):
        return 1, "invalid or unsafe dconf manifest"
    extensions_raw = payload.get("extensions", [])
    if not isinstance(extensions_raw, list):
        return 1, "invalid GNOME extension manifest"
    extensions: list[tuple[int, str, bool]] = []
    invalid_extensions = 0
    for position, item in enumerate(extensions_raw, 1):
        if not isinstance(item, Mapping) or set(item) - {"uuid", "enabled"}:
            diagnostics.append((position, "Entrée invalide"))
            invalid_extensions += 1
            continue
        uuid = item.get("uuid")
        if not isinstance(uuid, str) or not _UUID_RE.fullmatch(uuid) or not isinstance(item.get("enabled"), bool):
            diagnostics.append((position, "Entrée invalide"))
            invalid_extensions += 1
            continue
        extensions.append((position, uuid, item["enabled"]))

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

    summary = f"{applied_keys}/{len(dconf_pairs)} clés dconf appliquées"
    if not backup_ok:
        return 20, "GNOME restore incomplete. Sauvegarde dconf impossible, aucune modification."
    if not extensions:
        return (20 if partial else 0), summary + (f", {invalid_extensions} extensions invalides" if invalid_extensions else "")
    version = _shell_version(context)
    if version is None or install_extension is None:
        return 20, summary + ". GNOME Shell ou installateur indisponible."
    installed = _run(context, ["gnome-extensions", "list"])
    if installed.returncode:
        return 20, summary + ". Session GNOME Shell inaccessible. Relancer ./import.sh --only gnome dans GNOME."
    known = set(_valid_uuid_list(installed.stdout))
    pending = {}
    verified = 0
    successes = []
    for position, uuid, enabled in extensions:
        code, reason = install_extension(
            uuid, version, enabled=enabled, command_runner=context.get("run_command"),
            opener=context.get("extension_opener"),
        )
        if code == 0 or (code == 20 and reason == "extension installed; activation pending"):
            successes.append((position, uuid, enabled))
        else:
            # Never report command output, an extension ID or an untrusted error.
            safe_reason = reason if isinstance(reason, str) and reason in DIAGNOSTICS else "Erreur inconnue"
            diagnostics.append((position, safe_reason))

    active = _run(context, ["gnome-extensions", "list", "--active"])
    disabled = _run(context, ["gnome-extensions", "list", "--disabled"])
    active_ids = set(_valid_uuid_list(active.stdout)) if not active.returncode else set()
    disabled_ids = set(_valid_uuid_list(disabled.stdout)) if not disabled.returncode else set()
    for position, uuid, enabled in successes:
        if uuid in (active_ids if enabled else disabled_ids):
            verified += 1
        elif (active if enabled else disabled).returncode:
            diagnostics.append((position, "Commande de vérification indisponible"))
        elif uuid not in known:
            pending[uuid] = enabled
        else:
            diagnostics.append((position, "Extension inactive" if enabled else "Désactivation non confirmée"))

    summary = f"Shell {version}, {summary}, {verified}/{len(extensions_raw)} extensions vérifiées"
    diagnostics.sort()
    labels = {**DIAGNOSTICS, "Commande de vérification indisponible": "vérification"}
    counts = Counter(labels.get(reason, reason) for _, reason in diagnostics)
    if counts:
        summary += f", {len(diagnostics)} échecs"
    if pending:
        if _queue_extension_states(context, pending):
            summary += f", {len(pending)} en attente de reconnexion"
        else:
            summary += ". Après reconnexion relancer ./import.sh --only gnome"
    if any(enabled for _, _, enabled in extensions):
        switch = _run(context, ["gsettings", "get", "org.gnome.shell", "disable-user-extensions"])
        if switch.returncode == 0 and switch.stdout.strip() == "true":
            partial = True
            summary += ". Extensions désactivées globalement dans GNOME"
    for category, count in counts.most_common():
        item = f", {category}: {count}"
        if len(summary) + len(item) >= 240:
            break
        summary += item
    return (20 if partial or verified != len(extensions) else 0), summary
