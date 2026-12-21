#!/usr/bin/env python3
"""Allowlisted text configuration collection and reversible deployment.

This module is deliberately small and stdlib-only. It does not recursively
search a home directory: callers can only read paths named in sync.toml, and
both collection and import reject unsafe paths before opening or writing them.
"""

from __future__ import annotations

import errno
import fnmatch
import os
import re
import secrets
import socket
import stat
from datetime import datetime
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Mapping, Sequence

try:
    from .json_safety import parse_json_bytes, read_bounded_regular_file
    from .sanitizer import (
        SanitizationError,
        audit_value,
        load_rules,
        sanitize_text,
    )
    from .policy_config import PolicyConfigError, PolicyConfigMissing, load_sync_config
    from .mise_config import MiseConfigError, sanitize_mise_config
except ImportError:  # Running the file directly from scripts/lib.
    from json_safety import parse_json_bytes, read_bounded_regular_file
    from sanitizer import SanitizationError, audit_value, load_rules, sanitize_text
    from policy_config import PolicyConfigError, PolicyConfigMissing, load_sync_config
    from mise_config import MiseConfigError, sanitize_mise_config


PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_SYNC_PATH = PROJECT_ROOT / "config" / "sync.toml"
DEFAULT_RULES_PATH = PROJECT_ROOT / "config" / "sanitize-rules.toml"
_HOME_TOKEN = "{{HOME}}"
_FEDORA_TOKEN = "{{FEDORA_VERSION}}"
_USER_TOKEN = "{{USER}}"
_HOST_TOKEN = "{{HOSTNAME}}"
_MISE_CONFIG_PATH = ".config/mise/config.toml"
_SAFE_MODES = {0o600, 0o644}
_BINARY_EXTENSIONS = {
    ".7z", ".aac", ".avi", ".db", ".doc", ".docx", ".flac", ".gif",
    ".heic", ".jpeg", ".jpg", ".kdbx", ".m4a", ".m4v", ".mkv", ".mov",
    ".mp3", ".mp4", ".ogg", ".opus", ".pdf", ".p12", ".pfx", ".png",
    ".ppt", ".pptx", ".raw", ".sqlite", ".sqlite3", ".wav", ".webm",
    ".xlsx", ".zip",
}
_BINARY_DIRECTORIES = {
    ".aws", ".cache", ".cargo/registry", ".config/google-chrome",
    ".config/chromium", ".config/bravesoftware", ".config/vivaldi",
    ".config/microsoft-edge", ".gnupg", ".kube", ".local/share/atuin",
    ".local/share/flatpak", ".local/share/keyrings", ".local/share/trash",
    ".mozilla", ".pki", ".ssh", ".var", "desktop", "documents", "downloads",
    "movies", "music", "pictures", "public", "videos",
}
_BINARY_OR_CACHE_NAMES = {
    "__pycache__", ".git", ".venv", "cache", "caches", "globalstorage",
    "node_modules", "workspace_storage",
}
_DENY_PATHS = {
    ".aws", ".cargo/credentials", ".cargo/credentials.toml", ".config/composer/auth.json",
    ".config/gh/hosts.yml", ".docker/config.json", ".gnupg", ".netrc", ".npmrc",
    ".password-store", ".pki", ".pypirc", ".ssh", ".var/app",
    ".local/share/atuin", ".local/share/keyrings", ".local/share/kwalletd",
    ".local/share/flatpak", ".local/share/trash", ".bash_history", ".zsh_history",
    ".config/google-chrome", ".config/chromium", ".config/bravesoftware",
    ".config/vivaldi", ".config/microsoft-edge", ".mozilla",
}
_DENY_NAME_PATTERNS = (
    ".env",
    ".env.*",
    "*secret*",
    "*token*",
    "*credential*",
    "*password*",
    "*_history",
    "wallet*.json",
    "id_rsa*",
    "id_ed25519*",
)


class DotfileEngineError(ValueError):
    """A manifest entry or filesystem target violates Sava's path policy."""


def _read_toml(path: str | os.PathLike[str] | None, default: Path) -> dict[str, Any]:
    candidate = Path(path) if path is not None else default
    try:
        return load_sync_config(candidate)
    except PolicyConfigMissing:
        return {}
    except PolicyConfigError as exc:
        raise DotfileEngineError("Sava configuration could not be loaded") from exc


def _strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        return [item for item in value if isinstance(item, str)]
    return []


def _sync_configuration(path: str | os.PathLike[str] | None) -> dict[str, Any]:
    return _read_toml(path, DEFAULT_SYNC_PATH)


def _rules_configuration(path: str | os.PathLike[str] | None) -> dict[str, Any]:
    try:
        return load_rules(path or DEFAULT_RULES_PATH)
    except SanitizationError as exc:
        raise DotfileEngineError("Sava sanitization rules could not be loaded") from exc


def _home_root(home: str | os.PathLike[str]) -> Path:
    try:
        root = Path(home).expanduser().resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise DotfileEngineError("home directory is unavailable") from exc
    if not root.is_dir():
        raise DotfileEngineError("home directory is unavailable")
    return root


def _relative_path(path: Any) -> str:
    if not isinstance(path, str) or not path or "\x00" in path or "\\" in path:
        raise DotfileEngineError("manifest contains an invalid relative path")
    if path.startswith(("/", "~")) or (len(path) > 1 and path[1] == ":"):
        raise DotfileEngineError("manifest contains an absolute path")
    parts = path.split("/")
    if any(part in {"", ".", ".."} for part in parts):
        raise DotfileEngineError("manifest contains an invalid relative path")
    if PurePosixPath(path).as_posix() != path:
        raise DotfileEngineError("manifest contains a noncanonical path")
    return path


def _is_below(path: Path, parent: Path) -> bool:
    try:
        path.relative_to(parent)
        return True
    except ValueError:
        return False


def _under_any(path: str, candidates: set[str]) -> bool:
    normalized = path.casefold()
    for candidate in candidates:
        candidate = candidate.strip("/").casefold()
        if normalized == candidate or normalized.startswith(candidate + "/"):
            return True
    return False


def _is_denied_path(
    path: str,
    sync: Mapping[str, Any],
    rules: Mapping[str, Any],
) -> bool:
    dotfiles = sync.get("dotfiles", {})
    sync_denied = set(_strings(dotfiles.get("deny"))) if isinstance(dotfiles, Mapping) else set()
    denylist = rules.get("denylist", {})
    denylist = denylist if isinstance(denylist, Mapping) else {}
    denied_paths = _DENY_PATHS | set(_strings(denylist.get("paths"))) | sync_denied
    if _under_any(path, denied_paths):
        return True
    parts = PurePosixPath(path).parts
    if any(part.casefold() in _BINARY_OR_CACHE_NAMES for part in parts):
        return True
    directories = {item.casefold() for item in _strings(denylist.get("directories"))} | _BINARY_DIRECTORIES
    for directory in directories:
        if _under_any(path.casefold(), {directory}):
            return True
    filename = parts[-1].casefold()
    patterns = set(_DENY_NAME_PATTERNS) | set(_strings(denylist.get("patterns")))
    if any(fnmatch.fnmatchcase(filename, pattern.casefold()) for pattern in patterns):
        return True
    extensions = {item.casefold() for item in _strings(denylist.get("extensions"))} | _BINARY_EXTENSIONS
    suffix = Path(filename).suffix.casefold()
    return suffix in extensions


def _configured_allowlist(sync: Mapping[str, Any]) -> list[str]:
    section = sync.get("dotfiles", {})
    if not isinstance(section, Mapping):
        return []
    values = _strings(section.get("allow"))
    result: list[str] = []
    for value in values:
        relative = _relative_path(value)
        if relative not in result:
            result.append(relative)
    return sorted(result)


def _resolve_allowlist(
    sync: Mapping[str, Any],
    requested: Sequence[str] | None,
) -> list[str]:
    configured = _configured_allowlist(sync)
    if requested is None:
        return configured
    if isinstance(requested, (str, bytes, bytearray)):
        raise DotfileEngineError("requested allowlist must be a sequence of paths")
    selected = sorted({_relative_path(path) for path in requested})
    unknown = [path for path in selected if path not in configured]
    if unknown:
        raise DotfileEngineError("requested path is not in the project allowlist")
    return selected


def _open_relative_file(root: Path, relative: str, *, max_bytes: int) -> tuple[bytes, os.stat_result]:
    """Open using openat/O_NOFOLLOW so path components cannot escape via links."""

    if not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY"):
        raise DotfileEngineError("safe no-follow filesystem access is unavailable")
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_CLOEXEC", 0) | os.O_NOFOLLOW
    file_flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | os.O_NOFOLLOW
    parts = PurePosixPath(relative).parts
    current_fd: int | None = None
    file_fd: int | None = None
    try:
        # O_NOFOLLOW applies only to the final component of a pathname. Walk
        # the already-canonical HOME from `/` so every parent is opened
        # relative to a descriptor with O_NOFOLLOW as well.
        current_fd = _open_home_directory_fd(root)
        for component in parts[:-1]:
            next_fd = os.open(component, directory_flags, dir_fd=current_fd)
            os.close(current_fd)
            current_fd = next_fd
        file_fd = os.open(parts[-1], file_flags, dir_fd=current_fd)
        metadata = os.fstat(file_fd)
        if not stat.S_ISREG(metadata.st_mode):
            raise DotfileEngineError("allowlisted path is not a regular file")
        if metadata.st_size > max_bytes:
            raise DotfileEngineError("allowlisted file exceeds the configured size limit")
        signature = _file_signature(metadata)
        with os.fdopen(file_fd, "rb", closefd=True) as stream:
            file_fd = None
            data = stream.read(max_bytes + 1)
            if len(data) > max_bytes:
                raise DotfileEngineError("allowlisted file exceeds the configured size limit")
            if (
                len(data) != metadata.st_size
                or _file_signature(os.fstat(stream.fileno())) != signature
            ):
                raise DotfileEngineError("allowlisted file changed while being read")
        return data, metadata
    except OSError as exc:
        if exc.errno in {errno.ELOOP, errno.ENOTDIR}:
            raise DotfileEngineError("allowlisted path contains a symlink or non-directory") from exc
        if exc.errno == errno.ENOENT:
            raise FileNotFoundError from exc
        raise DotfileEngineError("allowlisted file could not be read safely") from exc
    finally:
        if file_fd is not None:
            os.close(file_fd)
        if current_fd is not None:
            os.close(current_fd)


def _safe_mode(mode: int) -> int:
    """Keep user read/write and optional group/world read; strip execute/write."""

    return (stat.S_IMODE(mode) & 0o044) | 0o600


def _warn_skip(
    callback: Callable[[str, str], None] | None,
    path: str,
    reason: str,
) -> None:
    if callback is not None:
        callback(path, reason)


def collect_allowed_files(
    home: str | os.PathLike[str],
    allowlist: Sequence[str] | None = None,
    *,
    defer_json_audit: Sequence[str] = (),
    rules_path: str | os.PathLike[str] | None = None,
    sync_path: str | os.PathLike[str] | None = None,
    on_skip: Callable[[str, str], None] | None = None,
    source_username: str | None = None,
    source_hostname: str | None = None,
) -> list[dict[str, Any]]:
    """Read and sanitize only explicitly allowlisted, regular UTF-8 files.

    Missing files are normal and ignored. Denylisted, oversized, binary,
    symlinked, or unsafe-content files are skipped independently. `on_skip`
    receives only a HOME-relative path and a non-sensitive reason code. Source
    identity arguments are transient inputs to sanitation/audit and are never
    included in returned entries or skip messages. The private
    ``defer_json_audit`` capability is limited to explicit, selected ``.json``
    paths; it still applies no-follow, size, binary, and UTF-8 checks, then
    returns raw text in memory so the IDE module can parse and sanitize values
    before adding any entry to its payload.
    """

    root = _home_root(home)
    sync = _sync_configuration(sync_path)
    rules = _rules_configuration(rules_path)
    paths = _resolve_allowlist(sync, allowlist)
    if isinstance(defer_json_audit, (str, bytes, bytearray)) or not isinstance(defer_json_audit, Sequence):
        raise DotfileEngineError("deferred JSON paths must be an exact sequence")
    modules = sync.get("modules", {})
    ide = modules.get("ide_and_editors", {}) if isinstance(modules, Mapping) else {}
    ide_settings = ide.get("editor_settings_allow", []) if isinstance(ide, Mapping) else []
    if not isinstance(ide_settings, list):
        ide_settings = []
    deferred_json_paths: set[str] = set()
    for candidate in defer_json_audit:
        relative = _relative_path(candidate)
        if (
            relative not in paths
            or relative not in ide_settings
            or PurePosixPath(relative).suffix.casefold() != ".json"
        ):
            raise DotfileEngineError("deferred audit is limited to selected JSON paths")
        deferred_json_paths.add(relative)
    if deferred_json_paths and allowlist is None:
        raise DotfileEngineError("deferred JSON audit requires an explicit allowlist")
    section = sync.get("dotfiles", {})
    max_bytes = section.get("max_file_bytes", 1_048_576) if isinstance(section, Mapping) else 1_048_576
    if not isinstance(max_bytes, int) or isinstance(max_bytes, bool) or max_bytes < 1:
        max_bytes = 1_048_576
    entries: list[dict[str, Any]] = []
    for relative in paths:
        if _is_denied_path(relative, sync, rules):
            _warn_skip(on_skip, relative, "denylisted")
            continue
        try:
            data, metadata = _open_relative_file(root, relative, max_bytes=max_bytes)
        except FileNotFoundError:
            continue
        except DotfileEngineError as exc:
            reason = "symlink_or_nonfile" if "symlink" in str(exc) or "regular file" in str(exc) else "unreadable_or_oversized"
            _warn_skip(on_skip, relative, reason)
            continue
        if b"\x00" in data:
            _warn_skip(on_skip, relative, "binary")
            continue
        try:
            raw_text = data.decode("utf-8", errors="strict")
            if relative in deferred_json_paths:
                # This raw value remains in-memory and is consumed only by the
                # IDE JSON parser; no log or manifest receives it directly.
                entries.append(
                    {
                        "path": relative,
                        "content": raw_text,
                        "mode": _safe_mode(metadata.st_mode),
                    }
                )
                continue
            if relative == _MISE_CONFIG_PATH:
                try:
                    raw_text, was_filtered = sanitize_mise_config(raw_text)
                except MiseConfigError:
                    _warn_skip(on_skip, relative, "other_rejected")
                    continue
                if was_filtered:
                    _warn_skip(on_skip, relative, "other_rejected")
            clean_text = sanitize_text(
                raw_text,
                home=root,
                rules=rules,
                format_hint=relative,
                source_username=source_username,
                source_hostname=source_hostname,
            )
        except (UnicodeError, SanitizationError):
            _warn_skip(on_skip, relative, "content_audit")
            continue
        if raw_text.strip() and not clean_text.strip():
            # Sanitization succeeded but found no portable setting to retain
            # (for example, a Git config containing only identity fields).
            # Keep the omission explicit without conflating it with a failed
            # content audit.
            _warn_skip(on_skip, relative, "empty_after_policy")
            continue
        if audit_value(
            clean_text,
            rules=rules,
            source_username=source_username,
            source_hostname=source_hostname,
        ):
            _warn_skip(on_skip, relative, "content_audit")
            continue
        entries.append(
            {
                "path": relative,
                "content": clean_text,
                "mode": _safe_mode(metadata.st_mode),
            }
        )
    return sorted(entries, key=lambda entry: entry["path"])


def _backup_root(home: Path, configured: str | os.PathLike[str] | None, sync: Mapping[str, Any]) -> Path:
    if configured is not None:
        raw_path = Path(configured).expanduser()
    else:
        paths = sync.get("paths", {})
        pattern = paths.get("backup_root", "{{HOME}}/.local/state/sava/backups") if isinstance(paths, Mapping) else "{{HOME}}/.local/state/sava/backups"
        raw_path = Path(str(pattern).replace(_HOME_TOKEN, str(home))).expanduser()
    if not raw_path.is_absolute():
        raw_path = home / raw_path
    candidate = raw_path.resolve(strict=False)
    if not _is_below(candidate, home) or candidate == home:
        raise DotfileEngineError("backup directory must be under the home directory")
    return candidate


def _render_tokens(
    content: str,
    *,
    home: Path,
    fedora_version: str | int | None,
) -> str:
    user = os.environ.get("USER") or home.name
    hostname = socket.gethostname()
    if fedora_version is None:
        fedora_version = os.environ.get("TARGET_FEDORA_VERSION")
    if fedora_version is None:
        fedora_version = _read_target_fedora_version()
    substitutions = {
        _HOME_TOKEN: str(home),
        _USER_TOKEN: user,
        _HOST_TOKEN: hostname,
    }
    xdg_defaults = {
        "{{XDG_CONFIG_HOME}}": ("XDG_CONFIG_HOME", ".config"),
        "{{XDG_DATA_HOME}}": ("XDG_DATA_HOME", ".local/share"),
        "{{XDG_CACHE_HOME}}": ("XDG_CACHE_HOME", ".cache"),
        "{{XDG_STATE_HOME}}": ("XDG_STATE_HOME", ".local/state"),
    }
    for token, (name, fallback) in xdg_defaults.items():
        configured = os.environ.get(name)
        if not configured or not os.path.isabs(configured):
            configured = str(home / fallback)
        substitutions[token] = configured
    if fedora_version is not None:
        substitutions[_FEDORA_TOKEN] = str(fedora_version)
    marker_pattern = re.compile("|".join(re.escape(token) for token in substitutions))
    return marker_pattern.sub(lambda match: substitutions[match.group(0)], content)


def _read_target_fedora_version() -> str | None:
    try:
        values: dict[str, str] = {}
        for line in Path("/etc/os-release").read_text(encoding="utf-8").splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                values[key] = value.strip().strip('"')
        if values.get("ID", "").lower() == "fedora" or "fedora" in values.get("ID_LIKE", "").lower():
            return values.get("VERSION_ID")
    except (OSError, UnicodeError):
        return None
    return None


def _require_safe_dirfd_support() -> None:
    """Fail closed unless the POSIX operations used below support dir_fd."""

    required_flags = ("O_NOFOLLOW", "O_DIRECTORY", "O_NONBLOCK")
    if any(not hasattr(os, flag) for flag in required_flags):
        raise DotfileEngineError("safe no-follow filesystem access is unavailable")
    # CPython exposes renameat support through os.replace's dir_fd parameters;
    # os.rename is the registered capability probe for that POSIX operation.
    required_functions = (os.open, os.mkdir, os.stat, os.unlink, os.rename)
    if any(function not in os.supports_dir_fd for function in required_functions):
        raise DotfileEngineError("safe directory-relative filesystem access is unavailable")
    if os.stat not in os.supports_follow_symlinks:
        raise DotfileEngineError("safe no-follow filesystem inspection is unavailable")


def _directory_flags() -> int:
    return os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)


def _open_home_directory_fd(home: Path) -> int:
    """Walk HOME from `/`, refusing symlinks in every resolved path component."""

    _require_safe_dirfd_support()
    descriptor = os.open("/", _directory_flags())
    try:
        for component in home.parts[1:]:
            next_descriptor = os.open(component, _directory_flags(), dir_fd=descriptor)
            os.close(descriptor)
            descriptor = next_descriptor
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def _open_parent_directory(
    root_fd: int,
    components: Sequence[str],
    *,
    create: bool,
) -> int | None:
    """Open a HOME-relative directory path; optionally create missing parts."""

    descriptor = os.dup(root_fd)
    try:
        for component in components:
            try:
                next_descriptor = os.open(component, _directory_flags(), dir_fd=descriptor)
            except FileNotFoundError:
                if not create:
                    os.close(descriptor)
                    return None
                try:
                    os.mkdir(component, 0o700, dir_fd=descriptor)
                except FileExistsError:
                    pass
                next_descriptor = os.open(component, _directory_flags(), dir_fd=descriptor)
            os.close(descriptor)
            descriptor = next_descriptor
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def _target_exists_at(parent_fd: int, name: str) -> bool:
    try:
        metadata = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    except FileNotFoundError:
        return False
    if stat.S_ISLNK(metadata.st_mode):
        raise DotfileEngineError("target path contains a symlink")
    if not stat.S_ISREG(metadata.st_mode):
        raise DotfileEngineError("target is not a regular file")
    return True


def _file_signature(metadata: os.stat_result) -> tuple[int, int, int, int, int, int]:
    """Return identity, mode, size and timestamps used for race checks."""

    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_size,
        metadata.st_mtime_ns,
        metadata.st_ctime_ns,
        stat.S_IMODE(metadata.st_mode),
    )


def _read_existing_secure_at(
    parent_fd: int,
    name: str,
    *,
    max_bytes: int,
) -> tuple[bytes, int, tuple[int, int, int, int, int, int]]:
    """Read a stable regular target and return bytes, mode, and signature."""

    flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    descriptor: int | None = None
    try:
        descriptor = os.open(name, flags, dir_fd=parent_fd)
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            raise DotfileEngineError("existing target is not a regular file")
        if metadata.st_size > max_bytes:
            raise DotfileEngineError("existing target exceeds the configured size limit")
        signature = _file_signature(metadata)
        mode = stat.S_IMODE(metadata.st_mode)
        with os.fdopen(descriptor, "rb", closefd=True) as stream:
            descriptor = None
            data = stream.read(max_bytes + 1)
            if len(data) > max_bytes:
                raise DotfileEngineError("existing target exceeds the configured size limit")
            if len(data) != metadata.st_size:
                raise DotfileEngineError("existing target changed while being read")
            after_read = os.fstat(stream.fileno())
            if (
                _file_signature(after_read) != signature
                or stat.S_IMODE(after_read.st_mode) != mode
            ):
                raise DotfileEngineError("existing target changed while being read")
        return data, mode, signature
    except OSError as exc:
        if exc.errno in {errno.ELOOP, errno.ENOTDIR}:
            raise DotfileEngineError("existing target changed to a symlink") from exc
        raise DotfileEngineError("existing target could not be read safely") from exc
    finally:
        if descriptor is not None:
            os.close(descriptor)


def _copy_existing_to_backup_at(
    source_parent_fd: int,
    source_name: str,
    backup_parent_fd: int,
    backup_name: str,
    *,
    max_bytes: int,
    expected_source_signature: tuple[int, int, int, int, int, int] | None = None,
) -> tuple[int, int, int, int, int, int]:
    """Copy a stable regular file and return its checked source signature.

    This detects changes observable through file identity, mode, size, mtime
    and ctime during the copy. It does not create an atomic snapshot against
    every possible filesystem or concurrent writer behavior.
    """

    source_fd: int | None = None
    backup_fd: int | None = None
    created_backup = False
    backup_complete = False
    backup_identity: tuple[int, int] | None = None
    try:
        source_fd = os.open(
            source_name,
            os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0),
            dir_fd=source_parent_fd,
        )
        metadata = os.fstat(source_fd)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > max_bytes:
            raise DotfileEngineError("existing target changed during backup")
        source_signature = _file_signature(metadata)
        if expected_source_signature is not None and source_signature != expected_source_signature:
            raise DotfileEngineError("existing target changed before backup")
        backup_fd = os.open(
            backup_name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0),
            0o600,
            dir_fd=backup_parent_fd,
        )
        created_backup = True
        backup_metadata = os.fstat(backup_fd)
        backup_identity = (backup_metadata.st_dev, backup_metadata.st_ino)
        if not stat.S_ISREG(backup_metadata.st_mode):
            raise DotfileEngineError("backup destination is not a regular file")
        with os.fdopen(source_fd, "rb", closefd=True) as source:
            source_fd = None
            with os.fdopen(backup_fd, "wb", closefd=True) as backup:
                backup_fd = None
                total = 0
                while True:
                    chunk = source.read(min(1024 * 1024, max_bytes + 1 - total))
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > max_bytes:
                        raise DotfileEngineError("existing target exceeds the configured size limit")
                    backup.write(chunk)
                if total != source_signature[2]:
                    raise DotfileEngineError("existing target changed during backup")
                if _file_signature(os.fstat(source.fileno())) != source_signature:
                    raise DotfileEngineError("existing target changed during backup")
                backup.flush()
                os.fsync(backup.fileno())
        os.fsync(backup_parent_fd)
        backup_complete = True
        return source_signature
    except FileExistsError as exc:
        raise DotfileEngineError("backup destination already exists") from exc
    except OSError as exc:
        if exc.errno in {errno.ELOOP, errno.ENOTDIR}:
            raise DotfileEngineError("existing target changed during backup") from exc
        raise DotfileEngineError("existing target could not be backed up safely") from exc
    finally:
        if created_backup and not backup_complete and backup_identity is not None:
            try:
                current = os.stat(backup_name, dir_fd=backup_parent_fd, follow_symlinks=False)
                if (current.st_dev, current.st_ino) == backup_identity:
                    os.unlink(backup_name, dir_fd=backup_parent_fd)
            except OSError:
                pass
        if source_fd is not None:
            os.close(source_fd)
        if backup_fd is not None:
            os.close(backup_fd)


def _atomic_write_at(
    parent_fd: int,
    name: str,
    content: bytes,
    mode: int,
    *,
    expected_target_signature: tuple[int, int, int, int, int, int] | None = None,
) -> None:
    """Atomically create or replace a basename relative to an already-open directory."""

    descriptor: int | None = None
    temporary: str | None = None
    try:
        for _attempt in range(16):
            candidate = f".sava-{secrets.token_hex(12)}"
            try:
                descriptor = os.open(
                    candidate,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0),
                    0o600,
                    dir_fd=parent_fd,
                )
                temporary = candidate
                break
            except FileExistsError:
                continue
        if descriptor is None or temporary is None:
            raise DotfileEngineError("target file could not be staged safely")
        os.fchmod(descriptor, mode)
        with os.fdopen(descriptor, "wb", closefd=True) as stream:
            descriptor = None
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        if expected_target_signature is not None:
            current = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
            if not stat.S_ISREG(current.st_mode) or _file_signature(current) != expected_target_signature:
                raise DotfileEngineError("existing target changed before replacement")
            os.replace(temporary, name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
        else:
            # Publish only if the target is still absent, even for dangling links.
            os.link(temporary, name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd,
                    follow_symlinks=False)
            os.unlink(temporary, dir_fd=parent_fd)
        temporary = None
        # The file is already published; directory fsync only improves the
        # durability of its name and must not turn success into failure.
        try:
            os.fsync(parent_fd)
        except OSError:
            pass
    except OSError as exc:
        raise DotfileEngineError("target file could not be written atomically") from exc
    finally:
        if descriptor is not None:
            os.close(descriptor)
        if temporary is not None:
            try:
                os.unlink(temporary, dir_fd=parent_fd)
            except FileNotFoundError:
                pass


def _create_backup_run_directory(parent_fd: int, timestamp: str) -> int:
    for attempt in range(16):
        name = timestamp if attempt == 0 else f"{timestamp}-{secrets.token_hex(4)}"
        try:
            os.mkdir(name, 0o700, dir_fd=parent_fd)
        except FileExistsError:
            continue
        return os.open(name, _directory_flags(), dir_fd=parent_fd)
    raise DotfileEngineError("backup directory could not be created safely")


def apply_files(
    entries: Sequence[Mapping[str, Any]],
    home: str | os.PathLike[str],
    *,
    backup_root: str | os.PathLike[str] | None = None,
    dry_run: bool = False,
    allowlist: Sequence[str] | None = None,
    rules_path: str | os.PathLike[str] | None = None,
    sync_path: str | os.PathLike[str] | None = None,
    fedora_version: str | int | None = None,
) -> list[dict[str, Any]]:
    """Validate all entries, then safely and reversibly apply text settings.

    A dry-run only validates and reports planned paths; it creates no
    directories, backups, temporary files, or output files.
    """

    root = _home_root(home)
    if not isinstance(entries, Sequence) or isinstance(entries, (str, bytes, bytearray)):
        raise DotfileEngineError("manifest dotfiles must be a list")
    sync = _sync_configuration(sync_path)
    rules = _rules_configuration(rules_path)
    allowed = set(_resolve_allowlist(sync, allowlist))
    section = sync.get("dotfiles", {})
    max_bytes = section.get("max_file_bytes", 1_048_576) if isinstance(section, Mapping) else 1_048_576
    if not isinstance(max_bytes, int) or isinstance(max_bytes, bool) or max_bytes < 1:
        max_bytes = 1_048_576

    validated: list[tuple[str, bytes, int]] = []
    seen: set[str] = set()
    rejected_mise = False

    def reject_mise() -> None:
        nonlocal rejected_mise
        rejected_mise = True

    for entry in entries:
        if not isinstance(entry, Mapping):
            raise DotfileEngineError("manifest entry is not an object")
        relative = _relative_path(entry.get("path"))
        if relative not in allowed:
            raise DotfileEngineError("manifest contains a path outside the project allowlist")
        if _is_denied_path(relative, sync, rules):
            raise DotfileEngineError("manifest contains a denylisted path")
        if relative in seen:
            if relative == _MISE_CONFIG_PATH:
                # Duplicate mise declarations are ambiguous. Remove any
                # earlier candidate and reject the path once, without
                # preventing independent dotfiles from being restored.
                validated = [item for item in validated if item[0] != relative]
                reject_mise()
                continue
            raise DotfileEngineError("manifest contains duplicate paths")
        seen.add(relative)
        if set(entry) - {"path", "content", "mode"}:
            if relative == _MISE_CONFIG_PATH:
                reject_mise()
                continue
            raise DotfileEngineError("manifest entry contains unsupported fields")
        content = entry.get("content")
        if not isinstance(content, str) or "\x00" in content:
            if relative == _MISE_CONFIG_PATH:
                reject_mise()
                continue
            raise DotfileEngineError("manifest content is not safe UTF-8 text")
        if relative == _MISE_CONFIG_PATH:
            try:
                content, was_filtered = sanitize_mise_config(content)
            except MiseConfigError:
                reject_mise()
                continue
            if was_filtered:
                reject_mise()
                continue
        try:
            rendered = _render_tokens(content, home=root, fedora_version=fedora_version)
            payload = rendered.encode("utf-8", errors="strict")
        except (UnicodeError, OSError) as exc:
            if relative == _MISE_CONFIG_PATH:
                reject_mise()
                continue
            raise DotfileEngineError("manifest content could not be rendered") from exc
        if len(payload) > max_bytes:
            if relative == _MISE_CONFIG_PATH:
                reject_mise()
                continue
            raise DotfileEngineError("manifest content exceeds the configured size limit")
        if audit_value(content, rules=rules):
            if relative == _MISE_CONFIG_PATH:
                reject_mise()
                continue
            raise DotfileEngineError("manifest content failed the security audit")
        raw_mode = entry.get("mode", 0o600)
        if isinstance(raw_mode, bool) or not isinstance(raw_mode, int) or raw_mode not in _SAFE_MODES:
            if relative == _MISE_CONFIG_PATH:
                reject_mise()
                continue
            raise DotfileEngineError("manifest contains an unsafe file mode")
        validated.append((relative, payload, raw_mode))

    # Open HOME once and keep directory descriptors pinned from validation
    # through backup and replacement. A path component swapped for a symlink
    # after this point cannot redirect the relative operations below.
    try:
        home_fd = _open_home_directory_fd(root)
    except (OSError, NotImplementedError) as exc:
        raise DotfileEngineError("home directory could not be opened safely") from exc

    targets: list[tuple[str, bytes, int, tuple[str, ...], str, int | None, bool]] = []
    backup_base_fd: int | None = None
    backup_run_fd: int | None = None
    try:
        # Check every destination before the first write. Keep each existing
        # parent fd open so the later operations use the checked directory.
        for relative, payload, mode in sorted(validated):
            parts = PurePosixPath(relative).parts
            parent_fd: int | None = None
            try:
                parent_fd = _open_parent_directory(home_fd, parts[:-1], create=False)
                exists = _target_exists_at(parent_fd, parts[-1]) if parent_fd is not None else False
            except (OSError, NotImplementedError) as exc:
                if parent_fd is not None:
                    os.close(parent_fd)
                raise DotfileEngineError("target path could not be inspected safely") from exc
            except BaseException:
                if parent_fd is not None:
                    os.close(parent_fd)
                raise
            targets.append((relative, payload, mode, parts[:-1], parts[-1], parent_fd, exists))

        if dry_run:
            planned = [
                {
                    "path": relative,
                    "status": "WOULD_REPLACE" if exists else "WOULD_CREATE",
                }
                for relative, _payload, _mode, _components, _name, _fd, exists in targets
            ]
            if rejected_mise:
                planned.insert(0, {"status": "FAILED", "reason": "unsafe_mise_config"})
            return planned

        backup_base = _backup_root(root, backup_root, sync)
        backup_parts = backup_base.relative_to(root).parts
        timestamp = datetime.now().astimezone().strftime("%Y%m%dT%H%M%S.%f%z")
        results: list[dict[str, Any]] = (
            [{"status": "FAILED", "reason": "unsafe_mise_config"}] if rejected_mise else []
        )
        for relative, payload, mode, parent_components, name, checked_parent_fd, _was_present in targets:
            parent_fd = checked_parent_fd
            owned_parent_fd = False
            try:
                if parent_fd is None:
                    parent_fd = _open_parent_directory(home_fd, parent_components, create=True)
                    owned_parent_fd = parent_fd is not None
                if parent_fd is None:
                    raise DotfileEngineError("target parent could not be opened safely")

                # Recheck the basename through the pinned parent. A newly
                # appeared regular file gets a backup before it is replaced.
                exists_now = _target_exists_at(parent_fd, name)
                if exists_now:
                    current, current_mode, current_signature = _read_existing_secure_at(
                        parent_fd,
                        name,
                        max_bytes=max_bytes,
                    )
                    if current == payload and current_mode == mode:
                        target_metadata = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
                        if (
                            not stat.S_ISREG(target_metadata.st_mode)
                            or _file_signature(target_metadata) != current_signature
                            or stat.S_IMODE(target_metadata.st_mode) != current_mode
                        ):
                            raise DotfileEngineError("existing target changed before unchanged result")
                        results.append({"path": relative, "status": "UNCHANGED"})
                        continue

                    if backup_base_fd is None:
                        backup_base_fd = _open_parent_directory(home_fd, backup_parts, create=True)
                        if backup_base_fd is None:
                            raise DotfileEngineError("backup directory could not be opened safely")
                        backup_run_fd = _create_backup_run_directory(backup_base_fd, timestamp)
                    if backup_run_fd is None:
                        raise DotfileEngineError("backup directory could not be opened safely")
                    backup_parent_fd = _open_parent_directory(
                        backup_run_fd,
                        PurePosixPath(relative).parts[:-1],
                        create=True,
                    )
                    if backup_parent_fd is None:
                        raise DotfileEngineError("backup destination could not be opened safely")
                    try:
                        source_signature = _copy_existing_to_backup_at(
                            parent_fd,
                            name,
                            backup_parent_fd,
                            name,
                            max_bytes=max_bytes,
                            expected_source_signature=current_signature,
                        )
                    finally:
                        os.close(backup_parent_fd)
                    _atomic_write_at(
                        parent_fd,
                        name,
                        payload,
                        mode,
                        expected_target_signature=source_signature,
                    )
                    results.append({"path": relative, "status": "APPLIED", "backup": True})
                else:
                    _atomic_write_at(parent_fd, name, payload, mode)
                    results.append({"path": relative, "status": "APPLIED"})
            except (DotfileEngineError, OSError, NotImplementedError):
                results.append({"path": relative, "status": "FAILED", "reason": "safe_write_failed"})
            finally:
                if owned_parent_fd and parent_fd is not None:
                    os.close(parent_fd)
        return results
    finally:
        for _relative, _payload, _mode, _components, _name, parent_fd, _exists in targets:
            if parent_fd is not None:
                os.close(parent_fd)
        if backup_run_fd is not None:
            os.close(backup_run_fd)
        if backup_base_fd is not None:
            os.close(backup_base_fd)
        os.close(home_fd)


if __name__ == "__main__":
    import argparse
    import json
    import sys

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", type=Path, help="apply a JSON array of dotfile entries")
    parser.add_argument("--home", default=os.environ.get("HOME"))
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--sync", type=Path)
    parser.add_argument("--rules", type=Path)
    arguments = parser.parse_args()
    try:
        if not arguments.home:
            raise DotfileEngineError("home directory is unavailable")
        if arguments.apply:
            try:
                document = parse_json_bytes(read_bounded_regular_file(arguments.apply))
            except ValueError as exc:
                raise DotfileEngineError("dotfile input could not be read safely") from exc
            payload = document
            if isinstance(payload, Mapping):
                payload = payload.get("dotfiles")
            result = apply_files(payload, arguments.home, dry_run=arguments.dry_run, sync_path=arguments.sync, rules_path=arguments.rules)
            print(json.dumps(result, ensure_ascii=False, sort_keys=True, indent=2))
        else:
            parser.error("choose --apply FILE")
    except (OSError, UnicodeError, ValueError, SanitizationError):
        print("sava: dotfile operation could not be completed safely", file=sys.stderr)
        raise SystemExit(2)
