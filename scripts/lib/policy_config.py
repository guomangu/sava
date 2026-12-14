"""Bounded, no-follow readers for Sava's portable TOML policy files."""

from __future__ import annotations

import os
import stat
from collections.abc import Mapping
from pathlib import Path
from typing import Any

try:
    from .toml_safety import TomlSafetyError, parse_toml_bytes
except ImportError:  # Running a sibling helper directly from scripts/lib.
    from toml_safety import TomlSafetyError, parse_toml_bytes


MAX_CONFIG_FILE_BYTES = 1_048_576
_READ_CHUNK_BYTES = 64 * 1024
_CONFIG_LIMIT_KEY = "max_config_file_bytes"


class PolicyConfigError(ValueError):
    """A project policy configuration could not be loaded safely."""


class PolicyConfigMissing(PolicyConfigError):
    """An optional adjacent policy file is absent."""


def validate_config_file_limit(value: Any) -> int:
    """Validate the declared config limit without trusting TOML coercions."""

    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or value < 1
        or value > MAX_CONFIG_FILE_BYTES
    ):
        raise PolicyConfigError("Sava configuration limit is invalid")
    return value


def _open_policy_path(path: str | os.PathLike[str]) -> int:
    """Open a path without following symlinks in any path component."""

    candidate = Path(path)
    components = list(candidate.parts)
    directory_flags = (
        os.O_RDONLY
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    file_flags = (
        os.O_RDONLY
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )

    if candidate.is_absolute():
        if not components or components[0] != os.sep:
            raise PolicyConfigError("Sava configuration path is invalid")
        components = components[1:]
        directory_fd = os.open(os.sep, directory_flags)
    else:
        directory_fd = os.open(".", directory_flags)

    try:
        if not components:
            raise PolicyConfigError("Sava configuration path is not a regular file")

        for component in components[:-1]:
            next_fd = os.open(component, directory_flags, dir_fd=directory_fd)
            previous_fd = directory_fd
            directory_fd = next_fd
            os.close(previous_fd)

        return os.open(components[-1], file_flags, dir_fd=directory_fd)
    finally:
        os.close(directory_fd)


def _read_policy_document(path: str | os.PathLike[str], *, max_bytes: int) -> tuple[dict[str, Any], int]:
    limit = validate_config_file_limit(max_bytes)
    descriptor: int | None = None
    try:
        descriptor = _open_policy_path(path)
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > limit:
            raise PolicyConfigError("Sava configuration is not a regular file or exceeds its size limit")

        data = bytearray()
        while True:
            block = os.read(descriptor, min(_READ_CHUNK_BYTES, limit + 1 - len(data)))
            if not block:
                break
            data.extend(block)
            if len(data) > limit:
                raise PolicyConfigError("Sava configuration exceeds its size limit")

        try:
            document = parse_toml_bytes(bytes(data), max_bytes=limit)
        except TomlSafetyError as exc:
            raise PolicyConfigError("Sava configuration could not be parsed") from exc
        return document, len(data)
    except PolicyConfigError:
        raise
    except FileNotFoundError as exc:
        raise PolicyConfigMissing("Sava configuration is unavailable") from exc
    except OSError as exc:
        raise PolicyConfigError("Sava configuration could not be read safely") from exc
    finally:
        if descriptor is not None:
            os.close(descriptor)


def load_policy_toml(
    path: str | os.PathLike[str],
    *,
    max_bytes: int = MAX_CONFIG_FILE_BYTES,
) -> dict[str, Any]:
    """Load a regular policy TOML file after a bounded, no-follow read."""

    document, _size = _read_policy_document(path, max_bytes=max_bytes)
    return document


def load_sync_config(path: str | os.PathLike[str]) -> dict[str, Any]:
    """Bootstrap-load sync.toml under the hard cap, then enforce its limit."""

    document, size = _read_policy_document(path, max_bytes=MAX_CONFIG_FILE_BYTES)
    runtime = document.get("runtime", {})
    if not isinstance(runtime, Mapping):
        raise PolicyConfigError("Sava runtime configuration is invalid")
    limit = validate_config_file_limit(runtime.get(_CONFIG_LIMIT_KEY, MAX_CONFIG_FILE_BYTES))
    if size > limit:
        raise PolicyConfigError("Sava configuration exceeds its declared size limit")
    return document


__all__ = [
    "MAX_CONFIG_FILE_BYTES",
    "PolicyConfigError",
    "PolicyConfigMissing",
    "load_policy_toml",
    "load_sync_config",
    "validate_config_file_limit",
]
