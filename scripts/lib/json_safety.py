"""Bounded, duplicate-free JSON input helpers for portable Sava documents."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path
from typing import Any


MAX_JSON_BYTES = 16 * 1024 * 1024
MAX_JSON_CONTAINERS = 128
_READ_CHUNK_BYTES = 64 * 1024


class JsonSafetyError(ValueError):
    """JSON input could not be read or parsed within Sava's safety limits."""


class JsonSyntaxError(JsonSafetyError):
    """JSON text has invalid syntax and may have a legacy text fallback."""


class JsonNestingError(JsonSafetyError):
    """JSON input exceeds the supported container nesting depth."""


def read_bounded_regular_file(
    path: str | os.PathLike[str],
    *,
    max_bytes: int = MAX_JSON_BYTES,
    distinguish_missing: bool = False,
) -> bytes:
    """Read a regular file without following symlinks in any path component.

    The descriptor walk is relative to already-open directories, so a link in
    the path cannot redirect a later component. The byte limit is checked both
    against the initial metadata and while reading in case the file grows.
    With ``distinguish_missing=True``, a genuinely absent path raises a generic
    ``FileNotFoundError``; all unsafe or unsupported reads remain
    ``JsonSafetyError``.
    """

    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 1:
        raise JsonSafetyError("JSON size limit is invalid")
    if not isinstance(distinguish_missing, bool):
        raise JsonSafetyError("missing-file behavior is invalid")

    descriptor: int | None = None
    directory_fd: int | None = None
    try:
        nofollow_flag = getattr(os, "O_NOFOLLOW", None)
        directory_flag = getattr(os, "O_DIRECTORY", None)
        nonblock_flag = getattr(os, "O_NONBLOCK", None)
        dir_fd_support = getattr(os, "supports_dir_fd", None)
        if any(
            not isinstance(flag, int) or flag == 0
            for flag in (nofollow_flag, directory_flag, nonblock_flag)
        ) or not isinstance(dir_fd_support, set) or os.open not in dir_fd_support:
            raise JsonSafetyError("safe JSON file access is unavailable")

        candidate = Path(path)
        components = list(candidate.parts)
        directory_flags = (
            os.O_RDONLY
            | getattr(os, "O_CLOEXEC", 0)
            | directory_flag
            | nofollow_flag
            | nonblock_flag
        )
        file_flags = (
            os.O_RDONLY
            | getattr(os, "O_CLOEXEC", 0)
            | nofollow_flag
            | nonblock_flag
        )

        if candidate.is_absolute():
            if not components or components[0] != os.sep:
                raise JsonSafetyError("JSON file path is invalid")
            components = components[1:]
            directory_fd = os.open(os.sep, directory_flags)
        else:
            directory_fd = os.open(".", directory_flags)

        if not components or any(part in {"", ".", ".."} for part in components):
            raise JsonSafetyError("JSON file path is invalid")

        for component in components[:-1]:
            next_fd = os.open(component, directory_flags, dir_fd=directory_fd)
            previous_fd = directory_fd
            directory_fd = next_fd
            os.close(previous_fd)

        descriptor = os.open(components[-1], file_flags, dir_fd=directory_fd)
        os.close(directory_fd)
        directory_fd = None

        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > max_bytes:
            raise JsonSafetyError("JSON input is not a regular file or exceeds its size limit")

        data = bytearray()
        while True:
            block = os.read(descriptor, min(_READ_CHUNK_BYTES, max_bytes + 1 - len(data)))
            if not block:
                break
            data.extend(block)
            if len(data) > max_bytes:
                raise JsonSafetyError("JSON input exceeds its size limit")
        return bytes(data)
    except JsonSafetyError:
        raise
    except FileNotFoundError:
        if distinguish_missing:
            # Keep the optional absence distinct without including its path.
            raise FileNotFoundError("JSON file is absent") from None
        raise JsonSafetyError("JSON file could not be read safely") from None
    except NotImplementedError:
        raise JsonSafetyError("safe JSON file access is unavailable") from None
    except (OSError, TypeError, ValueError) as exc:
        # Intentionally omit path and OS details; callers expose only a generic
        # refusal to avoid leaking user supplied filenames or file contents.
        raise JsonSafetyError("JSON file could not be read safely") from exc
    finally:
        if descriptor is not None:
            os.close(descriptor)
        if directory_fd is not None:
            os.close(directory_fd)


def _object_without_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value: dict[str, Any] = {}
    for key, item in pairs:
        if key in value:
            raise JsonSafetyError("JSON input contains duplicate object keys")
        value[key] = item
    return value


def _reject_non_finite_constant(_value: str) -> Any:
    raise JsonSafetyError("JSON input contains a non-finite value")


def validate_container_depth(value: Any, *, max_containers: int = MAX_JSON_CONTAINERS) -> None:
    """Reject nesting deeper than the limit, counting a container root as 1."""

    if isinstance(max_containers, bool) or not isinstance(max_containers, int) or max_containers < 1:
        raise JsonSafetyError("JSON nesting limit is invalid")
    if not isinstance(value, (dict, list)):
        return

    def children(container: dict[str, Any] | list[Any]):
        return container.values() if isinstance(container, dict) else container

    stack = [(iter(children(value)), 1)]
    while stack:
        iterator, depth = stack[-1]
        try:
            child = next(iterator)
        except StopIteration:
            stack.pop()
            continue
        if isinstance(child, (dict, list)):
            child_depth = depth + 1
            if child_depth > max_containers:
                raise JsonNestingError("JSON input exceeds the safe nesting limit")
            stack.append((iter(children(child)), child_depth))


def parse_json_bytes(data: bytes, *, max_containers: int = MAX_JSON_CONTAINERS) -> Any:
    """Decode strict UTF-8 JSON, reject duplicate keys, and enforce depth."""

    if not isinstance(data, bytes):
        raise JsonSafetyError("JSON input must be bytes")
    try:
        text = data.decode("utf-8", errors="strict")
        value = json.loads(
            text,
            object_pairs_hook=_object_without_duplicate_keys,
            parse_constant=_reject_non_finite_constant,
        )
        validate_container_depth(value, max_containers=max_containers)
        return value
    except JsonSafetyError:
        raise
    except RecursionError as exc:
        raise JsonNestingError("JSON input exceeds the safe nesting limit") from exc
    except json.JSONDecodeError as exc:
        raise JsonSyntaxError("JSON input is not valid JSON") from exc
    except (UnicodeError, TypeError, ValueError) as exc:
        raise JsonSafetyError("JSON input is not valid UTF-8 JSON") from exc


def parse_json_text(
    text: str,
    *,
    max_bytes: int = 2 * 1024 * 1024,
    max_containers: int = MAX_JSON_CONTAINERS,
) -> Any:
    """Parse bounded text JSON using the same strict rules as portable files.

    This is intended for bounded command output. Syntax failures have their
    own exception type so callers can retain a legacy text-format fallback;
    duplicate keys, non-finite numbers, invalid UTF-8, and limit violations
    remain safety errors and must not trigger such a fallback.
    """

    if not isinstance(text, str):
        raise JsonSafetyError("JSON input must be text")
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 1:
        raise JsonSafetyError("JSON size limit is invalid")
    if isinstance(max_containers, bool) or not isinstance(max_containers, int) or max_containers < 1:
        raise JsonSafetyError("JSON nesting limit is invalid")
    # Every Unicode code point occupies at least one UTF-8 byte. This quick
    # guard avoids encoding a text value that is already larger than the cap.
    if len(text) > max_bytes:
        raise JsonSafetyError("JSON input exceeds its size limit")
    try:
        data = text.encode("utf-8", errors="strict")
    except UnicodeError as exc:
        raise JsonSafetyError("JSON input is not valid UTF-8 text") from exc
    if len(data) > max_bytes:
        raise JsonSafetyError("JSON input exceeds its size limit")
    return parse_json_bytes(data, max_containers=max_containers)
