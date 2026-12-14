"""Bounded TOML parsing for Sava policy and user configuration inputs."""

from __future__ import annotations

import tomllib
from collections.abc import Iterator
from typing import Any


MAX_TOML_BYTES = 1_048_576
MAX_TOML_CONTAINERS = 128


class TomlSafetyError(ValueError):
    """TOML input could not be parsed within Sava's safety limits."""


def _validate_limits(max_bytes: int, max_containers: int) -> None:
    if (
        isinstance(max_bytes, bool)
        or not isinstance(max_bytes, int)
        or max_bytes < 1
        or max_bytes > MAX_TOML_BYTES
    ):
        raise TomlSafetyError("TOML size limit is invalid")
    if (
        isinstance(max_containers, bool)
        or not isinstance(max_containers, int)
        or max_containers < 1
        or max_containers > MAX_TOML_CONTAINERS
    ):
        raise TomlSafetyError("TOML nesting limit is invalid")


def validate_container_depth(
    value: dict[str, Any], *, max_containers: int = MAX_TOML_CONTAINERS
) -> None:
    """Reject TOML tables and arrays deeper than the hard supported limit."""

    _validate_limits(MAX_TOML_BYTES, max_containers)
    if not isinstance(value, dict):
        raise TomlSafetyError("TOML input must have a table root")

    def children(container: dict[str, Any] | list[Any]) -> Iterator[Any]:
        return iter(container.values() if isinstance(container, dict) else container)

    stack: list[tuple[Iterator[Any], int]] = [(children(value), 1)]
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
                raise TomlSafetyError("TOML input exceeds the safe nesting limit")
            stack.append((children(child), child_depth))


def _parse_text(text: str, *, max_containers: int) -> dict[str, Any]:
    try:
        document = tomllib.loads(text)
        if not isinstance(document, dict):
            raise TomlSafetyError("TOML input must have a table root")
        validate_container_depth(document, max_containers=max_containers)
        return document
    except TomlSafetyError:
        raise
    except (tomllib.TOMLDecodeError, RecursionError, UnicodeError, TypeError, ValueError):
        # Do not expose TOMLDecodeError.doc or user supplied values in a
        # diagnostic, traceback chain, or caller-visible exception string.
        raise TomlSafetyError("TOML input is invalid or exceeds a safety limit") from None


def parse_toml_bytes(
    data: bytes,
    *,
    max_bytes: int = MAX_TOML_BYTES,
    max_containers: int = MAX_TOML_CONTAINERS,
) -> dict[str, Any]:
    """Decode bounded UTF-8 bytes, then validate TOML structure and depth."""

    _validate_limits(max_bytes, max_containers)
    if not isinstance(data, bytes):
        raise TomlSafetyError("TOML input must be bytes")
    if len(data) > max_bytes:
        raise TomlSafetyError("TOML input exceeds its size limit")
    try:
        text = data.decode("utf-8", errors="strict")
    except UnicodeError:
        raise TomlSafetyError("TOML input is not valid UTF-8") from None
    return _parse_text(text, max_containers=max_containers)


def parse_toml_text(
    text: str,
    *,
    max_bytes: int = MAX_TOML_BYTES,
    max_containers: int = MAX_TOML_CONTAINERS,
) -> dict[str, Any]:
    """Parse bounded text after strict UTF-8 encoding and byte-size checks."""

    _validate_limits(max_bytes, max_containers)
    if not isinstance(text, str):
        raise TomlSafetyError("TOML input must be text")
    # Every Unicode code point occupies at least one UTF-8 byte; this guard
    # avoids encoding text that already exceeds the byte limit.
    if len(text) > max_bytes:
        raise TomlSafetyError("TOML input exceeds its size limit")
    try:
        data = text.encode("utf-8", errors="strict")
    except UnicodeError:
        raise TomlSafetyError("TOML input is not valid UTF-8") from None
    if len(data) > max_bytes:
        raise TomlSafetyError("TOML input exceeds its size limit")
    return parse_toml_bytes(data, max_bytes=max_bytes, max_containers=max_containers)


__all__ = [
    "MAX_TOML_BYTES",
    "MAX_TOML_CONTAINERS",
    "TomlSafetyError",
    "parse_toml_bytes",
    "parse_toml_text",
    "validate_container_depth",
]
