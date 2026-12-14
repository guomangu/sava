"""Strictly project mise TOML onto Sava's portable, non-executable subset."""

from __future__ import annotations

import re
from typing import Any

try:
    from .toml_safety import TomlSafetyError, parse_toml_text
except ImportError:  # Running the dotfiles CLI directly from scripts/lib.
    from toml_safety import TomlSafetyError, parse_toml_text


_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$")
_VERSION_REQUEST_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$")
_PRIVATE_PARTS = {"private", "internal", "corp", "company", "secret", "credential", "token"}
_MAX_CONFIG_TOOLS = 512
_MAX_VERSIONS_PER_TOOL = 64
_MAX_CONFIG_VERSION_REQUESTS = 4096


class MiseConfigError(ValueError):
    """The mise config cannot be parsed within Sava's safe subset limits."""


def safe_name(value: Any) -> str | None:
    """Return a portable tool name using the language module's strict policy."""

    if not isinstance(value, str) or not _NAME_RE.fullmatch(value):
        return None
    if any(part.casefold() in _PRIVATE_PARTS for part in re.split(r"[._+-]+", value)):
        return None
    return value


def safe_version_request(value: Any) -> str | None:
    """Accept only portable requests safe to retain as a single argv item."""

    if not isinstance(value, str) or not _VERSION_REQUEST_RE.fullmatch(value):
        return None
    if any(part.casefold() in _PRIVATE_PARTS for part in re.split(r"[._+-]+", value)):
        return None
    return value


def _toml_string(value: str) -> str:
    # All callers validate against the ASCII allowlist above, so no TOML
    # escaping is needed and user text cannot introduce TOML syntax.
    return f'"{value}"'


def _serialize(tools: dict[str, str | list[str]], settings: dict[str, bool]) -> str:
    lines: list[str] = []
    if tools:
        lines.append("[tools]")
        for name, value in tools.items():
            if isinstance(value, str):
                lines.append(f"{_toml_string(name)} = {_toml_string(value)}")
            else:
                lines.append(
                    f"{_toml_string(name)} = [{', '.join(_toml_string(item) for item in value)}]"
                )
    if settings:
        if lines:
            lines.append("")
        lines.append("[settings]")
        for key, value in settings.items():
            lines.append(f"{key} = {'true' if value else 'false'}")
    return "\n".join(lines) + ("\n" if lines else "")


def sanitize_mise_config(text: str) -> tuple[str, bool]:
    """Return canonical safe TOML and whether any source fields were omitted.

    Only direct ``[tools]`` string/list requests and the inert, typed
    ``[settings].color`` output preference survive. Lists preserve their
    declared order and are rejected atomically per tool if any item is unsafe.
    Unknown roots, keys, settings and structured tool options are omitted and
    set the partial flag. Parse and limit errors are raised generically.
    """

    try:
        document = parse_toml_text(text)
    except TomlSafetyError:
        raise MiseConfigError("mise configuration is invalid or unsafe") from None

    partial = False
    tools: dict[str, str | list[str]] = {}
    settings: dict[str, bool] = {}
    total_requests = 0

    for root_key, raw_value in document.items():
        if root_key == "tools":
            if not isinstance(raw_value, dict):
                partial = True
                continue
            for raw_name, raw_requests in raw_value.items():
                name = safe_name(raw_name)
                if name is None:
                    partial = True
                    continue
                if name not in tools and len(tools) >= _MAX_CONFIG_TOOLS:
                    partial = True
                    continue
                was_list = isinstance(raw_requests, list)
                if isinstance(raw_requests, str):
                    requests = [raw_requests]
                elif was_list:
                    requests = raw_requests
                else:
                    partial = True
                    continue
                if not requests or len(requests) > _MAX_VERSIONS_PER_TOOL:
                    partial = True
                    continue
                if total_requests + len(requests) > _MAX_CONFIG_VERSION_REQUESTS:
                    partial = True
                    continue
                safe_requests = [safe_version_request(item) for item in requests]
                if any(item is None for item in safe_requests):
                    # Preserve the field atomically; do not make a mixed tool
                    # request look fully restored after silently dropping one.
                    partial = True
                    continue
                total_requests += len(safe_requests)
                values = [item for item in safe_requests if item is not None]
                tools[name] = values if was_list else values[0]
        elif root_key == "settings":
            if not isinstance(raw_value, dict):
                partial = True
                continue
            for key, value in raw_value.items():
                if key == "color" and type(value) is bool:
                    settings[key] = value
                else:
                    partial = True
        else:
            # env/vars/hooks/tasks/includes/aliases and all future mise
            # extensions are deliberately excluded by default.
            partial = True

    return _serialize(tools, settings), partial


__all__ = ["MiseConfigError", "safe_name", "safe_version_request", "sanitize_mise_config"]
