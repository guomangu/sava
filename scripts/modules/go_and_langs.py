#!/usr/bin/env python3
"""Conservative language-tool inventory with no HOME traversal."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from scripts.lib.json_safety import (
    JsonSafetyError,
    JsonSyntaxError,
    parse_json_text,
    read_bounded_regular_file,
)
from scripts.lib.policy_config import PolicyConfigError, load_sync_config
from scripts.lib.toml_safety import TomlSafetyError, parse_toml_bytes
from scripts.lib.mise_config import (
    MiseConfigError,
    safe_name as _safe_name,
    safe_version_request as _safe_version_request,
    sanitize_mise_config,
)


_ROOT = Path(__file__).resolve().parents[2]
_EXACT_VERSION_RE = re.compile(r"^[0-9]+(?:\.[0-9]+){2,}(?:[-+][A-Za-z0-9.+-]+)?$")
_MISE_LOCK_FORMATS = frozenset(range(7))
_MISE_LOCK_TOP_LEVEL_FIELDS = frozenset(
    {
        "lockfile_version",
        "tools",
        "tool-stubs",
        "conda-packages",
        "package-pins",
        "package-pin-conflicts",
        "skills",
    }
)
_MISE_LOCK_TOOL_FIELDS = frozenset(
    {
        "version",
        "backend",
        "options",
        "specifiers",
        "aube",
        "uv",
        "provenance",
        "unsupported_platforms",
        "repository_ids",
        "url",
        "url_api",
        "checksum",
        "checksum_source",
        "install",
        "additional_artifacts",
        "conda_deps",
        "signer",
        "attested_by",
        "size",
        "provenance_verified",
        "github_attestations",
        "owner",
        "platforms",
    }
)
_COMPOSER_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,99}/[a-z0-9][a-z0-9_.-]{0,99}$")
_GEMSPEC_RE = re.compile(r"^(.+)-[0-9][A-Za-z0-9.+_~-]*\.gemspec$")
_GO_PATH_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*(?:/[A-Za-z0-9][A-Za-z0-9._-]*)+$")
_PUBLIC_GO_HOSTS = {
    "github.com", "gitlab.com", "codeberg.org", "golang.org", "gopkg.in",
    "go.uber.org", "google.golang.org", "go.etcd.io", "go.mongodb.org",
    "go.opentelemetry.io", "k8s.io", "sigs.k8s.io",
}
_PRIVATE_PARTS = {"private", "internal", "corp", "company", "secret", "credential", "token"}
_KNOWN_EMPTY_RE = re.compile(
    r"(?i)^(?:no (?:installed )?(?:plugins?|tools?|packages?|gems?|modules?|dependencies|versions?)(?: are)?(?: installed)?|none)[.!]?$"
)
_MAX_OUTPUT = 2 * 1024 * 1024
_MAX_CONFIG_BYTES = 1024 * 1024
_MAX_CONFIG_TOOLS = 512
_MAX_VERSIONS_PER_TOOL = 64
_MAX_CONFIG_VERSION_REQUESTS = 4096
_MAX_MISE_LOCK_ENTRIES = 4096
_MAX_RAW_DIRECTORY_ENTRIES = 4096
_EMPTY: dict[str, Any] = {
    "go_modules": [],
    "mise_tools": [],
    "mise_config_tools": [],
    "mise_config_versions": {},
    "asdf_plugins": [],
    "asdf_config_tools": [],
    "asdf_config_versions": {},
    "sdkman_candidates": [],
    "gem_packages": [],
    "composer_packages": [],
}


def _section() -> dict[str, Any]:
    try:
        section = load_sync_config(_ROOT / "config" / "sync.toml").get("modules", {}).get("go_and_langs", {})
    except PolicyConfigError:
        return {}
    return section if isinstance(section, dict) else {}


def _enabled() -> bool:
    section = _section()
    return bool(section.get("enabled", True)) if section else False


def _safe_composer(value: Any) -> str | None:
    if not isinstance(value, str) or not _COMPOSER_RE.fullmatch(value):
        return None
    if any(part.casefold() in _PRIVATE_PARTS for part in re.split(r"[._/-]+", value)):
        return None
    return value


def _safe_go_module(value: Any) -> str | None:
    if not isinstance(value, str) or len(value) > 512 or not _GO_PATH_RE.fullmatch(value):
        return None
    parts = value.split("/")
    host = parts[0].casefold()
    if host not in _PUBLIC_GO_HOSTS or len(parts) < 3:
        return None
    if any(part.casefold() in _PRIVATE_PARTS for part in parts):
        return None
    return value


def _available(context: Mapping[str, Any], tool: str) -> bool:
    declared = context.get("available_tools")
    if isinstance(declared, (set, frozenset, list, tuple)):
        return tool in declared
    return shutil.which(tool) is not None


def _run(context: Mapping[str, Any], argv: list[str]) -> tuple[int, str]:
    runner = context.get("run_command")
    if not callable(runner):
        return 127, ""
    try:
        result = runner(argv, privileged=False, timeout=60)
    except (OSError, subprocess.SubprocessError, TimeoutError):
        return 1, ""
    code = getattr(result, "returncode", 1)
    output = getattr(result, "stdout", "")
    if isinstance(output, bytes):
        output = output.decode("utf-8", errors="replace")
    if not isinstance(output, str) or len(output.encode("utf-8", errors="replace")) > _MAX_OUTPUT:
        return 1, ""
    return (code if isinstance(code, int) else 1), output


def _home(context: Mapping[str, Any]) -> Path | None:
    value = context.get("home")
    if not isinstance(value, (str, os.PathLike)) or not os.fspath(value):
        return None
    path = Path(value)
    if not path.is_absolute() or ".." in path.parts or path == Path("/"):
        return None
    return path


def _read_tool_versions(
    home: Path | None,
) -> tuple[set[str], dict[str, list[str]], bool, bool]:
    if home is None:
        return set(), {}, False, False
    path = home / ".tool-versions"
    try:
        data = read_bounded_regular_file(
            path,
            max_bytes=_MAX_CONFIG_BYTES,
            distinguish_missing=True,
        )
    except FileNotFoundError:
        return set(), {}, False, False
    except JsonSafetyError:
        return set(), {}, True, True
    try:
        text = data.decode("utf-8", errors="strict")
    except UnicodeError:
        return set(), {}, True, True
    try:
        output: set[str] = set()
        versions: dict[str, list[str]] = {}
        malformed = False
        total_requests = 0
        for line in text.splitlines():
            # asdf permits inline comments. Remove them before splitting
            # so the comment text is never interpreted as a version.
            stripped = line.split("#", 1)[0].strip()
            if not stripped:
                continue
            fields = stripped.split()
            name = _safe_name(fields[0])
            if name is None:
                malformed = True
                continue
            if name not in output:
                if len(output) >= _MAX_CONFIG_TOOLS:
                    # The source file has a hard byte limit; continue
                    # scanning so an over-cap inventory is reported.
                    malformed = True
                    continue
                output.add(name)
                versions[name] = []
            else:
                # Duplicate declarations have manager-specific conflict
                # semantics. Invalidate this tool's full request instead
                # of silently keeping either declaration.
                malformed = True
                versions[name] = []
                continue
            if len(fields) < 2:
                malformed = True
                continue
            tool_versions: list[str] = []
            tool_bad = False
            for raw_version in fields[1:]:
                if total_requests >= _MAX_CONFIG_VERSION_REQUESTS or len(tool_versions) >= _MAX_VERSIONS_PER_TOOL:
                    malformed = True
                    tool_bad = True
                    continue
                version = _safe_version_request(raw_version)
                if version is None:
                    malformed = True
                    tool_bad = True
                    continue
                tool_versions.append(version)
                total_requests += 1
            versions[name] = [] if tool_bad else tool_versions
        return output, versions, malformed, True
    except (OSError, UnicodeError):
        # Parsing is performed on already-read text; this is a final guard
        # against unexpected iterator/decoder failures without exposing data.
        return set(), {}, True, True


def _tool_versions(home: Path | None) -> tuple[set[str], bool, bool]:
    """Compatibility helper returning the historical name-only result."""
    names, _versions, malformed, present = _read_tool_versions(home)
    return names, malformed, present


def _read_mise_config_tools(
    home: Path | None,
) -> tuple[set[str], dict[str, list[str]], bool, bool]:
    if home is None:
        return set(), {}, False, False
    path = home / ".config" / "mise" / "config.toml"
    try:
        data = read_bounded_regular_file(
            path,
            max_bytes=_MAX_CONFIG_BYTES,
            distinguish_missing=True,
        )
    except FileNotFoundError:
        return set(), {}, False, False
    except JsonSafetyError:
        return set(), {}, True, True
    try:
        text = data.decode("utf-8", errors="strict")
        _projected_text, filtered = sanitize_mise_config(text)
        # Keep the older name/version payload semantics for invalid tool
        # declarations: their safe name remains visible with an empty version
        # list, preventing an unsafe latest fallback. The dotfiles transfer
        # uses the projected text and never carries the rejected declaration.
        document = parse_toml_bytes(data, max_bytes=_MAX_CONFIG_BYTES)
        tools = document.get("tools", {})
        if not isinstance(tools, dict):
            return set(), {}, True, True
        names: set[str] = set()
        versions: dict[str, list[str]] = {}
        malformed = filtered
        total_requests = 0
        for raw_name, raw_versions in tools.items():
            name = _safe_name(raw_name)
            if name is None:
                malformed = True
                continue
            if name not in names and len(names) >= _MAX_CONFIG_TOOLS:
                malformed = True
                continue
            names.add(name)
            # Only direct string and string-array requests have a portable,
            # side-effect-free meaning here. Structured tool options can
            # include hooks, environment, URLs, or platform-specific actions.
            if isinstance(raw_versions, str):
                raw_requests = [raw_versions]
            elif isinstance(raw_versions, list):
                raw_requests = raw_versions
            else:
                versions[name] = []
                malformed = True
                continue
            requests: list[str] = []
            tool_bad = False
            for raw_version in raw_requests:
                if total_requests >= _MAX_CONFIG_VERSION_REQUESTS or len(requests) >= _MAX_VERSIONS_PER_TOOL:
                    malformed = True
                    tool_bad = True
                    continue
                version = _safe_version_request(raw_version)
                if version is None:
                    malformed = True
                    tool_bad = True
                    continue
                requests.append(version)
                total_requests += 1
            if not requests:
                malformed = True
                tool_bad = True
            versions[name] = [] if tool_bad else requests
        return names, versions, malformed, True
    except (TomlSafetyError, MiseConfigError, UnicodeError):
        return set(), {}, True, True


def _mise_config_tools(home: Path | None) -> tuple[set[str], bool, bool]:
    """Compatibility helper returning the historical name-only result."""
    names, _versions, malformed, present = _read_mise_config_tools(home)
    return names, malformed, present


def _lock_exact_version(value: Any) -> str | None:
    version = _safe_version_request(value)
    if version is None or not _is_exact_version_request(version):
        return None
    return version


def _lock_transfer_version(value: Any) -> str | None:
    """Allow the system selector alongside concrete lock versions in manifests."""
    version = _safe_version_request(value)
    if version is not None and version.casefold() == "system":
        return version
    return _lock_exact_version(value)


def _mise_lock_versions_for_tool(
    raw_entries: Any,
    requests: list[str],
    lockfile_version: int,
) -> tuple[list[str], bool]:
    """Resolve one config tool's requests to exact, metadata-free lock versions."""
    if (
        not requests
        or len(requests) > _MAX_VERSIONS_PER_TOOL
        or len({request.casefold() for request in requests}) != len(requests)
        or any(_safe_version_request(request) is None for request in requests)
    ):
        return [], True
    exact_requests = [request for request in requests if request.casefold() != "system"]
    if not exact_requests:
        # A system selector has no lock entry and needs no install action.
        return list(requests), False

    if isinstance(raw_entries, dict):
        entries = [raw_entries]
    elif isinstance(raw_entries, list) and all(
        isinstance(item, dict) for item in raw_entries
    ):
        entries = raw_entries
    else:
        return [], True
    if not entries or len(entries) > _MAX_VERSIONS_PER_TOOL:
        return [], True

    exact_versions: list[str] = []
    specifier_records: dict[str, list[str]] = {}
    malformed = False
    for entry in entries:
        if any(key not in _MISE_LOCK_TOOL_FIELDS for key in entry):
            malformed = True
        version = _lock_exact_version(entry.get("version"))
        if version is None:
            malformed = True
            exact_versions.append("")
        else:
            exact_versions.append(version)

        options = entry.get("options", {})
        if not isinstance(options, dict) or options:
            malformed = True
        if "aube" in entry or "uv" in entry:
            malformed = True
        if "platforms" in entry and not isinstance(entry["platforms"], dict):
            malformed = True

        if lockfile_version == 0:
            if "specifiers" in entry:
                malformed = True
            continue

        specifiers = entry.get("specifiers")
        if not isinstance(specifiers, list) or not specifiers:
            malformed = True
            continue
        safe_specifiers: list[str] = []
        for raw_specifier in specifiers:
            specifier = _safe_version_request(raw_specifier)
            if specifier is None:
                malformed = True
                continue
            safe_specifiers.append(specifier)
        if len(set(safe_specifiers)) != len(safe_specifiers):
            malformed = True
        for specifier in safe_specifiers:
            if version is not None:
                specifier_records.setdefault(specifier, []).append(version)

    if malformed:
        return [], True

    if lockfile_version == 0:
        resolved: dict[str, str] = {}
        for request in exact_requests:
            if _lock_exact_version(request) is None:
                return [], True
            matches = [
                version
                for version in exact_versions
                if version == request
            ]
            if len(matches) != 1:
                return [], True
            resolved[request] = matches[0]
        return [
            request if request.casefold() == "system" else resolved[request]
            for request in requests
        ], False

    resolved = {}
    for request in exact_requests:
        matches = specifier_records.get(request, [])
        if len(matches) != 1:
            return [], True
        resolved[request] = matches[0]
    return [
        request if request.casefold() == "system" else resolved[request]
        for request in requests
    ], False


def _read_mise_lock_versions(
    home: Path | None,
    config_names: set[str],
    config_versions: dict[str, list[str]],
) -> tuple[dict[str, list[str]], bool, bool]:
    """Read exact global mise pins without retaining lock metadata or sidecars."""
    if home is None:
        return {}, False, False
    path = home / ".config" / "mise" / "mise.lock"
    try:
        data = read_bounded_regular_file(
            path,
            max_bytes=_MAX_CONFIG_BYTES,
            distinguish_missing=True,
        )
    except FileNotFoundError:
        return {}, False, False
    except JsonSafetyError:
        return {name: [] for name in sorted(config_names, key=str.casefold)}, True, True

    ordered_names = sorted(config_names, key=str.casefold)
    empty = {name: [] for name in ordered_names}
    try:
        document = parse_toml_bytes(data, max_bytes=_MAX_CONFIG_BYTES)
    except TomlSafetyError:
        return empty, True, True

    if any(key not in _MISE_LOCK_TOP_LEVEL_FIELDS for key in document):
        return empty, True, True
    raw_format = document.get("lockfile_version", 0)
    if (
        isinstance(raw_format, bool)
        or not isinstance(raw_format, int)
        or raw_format not in _MISE_LOCK_FORMATS
    ):
        return empty, True, True
    lockfile_version = raw_format
    raw_tools = document.get("tools", {})
    if not isinstance(raw_tools, dict) or len(raw_tools) > _MAX_CONFIG_TOOLS:
        return empty, True, True
    if not config_names and raw_tools:
        # A nonempty lock without readable config requests cannot be associated
        # safely with the installed tool list or migrated as exact pins.
        return empty, True, True

    total_entries = 0
    for name in ordered_names:
        raw_entries = raw_tools.get(name)
        if isinstance(raw_entries, list):
            total_entries += len(raw_entries)
        elif isinstance(raw_entries, dict):
            total_entries += 1
    if total_entries > _MAX_MISE_LOCK_ENTRIES:
        return empty, True, True

    result: dict[str, list[str]] = {}
    malformed = False
    for name in ordered_names:
        versions, tool_bad = _mise_lock_versions_for_tool(
            raw_tools.get(name), config_versions.get(name, []), lockfile_version
        )
        result[name] = versions
        malformed |= tool_bad
    return result, malformed, True


def _sdkman_candidates(home: Path | None) -> tuple[list[str], bool]:
    if home is None:
        return [], False
    root = home / ".sdkman" / "candidates"
    try:
        if root.is_symlink() or not root.is_dir():
            return [], root.exists() or root.is_symlink()
        found: set[str] = set()
        malformed = False
        for name in os.listdir(root):
            item = root / name
            if item.is_symlink() or not item.is_dir():
                continue
            safe = _safe_name(name)
            if safe is None:
                malformed = True
            else:
                found.add(safe)
        return sorted(found, key=str.casefold), malformed
    except OSError:
        return [], True


def _parse_name_lines(output: str) -> list[str]:
    if _KNOWN_EMPTY_RE.fullmatch(output.strip()):
        return []
    result: set[str] = set()
    for line in output.splitlines():
        candidate = line.strip().split()[0] if line.strip() else ""
        name = _safe_name(candidate)
        if name and name.casefold() not in {"name", "plugin", "plugins", "installed", "version"}:
            result.add(name)
    return sorted(result, key=str.casefold)


def _unrecognized_name_lines(output: str) -> bool:
    for line in output.splitlines():
        value = line.strip()
        if not value or value.startswith("#") or _KNOWN_EMPTY_RE.fullmatch(value):
            continue
        if value.casefold() in {"name", "plugin", "plugins", "installed", "version"}:
            continue
        if _safe_name(value) is None:
            return True
    return False


def _parse_mise(output: str) -> list[str]:
    try:
        document = parse_json_text(output, max_bytes=_MAX_OUTPUT, max_containers=128)
    except JsonSyntaxError:
        return _parse_name_lines(output)
    names: set[str] = set()
    if isinstance(document, dict):
        # Current mise JSON uses tool identifiers as object keys; versions and
        # install paths remain transient and are never copied to the payload.
        for key, _value in document.items():
            safe = _safe_name(key)
            if safe:
                names.add(safe)
    elif isinstance(document, list):
        for item in document:
            candidate = item.get("tool") or item.get("name") if isinstance(item, dict) else item
            safe = _safe_name(candidate)
            if safe:
                names.add(safe)
    return sorted(names, key=str.casefold)


def _parse_mise_installed_versions(output: str) -> tuple[dict[str, set[str]], bool]:
    """Extract safe installed version labels without retaining other JSON data."""
    try:
        document = parse_json_text(output, max_bytes=_MAX_OUTPUT, max_containers=128)
    except JsonSyntaxError:
        # Older mise versions or wrappers may still emit text. The names can
        # use the existing syntax-only fallback, but no installed versions
        # can be proven from that response.
        return {}, True
    if not isinstance(document, dict):
        return {}, True
    installed: dict[str, set[str]] = {}
    malformed = False
    for raw_name, raw_records in document.items():
        name = _safe_name(raw_name)
        if name is None:
            malformed = True
            continue
        if isinstance(raw_records, list):
            records = raw_records
        elif isinstance(raw_records, dict):
            records = [raw_records]
        else:
            malformed = True
            continue
        versions: set[str] = set()
        for record in records:
            if isinstance(record, str):
                raw_version = record
            elif isinstance(record, dict):
                raw_version = record.get("version")
            else:
                malformed = True
                continue
            version = _safe_version_request(raw_version)
            if version is None:
                malformed = True
                continue
            versions.add(version)
        if versions:
            installed[name] = versions
    return installed, malformed


def _parse_asdf_installed_versions(output: str) -> tuple[set[str], bool]:
    if _KNOWN_EMPTY_RE.fullmatch(output.strip()):
        return set(), False
    versions: set[str] = set()
    malformed = False
    for line in output.splitlines():
        value = line.strip()
        if not value:
            continue
        if value.startswith("*"):
            value = value[1:].strip()
        # asdf list emits one version per line; don't guess at decorated or
        # otherwise unfamiliar output.
        if any(character.isspace() for character in value):
            malformed = True
            continue
        version = _safe_version_request(value)
        if version is None:
            malformed = True
            continue
        versions.add(version)
    return versions, malformed


def _is_exact_version_request(value: str) -> bool:
    # Prefixes and aliases are valid but cannot be compared to installed
    # concrete versions without asking the manager to resolve them.
    return bool(_EXACT_VERSION_RE.fullmatch(value))


def _unrecognized_mise(output: str) -> bool:
    try:
        document = parse_json_text(output, max_bytes=_MAX_OUTPUT, max_containers=128)
    except JsonSyntaxError:
        return _unrecognized_name_lines(output)
    if isinstance(document, dict):
        return any(
            _safe_name(key) is None or not isinstance(value, (list, dict))
            for key, value in document.items()
        )
    if isinstance(document, list):
        for item in document:
            candidate = item.get("tool") or item.get("name") if isinstance(item, dict) else item
            if _safe_name(candidate) is None:
                return True
        return False
    return True


def _bounded_scandir(directory: Path) -> tuple[list[os.DirEntry[str]], bool]:
    """Read at most 4097 raw entries and discard an over-cap directory."""
    entries: list[os.DirEntry[str]] = []
    with os.scandir(directory) as iterator:
        for entry in iterator:
            if len(entries) == _MAX_RAW_DIRECTORY_ENTRIES:
                # The 4097th entry proves the inventory is over cap. Returning
                # from the context closes the iterator and discards the first
                # 4096 entries so no order-dependent subset is exposed.
                return [], True
            entries.append(entry)
    return entries, False


def _go_modules(context: Mapping[str, Any], home: Path | None) -> tuple[list[str], bool]:
    if not _available(context, "go"):
        return [], False
    code, output = _run(context, ["go", "env", "GOPATH"])
    if code != 0:
        return [], True
    if home is None:
        return [], True
    roots: list[Path] = []
    incomplete = False
    for raw in output.strip().split(os.pathsep):
        if not raw:
            incomplete = True
            continue
        candidate = Path(raw)
        if not candidate.is_absolute() or ".." in candidate.parts:
            continue
        try:
            resolved = candidate.resolve(strict=False)
            resolved_home = home.resolve(strict=False)
            if resolved == resolved_home or resolved.is_relative_to(resolved_home):
                roots.append(resolved / "bin")
        except OSError:
            continue
    modules: set[str] = set()
    seen = 0
    for directory in roots:
        try:
            if directory.is_symlink() or not directory.is_dir():
                continue
            raw_entries, exceeded = _bounded_scandir(directory)
        except OSError:
            incomplete = True
            continue
        if exceeded:
            incomplete = True
            continue
        entries = sorted(raw_entries, key=lambda entry: (entry.name.casefold(), entry.name))
        candidates: list[os.DirEntry[str]] = []
        for entry in entries:
            try:
                if _safe_name(entry.name) and entry.is_file(follow_symlinks=False):
                    candidates.append(entry)
            except OSError:
                incomplete = True
        if len(candidates) > 256:
            incomplete = True
        for entry in candidates[:256]:
            if seen >= 512:
                incomplete = True
                break
            seen += 1
            code, metadata = _run(context, ["go", "version", "-m", entry.path])
            if code != 0:
                incomplete = True
                continue
            # Only the main module path is retained; no build flags, source
            # paths, versions, dependency graph, or binary content is exported.
            found_module = False
            for line in metadata.splitlines():
                stripped = line.strip().split()
                if len(stripped) >= 2 and stripped[0] == "path":
                    found_module = True
                    module = _safe_go_module(stripped[1])
                    if module:
                        modules.add(module)
                    else:
                        incomplete = True
                    break
            if not found_module:
                incomplete = True
    return sorted(modules, key=lambda module: (module.casefold(), module)), incomplete


def _user_gems(context: Mapping[str, Any], home: Path | None) -> tuple[list[str], bool]:
    """List gem names from only RubyGems' explicit user specifications directory."""
    if home is None:
        return [], True
    code, output = _run(context, ["gem", "--norc", "env", "user_gemhome"])
    if code != 0:
        return [], True
    raw_path = output.strip()
    if not raw_path or "\n" in raw_path or "\x00" in raw_path:
        return [], bool(raw_path)
    candidate = Path(raw_path)
    if not candidate.is_absolute() or ".." in candidate.parts:
        return [], True
    try:
        resolved_home = home.resolve(strict=False)
        resolved_gem_home = candidate.resolve(strict=False)
        if not resolved_gem_home.is_relative_to(resolved_home):
            return [], True
        specs = resolved_gem_home / "specifications"
        if specs.is_symlink():
            return [], True
        if not specs.exists():
            return [], False
        if not specs.is_dir():
            return [], True
        raw_entries, exceeded = _bounded_scandir(specs)
        if exceeded:
            return [], True
        names: set[str] = set()
        incomplete = False
        entries = sorted(raw_entries, key=lambda entry: (entry.name.casefold(), entry.name))
        for entry in entries:
            if not entry.name.endswith(".gemspec") or entry.is_symlink() or not entry.is_file(follow_symlinks=False):
                continue
            match = _GEMSPEC_RE.fullmatch(entry.name)
            if match is None:
                incomplete = True
                continue
            name = _safe_name(match.group(1))
            if name is None:
                incomplete = True
            else:
                names.add(name)
        return sorted(names, key=lambda name: (name.casefold(), name)), incomplete
    except OSError:
        return [], True


def _inventory(
    context: Mapping[str, Any], *, include_disabled: bool = False
) -> tuple[dict[str, Any], set[str], bool, dict[str, dict[str, set[str]]]]:
    result = dict(_EMPTY)
    result = {key: (dict(value) if isinstance(value, dict) else list(value)) for key, value in result.items()}
    available: set[str] = set()
    incomplete = False
    installed_versions: dict[str, dict[str, set[str]]] = {"mise": {}}
    home = _home(context)
    options = _section()
    collect_go = include_disabled or bool(options.get("collect_go_module_names", True))
    collect_mise = include_disabled or bool(options.get("collect_mise", True))
    collect_asdf = include_disabled or bool(options.get("collect_asdf", True))
    collect_sdkman = include_disabled or bool(options.get("collect_sdkman_candidates", True))
    collect_gems = include_disabled or bool(options.get("collect_user_gems", True))
    collect_composer = include_disabled or bool(options.get("collect_composer_global_packages", True))
    if collect_go and _available(context, "go"):
        available.add("go")
        result["go_modules"], failed = _go_modules(context, home)
        incomplete |= failed
    if collect_mise:
        if _available(context, "mise"):
            available.add("mise")
            code, output = _run(context, ["mise", "ls", "--installed", "--json"])
            if code == 0:
                try:
                    result["mise_tools"] = _parse_mise(output)
                    unrecognized = _unrecognized_mise(output)
                    installed_versions["mise"], versions_bad = _parse_mise_installed_versions(output)
                except JsonSafetyError:
                    # Unsafe or oversized JSON is rejected as one partial source;
                    # never fall back to treating its contents as text.
                    result["mise_tools"] = []
                    installed_versions["mise"] = {}
                    incomplete = True
                else:
                    incomplete |= unrecognized or versions_bad
            else:
                incomplete = True
        config_names, config_versions, config_bad, _config_present = _read_mise_config_tools(home)
        result["mise_config_tools"] = sorted(config_names, key=str.casefold)
        result["mise_config_versions"] = config_versions
        incomplete |= config_bad
        if config_names or config_bad:
            available.add("mise-config")
        lock_versions, lock_bad, lock_present = _read_mise_lock_versions(
            home, config_names, config_versions
        )
        if lock_present:
            result["mise_lock_versions"] = lock_versions
            if config_bad or (lock_bad and not config_names):
                # Without usable config requests, keep installed tools
                # lock-aware and prevent latest fallback without copying
                # lock-only names.
                for name in result["mise_tools"]:
                    result["mise_lock_versions"].setdefault(name, [])
            available.add("mise-lock")
        incomplete |= lock_bad
    if collect_asdf:
        if _available(context, "asdf"):
            available.add("asdf")
            code, output = _run(context, ["asdf", "plugin", "list"])
            if code == 0:
                result["asdf_plugins"] = _parse_name_lines(output)
                if _unrecognized_name_lines(output):
                    incomplete = True
            else:
                incomplete = True
        config_names, config_versions, config_bad, _config_present = _read_tool_versions(home)
        result["asdf_config_tools"] = sorted(config_names, key=str.casefold)
        result["asdf_config_versions"] = config_versions
        incomplete |= config_bad
        if config_names or config_bad:
            available.add("asdf-config")
    if collect_sdkman:
        result["sdkman_candidates"], sdkman_bad = _sdkman_candidates(home)
        incomplete |= sdkman_bad
    if result["sdkman_candidates"] or (collect_sdkman and sdkman_bad):
        available.add("sdkman-data")
    if collect_gems and _available(context, "gem"):
        available.add("gem")
        result["gem_packages"], failed = _user_gems(context, home)
        incomplete |= failed
    if collect_composer and _available(context, "composer"):
        available.add("composer")
        code, output = _run(
            context,
            ["composer", "global", "show", "--name-only", "--no-ansi", "--no-interaction", "--no-plugins", "--no-scripts"],
        )
        if code == 0:
            result["composer_packages"] = sorted(
                {name for line in output.splitlines() if (name := _safe_composer(line.strip()))},
                key=str.casefold,
            )
            if output.strip() and not result["composer_packages"] and not _KNOWN_EMPTY_RE.fullmatch(output.strip()):
                incomplete = True
            elif any(
                line.strip()
                and not _KNOWN_EMPTY_RE.fullmatch(line.strip())
                and _safe_composer(line.strip()) is None
                for line in output.splitlines()
            ):
                incomplete = True
        else:
            incomplete = True
    return result, available, incomplete, installed_versions


def collect(context: Mapping[str, Any]) -> tuple[dict[str, Any], int, str]:
    """Collect tool IDs; inspect only exact config files and direct GOPATH/bin entries."""
    if not _enabled():
        return dict(_EMPTY), 10, "Module langages désactivé."
    payload, available, incomplete, _installed_versions = _inventory(context)
    if not available:
        return payload, 10, "Gestionnaires de langages absents; collecte ignorée."
    count = sum(len(value) for value in payload.values())
    if incomplete:
        return payload, 20, f"Inventaire des langages partiel; {count} identifiant(s) sûr(s) conservé(s)."
    return payload, 0, f"{count} identifiant(s) d’outils et de paquets collecté(s)."


def _validate(payload: Mapping[str, Any]) -> dict[str, Any] | None:
    validators = {
        "go_modules": _safe_go_module,
        "mise_tools": _safe_name,
        "mise_config_tools": _safe_name,
        "asdf_plugins": _safe_name,
        "asdf_config_tools": _safe_name,
        "sdkman_candidates": _safe_name,
        "gem_packages": _safe_name,
        "composer_packages": _safe_composer,
    }
    result: dict[str, Any] = {}
    for field, validator in validators.items():
        raw = payload.get(field, [])
        if not isinstance(raw, list):
            return None
        safe = [validator(item) for item in raw]
        if any(item is None for item in safe):
            return None
        result[field] = sorted(set(safe), key=str.casefold)  # type: ignore[arg-type]
    total_requests = 0
    for field in ("mise_config_versions", "asdf_config_versions"):
        raw_versions = payload.get(field, {})
        if not isinstance(raw_versions, dict) or len(raw_versions) > _MAX_CONFIG_TOOLS:
            return None
        versions: dict[str, list[str]] = {}
        for raw_name, raw_requests in raw_versions.items():
            name = _safe_name(raw_name)
            if name is None or not isinstance(raw_requests, list):
                return None
            if len(raw_requests) > _MAX_VERSIONS_PER_TOOL:
                return None
            checked = [_safe_version_request(item) for item in raw_requests]
            if any(item is None for item in checked):
                return None
            total_requests += len(checked)
            if total_requests > _MAX_CONFIG_VERSION_REQUESTS:
                return None
            # Keep each list in source order: version managers use its first
            # item as the default when several versions are declared.
            versions[name] = list(checked)
        result[field] = dict(sorted(versions.items(), key=lambda item: item[0].casefold()))
    if "mise_lock_versions" in payload:
        raw_lock_versions = payload.get("mise_lock_versions")
        if not isinstance(raw_lock_versions, dict) or len(raw_lock_versions) > _MAX_CONFIG_TOOLS:
            return None
        lock_versions: dict[str, list[str]] = {}
        for raw_name, raw_versions in raw_lock_versions.items():
            name = _safe_name(raw_name)
            if name is None or not isinstance(raw_versions, list):
                return None
            if len(raw_versions) > _MAX_VERSIONS_PER_TOOL:
                return None
            checked = [_lock_transfer_version(item) for item in raw_versions]
            if any(item is None for item in checked):
                return None
            total_requests += len(checked)
            if total_requests > _MAX_CONFIG_VERSION_REQUESTS:
                return None
            lock_versions[name] = list(checked)
        result["mise_lock_versions"] = dict(
            sorted(lock_versions.items(), key=lambda item: item[0].casefold())
        )
    return result


def apply(payload: Mapping[str, Any], context: Mapping[str, Any]) -> tuple[int, str]:
    """Restore portable language-tool requests; SDKMAN remains a safe partial."""
    if not isinstance(payload, Mapping):
        return 1, "Manifeste langages invalide."
    requested = _validate(payload)
    if requested is None:
        return 1, "Le manifeste contient un identifiant de langage non autorisé."
    if not _enabled():
        return 10, "Module langages désactivé."
    count = sum(map(len, requested.values()))
    if not count:
        return 10, "Aucun outil de langage déclaré."
    installed, available, incomplete, installed_versions = _inventory(
        context, include_disabled=True
    )
    if not available:
        return 10, "Gestionnaires de langages absents sur la cible."
    plans: list[list[str]] = []
    mise_config_names = set(requested["mise_config_tools"]) | set(
        requested["mise_config_versions"]
    )
    lock_mode = "mise_lock_versions" in payload
    mise_lock_versions = requested.get("mise_lock_versions", {})
    mise_config_names.update(mise_lock_versions)
    asdf_config_names = set(requested["asdf_config_tools"]) | set(
        requested["asdf_config_versions"]
    )
    manager_fields = (
        ("go", "go_modules"),
        ("mise", "mise_tools"),
        ("asdf", "asdf_plugins"),
        ("gem", "gem_packages"),
        ("composer", "composer_packages"),
    )
    for manager, field in manager_fields:
        wanted = requested[field]
        if not wanted:
            continue
        if manager not in available:
            incomplete = True
            continue
        current = set(installed[field])
        for name in wanted:
            # A tool with a configuration request is handled below, where its
            # declared version takes precedence over the generic latest path.
            if manager == "mise" and name in mise_config_names:
                continue
            if manager == "asdf" and name in asdf_config_names:
                continue
            if name in current:
                continue
            if manager == "go":
                plans.append(["go", "install", f"{name}@latest"])
            elif manager == "mise":
                plans.append(["mise", "install", f"{name}@latest"])
            elif manager == "asdf":
                plans.append(["asdf", "plugin", "add", name])
            elif manager == "gem":
                plans.append(["gem", "--norc", "install", name, "--user-install", "--no-document"])
            else:
                plans.append(
                    ["composer", "global", "require", "--no-interaction", "--no-progress", "--no-scripts", "--no-plugins", name]
                )
    for manager, field, versions_field in (
        ("mise", "mise_config_tools", "mise_config_versions"),
        ("asdf", "asdf_config_tools", "asdf_config_versions"),
    ):
        lock_aware = manager == "mise" and lock_mode
        version_map_present = lock_aware or versions_field in payload
        version_map = (
            mise_lock_versions if lock_aware else requested[versions_field]
        )
        names = set(requested[field]) | set(requested[versions_field]) | set(version_map)
        if not names:
            continue
        if manager not in available:
            incomplete = True
            continue
        current = set(installed["mise_tools" if manager == "mise" else "asdf_plugins"])
        for name in sorted(names, key=str.casefold):
            if manager == "mise":
                if version_map_present:
                    # The new format records empty lists for understood but
                    # unsupported requests. Never turn those into "latest".
                    if name not in version_map:
                        incomplete = True
                        continue
                    versions = version_map[name]
                    if not versions:
                        incomplete = True
                        continue
                    existing = installed_versions["mise"].get(name, set())
                    for version in versions:
                        if version.casefold() == "system":
                            # The system tool is supplied by the target OS; it
                            # is a selector, not a version to install.
                            continue
                        if _is_exact_version_request(version) and version in existing:
                            continue
                        plans.append(["mise", "install", f"{name}@{version}"])
                elif name not in current:
                    # Version maps were absent in pre-J24 manifests.
                    plans.append(["mise", "install", f"{name}@latest"])
                continue

            if version_map_present:
                if name not in version_map:
                    incomplete = True
                    continue
                versions = version_map[name]
                if not versions:
                    incomplete = True
                    continue
                installable_versions = [
                    version for version in versions if version.casefold() != "system"
                ]
                if not installable_versions:
                    # asdf delegates system versions to PATH and needs no
                    # plugin checkout for a pure system declaration.
                    continue
                code, output = _run(context, ["asdf", "list", name])
                existing, list_bad = _parse_asdf_installed_versions(output) if code == 0 else (set(), False)
                incomplete |= list_bad
                if name not in current and not existing:
                    plans.append(["asdf", "plugin", "add", name])
                for version in installable_versions:
                    if _is_exact_version_request(version) and version in existing:
                        continue
                    plans.append(["asdf", "install", name, version])
            else:
                # Version maps were absent in pre-J24 manifests.
                if name not in current:
                    plans.append(["asdf", "plugin", "add", name])
                code, output = _run(context, ["asdf", "list", name])
                if code != 0 or not output.strip():
                    plans.append(["asdf", "install", name, "latest"])
    # asdf plugin IDs alone do not prove that any version of the tool exists.
    asdf_requested = set(requested["asdf_plugins"])
    for name in sorted(asdf_requested, key=str.casefold):
        if name in asdf_config_names:
            continue
        code, versions = _run(context, ["asdf", "list", name])
        if code != 0 or not versions.strip():
            plans.append(["asdf", "install", name, "latest"])
    plans = list(dict.fromkeys(tuple(command) for command in plans))
    # SDKMAN requires its shell function and can prompt for a version choice.
    # The collector remains useful, but restoration is reported partial.
    sdkman = requested["sdkman_candidates"]
    if sdkman:
        incomplete = True
    if bool(context.get("dry_run", False)):
        return (20 if incomplete else 0), f"Simulation : {len(plans) + len(sdkman)} action(s) prévues; aucune écriture effectuée."

    applied = 0
    for command in plans:
        argv = list(command)
        code, _output = _run(context, argv)
        if code == 0:
            applied += 1
        else:
            incomplete = True
    if incomplete:
        return 20, f"Restauration des langages partielle; {applied} action(s) réussie(s)."
    return 0, f"{applied} outil(s) de langage installé(s); éléments déjà présents conservés."


if __name__ == "__main__":
    raise SystemExit("Ce module est lancé par l’orchestrateur Sava.")
