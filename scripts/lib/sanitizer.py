#!/usr/bin/env python3
"""Pure, standard-library sanitizing and audit helpers for Sava manifests.

This module deliberately does not walk the filesystem, inspect the real home
directory, or access the network. Callers must pass collected values in and
must run :func:`audit_manifest` before publishing a manifest.
"""

from __future__ import annotations

import fnmatch
import json
import math
import os
import re
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Iterable

try:
    from .policy_config import (
        MAX_CONFIG_FILE_BYTES,
        PolicyConfigError,
        PolicyConfigMissing,
        load_policy_toml,
        load_sync_config,
    )
except ImportError:  # Running from scripts/lib directly.
    from policy_config import (  # type: ignore[no-redef]
        MAX_CONFIG_FILE_BYTES,
        PolicyConfigError,
        PolicyConfigMissing,
        load_policy_toml,
        load_sync_config,
    )


class SanitizationError(ValueError):
    """A value cannot be safely normalized or serialized."""


@dataclass(frozen=True)
class Finding:
    """A redacted audit result; it never contains the matched value."""

    location: str
    rule: str

    @property
    def path(self) -> str:
        """Compatibility alias for callers that prefer ``path``."""

        return self.location


_DEFAULT_ROOT = Path(__file__).resolve().parents[2]
_IDENTITY_KEYS = {
    "hostname",
    "host_name",
    "machine_name",
    "username",
    "user",
    "user_name",
    "useremail",
    "user_email",
    "email",
    "source_username",
    "source_hostname",
    "realname",
    "real_name",
}
_EMAIL_RE = re.compile(r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b")
_HOME_RE = re.compile(r"(?<![A-Za-z0-9_.-])/(?:home|Users)/[^/\s\"']+")
_SAFE_COMPONENT_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_USERNAME_VALUE_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,31}$")
_HOSTNAME_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_HOSTNAME_VALUE_RE = re.compile(
    r"^(?=.{1,253}$)" + _HOSTNAME_LABEL + r"(?:\." + _HOSTNAME_LABEL + r")*$"
)
_GNOME_EXTENSION_UUID_PATH_RE = re.compile(r"^\$\.modules\.gnome\.extensions\[\d+\]\.uuid$")
# Keep this grammar aligned with scripts/modules/gnome.py::_UUID_RE. Importing
# that module here would create a cycle because the GNOME module uses this file.
_GNOME_EXTENSION_UUID_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,78}[A-Za-z0-9])?@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)
_DROP = object()


def load_rules(path: str | os.PathLike[str] | None = None) -> dict[str, Any]:
    """Load sanitizer TOML and its adjacent project sync configuration.

    ``path`` may name ``sanitize-rules.toml`` or a project/config directory.
    The default reads only Sava's own files relative to this module; it never
    consults user configuration or environment secrets.
    """

    if path is None:
        config_dir = _DEFAULT_ROOT / "config"
        rules_path = config_dir / "sanitize-rules.toml"
    else:
        supplied = Path(path)
        if supplied.is_dir():
            config_dir = supplied / "config" if (supplied / "config").is_dir() else supplied
            rules_path = config_dir / "sanitize-rules.toml"
        else:
            rules_path = supplied
            config_dir = rules_path.parent

    sync_path = config_dir / "sync.toml"
    sync_rules: dict[str, Any] = {}
    max_bytes = MAX_CONFIG_FILE_BYTES
    try:
        sync_rules = load_sync_config(sync_path)
        runtime = sync_rules.get("runtime", {})
        max_bytes = runtime.get("max_config_file_bytes", MAX_CONFIG_FILE_BYTES)
    except PolicyConfigMissing:
        pass
    except PolicyConfigError as exc:
        raise SanitizationError("Impossible de charger la politique Sava.") from exc

    try:
        rules = load_policy_toml(rules_path, max_bytes=max_bytes)
    except PolicyConfigError as exc:
        raise SanitizationError("Impossible de charger les règles d’assainissement.") from exc

    # Keep the raw TOML tables intact for consumers and expose the adjacent
    # project policy using one explicit key for the audit and dotfile engine.
    loaded = dict(rules)
    loaded["sync"] = sync_rules
    return loaded


def _rules_or_default(rules: dict[str, Any] | None) -> dict[str, Any]:
    return rules if rules is not None else load_rules()


def _identity_rules(rules: dict[str, Any]) -> dict[str, Any]:
    identity = rules.get("identity", {})
    return identity if isinstance(identity, dict) else {}


def _configured_home(home: str | os.PathLike[str] | None) -> str | None:
    if home is None:
        candidate = os.environ.get("HOME")
    else:
        candidate = os.fspath(home)
    if not candidate:
        return None
    normalized = os.path.normpath(candidate)
    if normalized in {"", ".", "/"}:
        return None
    return normalized.rstrip("/")


def _replace_home(text: str, home: str | None, token: str) -> str:
    if not home:
        return text
    escaped = re.escape(home)
    pattern = re.compile(rf"(?<![A-Za-z0-9_.-]){escaped}(?=$|[/\\])")
    return pattern.sub(lambda _match: token, text)


def _validate_source_identity(value: str | None, kind: str) -> str | None:
    """Validate an ephemeral identity value without including it in errors."""

    if value is None:
        return None
    validator = _USERNAME_VALUE_RE if kind == "username" else _HOSTNAME_VALUE_RE
    if not isinstance(value, str) or not validator.fullmatch(value):
        raise SanitizationError(f"Identité source {kind} invalide; assainissement annulé.")
    return value


def _validated_identities(
    source_username: str | None,
    source_hostname: str | None,
) -> tuple[str | None, str | None]:
    username = _validate_source_identity(source_username, "username")
    hostname = _validate_source_identity(source_hostname, "hostname")
    if username is not None and hostname is not None and username.casefold() == hostname.casefold():
        raise SanitizationError("Identités source ambiguës; assainissement annulé.")
    return username, hostname


def _identity_pattern(value: str, kind: str) -> re.Pattern[str]:
    # Treat punctuation valid in an identity as part of the token, so e.g.
    # user `ann` does not match inside `channel` or `annex`.
    if kind == "username":
        boundary_chars = "A-Za-z0-9_.-"
    elif kind == "hostname" and "." not in value:
        # A short host may be embedded as a DNS label in its FQDN.
        boundary_chars = "A-Za-z0-9-"
    else:
        boundary_chars = "A-Za-z0-9.-"
    return re.compile(
        rf"(?<![{boundary_chars}]){re.escape(value)}(?![{boundary_chars}])",
        re.IGNORECASE,
    )


def _replace_identity(text: str, value: str | None, token: str, kind: str) -> str:
    if value is None:
        return text
    pattern = _identity_pattern(value, kind)
    return pattern.sub(lambda _match: token, text)


def _replace_fedora_version(text: str, version: str | int | None, token: str) -> str:
    if version is None:
        return text
    version_text = str(version).strip()
    if not version_text or not re.fullmatch(r"\d+(?:\.\d+)?", version_text):
        return text
    escaped = re.escape(version_text)
    # Only replace release-looking values, such as Fedora 44, fedora/44,
    # fedora-44, or --releasever=44. Do not rewrite unrelated numbers like
    # a window dimension or the 44 in a 1440p display setting.
    release_pattern = re.compile(
        rf"(?i)(?P<prefix>\bfedora(?:\s+|[-/])|--releasever=|releasever=){escaped}(?!\d)"
    )
    return release_pattern.sub(lambda match: f"{match.group('prefix')}{token}", text)


def _normalized_text(
    text: str,
    *,
    home: str | os.PathLike[str] | None,
    fedora_version: str | int | None,
    rules: dict[str, Any],
    source_username: str | None,
    source_hostname: str | None,
) -> str:
    if _EMAIL_RE.search(text):
        # A scrub marker could invalidate a login-oriented setting or still
        # bind it to a personal account. Drop the whole config item instead.
        raise SanitizationError("Adresse email détectée; assainissement annulé.")
    identity = _identity_rules(rules)
    home_token = str(identity.get("home_token", "{{HOME}}"))
    fedora_token = str(identity.get("fedora_version_token", "{{FEDORA_VERSION}}"))
    if identity.get("normalize_home_paths", True):
        text = _replace_home(text, _configured_home(home), home_token)
    if fedora_version is not None:
        text = _replace_fedora_version(text, fedora_version, fedora_token)
    text = _replace_identity(text, source_username, "{{USER}}", "username")
    text = _replace_identity(text, source_hostname, "{{HOSTNAME}}", "hostname")
    return text


def _parse_gitconfig(text: str, rules: dict[str, Any]) -> str:
    """Keep only neutral Git preferences; remove identity/credential blocks."""

    fmt = rules.get("format_rules", {}).get("gitconfig", {})
    if not isinstance(fmt, dict):
        fmt = {}
    allowed_sections = {str(x).casefold() for x in fmt.get("allow_sections", [])}
    denied_sections = {str(x).casefold() for x in fmt.get("deny_sections", [])}
    allowed_keys = {str(x).casefold() for x in fmt.get("allow_keys", [])}
    sensitive_sections = rules.get("sensitive_sections", {}).get("gitconfig", [])
    denied_sections.update(str(x).casefold() for x in sensitive_sections)
    preserve_aliases = bool(fmt.get("preserve_aliases", True))
    result: list[str] = []
    section: str | None = None
    output_section: str | None = None

    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", ";")):
            continue
        if stripped.startswith("[") and stripped.endswith("]"):
            header = stripped[1:-1].strip()
            # Subsection headers such as [url "https://..."] are never safe
            # to persist; this also avoids copying embedded URL credentials.
            if '"' in header or "'" in header:
                section = None
                continue
            section = header.split(None, 1)[0].casefold()
            continue
        if section is None or section in denied_sections or section not in allowed_sections:
            continue
        key_value = stripped.split("=", 1)
        key = key_value[0].strip().casefold()
        full_key = f"{section}.{key}"
        if section == "alias" and preserve_aliases:
            allowed = True
        else:
            allowed = full_key in allowed_keys
        if not allowed or key in {"user", "email", "signingkey", "password", "token"}:
            continue
        value = key_value[1].strip() if len(key_value) == 2 else ""
        if section == "alias" and value.startswith("!"):
            # Shell aliases execute arbitrary commands when used; keep only
            # ordinary Git aliases in an unattended cross-machine restore.
            continue
        if output_section != section:
            result.append(f"[{section}]")
            output_section = section
        result.append(line.rstrip())

    return "\n".join(result) + ("\n" if result else "")


def _parse_npmrc(text: str, rules: dict[str, Any]) -> str:
    """Return only explicitly allowlisted, non-auth npm preferences."""

    fmt = rules.get("format_rules", {}).get("npmrc", {})
    if not isinstance(fmt, dict):
        fmt = {}
    allowed = {str(x).casefold() for x in fmt.get("allow_keys", [])}
    denied = {str(x).casefold() for x in fmt.get("deny_keys", [])}
    sensitive = rules.get("sensitive_keys", {}).get("npmrc", [])
    denied.update(str(x).casefold() for x in sensitive)
    output: list[str] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", ";")) or "=" not in stripped:
            continue
        key, value = stripped.split("=", 1)
        normalized_key = key.strip().casefold()
        if normalized_key in denied or normalized_key not in allowed:
            continue
        if normalized_key.startswith("//") or ":_auth" in normalized_key:
            continue
        output.append(f"{key.strip()}={value.strip()}")
    return "\n".join(output) + ("\n" if output else "")


def sanitize_text(
    text: str,
    home: str | os.PathLike[str] | None = None,
    fedora_version: str | int | None = None,
    rules: dict[str, Any] | None = None,
    format_hint: str | None = None,
    source_username: str | None = None,
    source_hostname: str | None = None,
) -> str:
    """Normalize known machine-specific text without reading any files.

    ``format_hint`` may be ``gitconfig`` or ``npmrc`` to apply their structural
    allowlists. Secret-like values in other formats are left for the final
    audit to reject; they are never copied to logs or findings.
    """

    if not isinstance(text, str):
        raise TypeError("Le texte à assainir doit être une chaîne.")
    source_username, source_hostname = _validated_identities(source_username, source_hostname)
    effective_rules = _rules_or_default(rules)
    normalized_hint = (format_hint or "").casefold().lstrip(".")
    if normalized_hint in {"gitconfig", "git_config", "git"}:
        text = _parse_gitconfig(text, effective_rules)
    elif normalized_hint in {"npmrc", "npm"}:
        text = _parse_npmrc(text, effective_rules)
    return _normalized_text(
        text,
        home=home,
        fedora_version=fedora_version,
        rules=effective_rules,
        source_username=source_username,
        source_hostname=source_hostname,
    )


def _sensitive_key(key: str, rules: dict[str, Any]) -> bool:
    normalized = re.sub(r"[^a-z0-9]+", "_", key.casefold()).strip("_")
    if normalized in _IDENTITY_KEYS or key.casefold() in _IDENTITY_KEYS:
        return True
    all_sensitive: set[str] = set()
    sensitive = rules.get("sensitive_keys", {})
    if isinstance(sensitive, dict):
        for values in sensitive.values():
            if isinstance(values, list):
                all_sensitive.update(str(value).casefold() for value in values)
    if key.casefold() in all_sensitive or normalized in all_sensitive:
        return True
    return bool(
        re.search(r"(?:^|[_-])(?:password|passwd|secret|token|credential|api[_-]?key|private[_-]?key)(?:$|[_-])", key, re.I)
    )


def sanitize_value(
    value: Any,
    home: str | os.PathLike[str] | None = None,
    fedora_version: str | int | None = None,
    rules: dict[str, Any] | None = None,
    format_hint: str | None = None,
    source_username: str | None = None,
    source_hostname: str | None = None,
    _path: tuple[str | int, ...] = (),
) -> Any:
    """Recursively sanitize JSON-compatible values and discard unsafe keys.

    ``_path`` is an internal structural context used by the manifest exporter;
    callers that omit it retain the global email rejection behavior.
    """

    source_username, source_hostname = _validated_identities(source_username, source_hostname)
    effective_rules = _rules_or_default(rules)
    if isinstance(value, str):
        is_gnome_uuid = bool(
            len(_path) == 5
            and _path[:3] == ("modules", "gnome", "extensions")
            and type(_path[3]) is int
            and _path[3] >= 0
            and _path[4] == "uuid"
            and _GNOME_EXTENSION_UUID_RE.fullmatch(value)
        )
        if is_gnome_uuid:
            # An identity token would change the extension ID or bind it to
            # the source machine. Reject it without including either value.
            if source_username is not None and _identity_pattern(source_username, "username").search(value):
                raise SanitizationError("Identité source présente dans un UUID GNOME; assainissement annulé.")
            if source_hostname is not None and _identity_pattern(source_hostname, "hostname").search(value):
                raise SanitizationError("Identité source présente dans un UUID GNOME; assainissement annulé.")
            # Keep the identifier byte-for-byte; the final manifest audit still
            # checks secret patterns and machine-specific path patterns.
            return value
        return sanitize_text(
            value,
            home=home,
            fedora_version=fedora_version,
            rules=effective_rules,
            format_hint=format_hint,
            source_username=source_username,
            source_hostname=source_hostname,
        )
    if isinstance(value, dict):
        sanitized: dict[str, Any] = {}
        dotfile_format: str | None = None
        relative_path = value.get("path")
        if isinstance(relative_path, str):
            basename = PurePosixPath(relative_path).name.casefold()
            if basename == ".gitconfig":
                dotfile_format = "gitconfig"
            elif basename == ".npmrc":
                dotfile_format = "npmrc"
        for key, child in value.items():
            if not isinstance(key, str):
                continue
            if _sensitive_key(key, effective_rules):
                continue
            clean_key = sanitize_text(
                key,
                home=home,
                fedora_version=fedora_version,
                rules=effective_rules,
                source_username=source_username,
                source_hostname=source_hostname,
            )
            sanitized[clean_key] = sanitize_value(
                child,
                home=home,
                fedora_version=fedora_version,
                rules=effective_rules,
                format_hint=dotfile_format if key == "content" else None,
                source_username=source_username,
                source_hostname=source_hostname,
                _path=(*_path, key),
            )
        return sanitized
    if isinstance(value, list):
        return [
            cleaned
            for index, item in enumerate(value)
            if (cleaned := sanitize_value(
                item,
                home=home,
                fedora_version=fedora_version,
                rules=effective_rules,
                source_username=source_username,
                source_hostname=source_hostname,
                _path=(*_path, index),
            )) is not _DROP
        ]
    if isinstance(value, tuple):
        return sanitize_value(
            list(value),
            home=home,
            fedora_version=fedora_version,
            rules=effective_rules,
            source_username=source_username,
            source_hostname=source_hostname,
            _path=_path,
        )
    if value is None or isinstance(value, (bool, int, float)):
        return value
    raise SanitizationError("Type de valeur non pris en charge dans le manifeste.")


def _finding_location(location: str) -> str:
    # Prevent a crafted object key from putting an arbitrary value into logs.
    if len(location) > 200:
        return location[:197] + "..."
    return location


def _pattern_findings(
    text: str,
    location: str,
    rules: dict[str, Any],
    source_username: str | None,
    source_hostname: str | None,
    *,
    allow_gnome_extension_uuid_email: bool = False,
) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[str] = set()
    for item in rules.get("secret_patterns", []):
        if not isinstance(item, dict):
            continue
        name = str(item.get("name", "secret_pattern"))
        raw_pattern = item.get("regex")
        if not isinstance(raw_pattern, str):
            continue
        try:
            matched = re.search(raw_pattern, text)
        except re.error:
            # Malformed rules fail closed, but never expose their contents.
            rule_name = f"invalid_rule:{name}"
            if rule_name not in seen:
                findings.append(Finding(_finding_location(location), rule_name))
                seen.add(rule_name)
            continue
        if matched and name not in seen:
            findings.append(Finding(_finding_location(location), name))
            seen.add(name)
    if (
        _EMAIL_RE.search(text)
        and not allow_gnome_extension_uuid_email
        and "personal_email" not in seen
    ):
        findings.append(Finding(_finding_location(location), "personal_email"))
    # Also guard against other absolute home directories, after the exact
    # source HOME has first been normalized to {{HOME}} by sanitize_text.
    if _HOME_RE.search(text) and "absolute_home_path" not in seen:
        findings.append(Finding(_finding_location(location), "absolute_home_path"))
    if source_username is not None and _identity_pattern(source_username, "username").search(text):
        findings.append(Finding(_finding_location(location), "source_username"))
    if source_hostname is not None and _identity_pattern(source_hostname, "hostname").search(text):
        findings.append(Finding(_finding_location(location), "source_hostname"))
    return findings


def _safe_key_for_location(
    key: str,
    source_username: str | None = None,
    source_hostname: str | None = None,
) -> str:
    if (
        len(key) > 80
        or not _SAFE_COMPONENT_RE.fullmatch(key)
        or (source_username is not None and _identity_pattern(source_username, "username").search(key))
        or (source_hostname is not None and _identity_pattern(source_hostname, "hostname").search(key))
    ):
        return "[key]"
    return key


def _audit_value(
    value: Any,
    rules: dict[str, Any],
    location: str,
    source_username: str | None,
    source_hostname: str | None,
) -> list[Finding]:
    findings: list[Finding] = []
    if isinstance(value, str):
        allow_extension_uuid_email = bool(
            _GNOME_EXTENSION_UUID_PATH_RE.fullmatch(location)
            and _GNOME_EXTENSION_UUID_RE.fullmatch(value)
        )
        return _pattern_findings(
            value,
            location,
            rules,
            source_username,
            source_hostname,
            allow_gnome_extension_uuid_email=allow_extension_uuid_email,
        )
    if isinstance(value, dict):
        for key, child in value.items():
            key_text = str(key)
            child_location = (
                f"{location}.{_safe_key_for_location(key_text, source_username, source_hostname)}"
            )
            if _sensitive_key(key_text, rules):
                findings.append(Finding(_finding_location(child_location), "sensitive_key"))
            findings.extend(
                _pattern_findings(key_text, child_location, rules, source_username, source_hostname)
            )
            findings.extend(
                _audit_value(child, rules, child_location, source_username, source_hostname)
            )
    elif isinstance(value, (list, tuple)):
        for index, child in enumerate(value):
            child_location = f"{location}[{index}]"
            findings.extend(
                _audit_value(child, rules, child_location, source_username, source_hostname)
            )
    elif isinstance(value, float) and not math.isfinite(value):
        findings.append(Finding(_finding_location(location), "non_finite_number"))
    elif value is not None and not isinstance(value, (bool, int, float)):
        findings.append(Finding(_finding_location(location), "unsupported_type"))
    return findings


def audit_value(
    value: Any,
    rules: dict[str, Any] | None = None,
    source_username: str | None = None,
    source_hostname: str | None = None,
) -> list[Finding]:
    """Audit an arbitrary value without returning matched values or excerpts."""

    effective_rules = _rules_or_default(rules)
    source_username, source_hostname = _validated_identities(source_username, source_hostname)
    findings = _audit_value(value, effective_rules, "$", source_username, source_hostname)
    return _dedupe_findings(findings)


def _dedupe_findings(findings: Iterable[Finding]) -> list[Finding]:
    output: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    for finding in findings:
        key = (finding.location, finding.rule)
        if key not in seen:
            output.append(finding)
            seen.add(key)
    return output


def _safe_relative_path(path: Any) -> str | None:
    if not isinstance(path, str) or not path or "\\" in path:
        return None
    pure = PurePosixPath(path)
    raw_parts = path.split("/")
    if pure.is_absolute() or any(part in {"", ".", ".."} for part in raw_parts):
        return None
    normalized = pure.as_posix()
    if normalized in {"", "."} or normalized.startswith("~") or ":" in pure.parts[0]:
        return None
    return normalized


def _path_is_denied(path: str, rules: dict[str, Any], sync_rules: dict[str, Any]) -> bool:
    candidates: list[str] = []
    denylist = rules.get("denylist", {})
    if isinstance(denylist, dict):
        candidates.extend(str(x) for x in denylist.get("paths", []))
        candidates.extend(str(x) for x in denylist.get("patterns", []))
    sync_dotfiles = sync_rules.get("dotfiles", {}) if isinstance(sync_rules, dict) else {}
    if isinstance(sync_dotfiles, dict):
        candidates.extend(str(x) for x in sync_dotfiles.get("deny", []))
    lowered_path = path.casefold()
    for candidate in candidates:
        lowered_candidate = candidate.casefold().rstrip("/")
        if any(char in candidate for char in "*?["):
            if fnmatch.fnmatchcase(lowered_path, lowered_candidate):
                return True
        elif lowered_path == lowered_candidate or lowered_path.startswith(lowered_candidate + "/"):
            return True
    denied_directories = denylist.get("directories", [])
    path_parts = [part.casefold() for part in PurePosixPath(path).parts]
    for denied_directory in denied_directories:
        denied_parts = [part.casefold() for part in PurePosixPath(str(denied_directory)).parts]
        if denied_parts and any(
            path_parts[index : index + len(denied_parts)] == denied_parts
            for index in range(len(path_parts) - len(denied_parts) + 1)
        ):
            return True
    basename = PurePosixPath(path).name.casefold()
    if any(fnmatch.fnmatchcase(basename, str(pattern).casefold()) for pattern in denylist.get("patterns", [])):
        return True
    extension = PurePosixPath(path).suffix.casefold()
    return extension in {str(ext).casefold() for ext in denylist.get("extensions", [])}


def _audit_dotfiles(
    manifest: dict[str, Any],
    rules: dict[str, Any],
    sync_rules: dict[str, Any],
    source_username: str | None,
    source_hostname: str | None,
) -> list[Finding]:
    findings: list[Finding] = []
    dotfiles = manifest.get("dotfiles")
    if not isinstance(dotfiles, list):
        return [Finding("$.dotfiles", "invalid_dotfiles_list")]
    sync_dotfiles = sync_rules.get("dotfiles", {}) if isinstance(sync_rules, dict) else {}
    allow = sync_dotfiles.get("allow", []) if isinstance(sync_dotfiles, dict) else []
    allow_set = {str(path) for path in allow if isinstance(path, str)}
    seen_paths: set[str] = set()

    for index, entry in enumerate(dotfiles):
        base_location = f"$.dotfiles[{index}]"
        if not isinstance(entry, dict):
            findings.append(Finding(base_location, "invalid_dotfile_entry"))
            continue
        raw_path = entry.get("path")
        safe_path = _safe_relative_path(raw_path)
        if safe_path is None:
            findings.append(Finding(f"{base_location}.path", "unsafe_dotfile_path"))
            continue
        if safe_path in seen_paths:
            findings.append(Finding(f"{base_location}.path", "duplicate_dotfile_path"))
        seen_paths.add(safe_path)
        if safe_path not in allow_set:
            findings.append(Finding(f"{base_location}.path", "dotfile_not_allowlisted"))
        if _path_is_denied(safe_path, rules, sync_rules):
            findings.append(Finding(f"{base_location}.path", "dotfile_denied"))
        content = entry.get("content")
        if not isinstance(content, str):
            findings.append(Finding(f"{base_location}.content", "invalid_dotfile_content"))
            continue
        fmt: str | None = None
        if PurePosixPath(safe_path).name == ".gitconfig":
            fmt = "gitconfig"
        elif PurePosixPath(safe_path).name == ".npmrc":
            fmt = "npmrc"
        if fmt == "gitconfig":
            findings.extend(_audit_gitconfig(content, rules, f"{base_location}.content"))
        elif fmt == "npmrc":
            findings.extend(_audit_npmrc(content, rules, f"{base_location}.content"))
        findings.extend(
            _pattern_findings(
                content,
                f"{base_location}.content",
                rules,
                source_username,
                source_hostname,
            )
        )
        mode = entry.get("mode")
        if mode is not None and mode not in {0o600, 0o644, 384, 420}:
            findings.append(Finding(f"{base_location}.mode", "unsafe_file_mode"))
        extra_keys = set(entry) - {"path", "content", "mode"}
        for _key in extra_keys:
            findings.append(Finding(base_location, "unknown_dotfile_field"))
            break
    return findings


def _audit_gitconfig(text: str, rules: dict[str, Any], location: str) -> list[Finding]:
    findings: list[Finding] = []
    denied = {
        str(value).casefold()
        for value in rules.get("sensitive_sections", {}).get("gitconfig", [])
    }
    section: str | None = None
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            header = stripped[1:-1].strip()
            section = header.split(None, 1)[0].casefold() if header else None
            if section in denied or '"' in header or "'" in header:
                findings.append(Finding(location, "sensitive_gitconfig_section"))
                section = None
            continue
        if section is None or not stripped or stripped.startswith(("#", ";")):
            continue
        key = stripped.split("=", 1)[0].strip().casefold()
        if section == "user" or key in {"email", "name", "signingkey", "password", "token"}:
            findings.append(Finding(location, "sensitive_gitconfig_key"))
            continue
        if section == "alias" and stripped.split("=", 1)[-1].strip().startswith("!"):
            findings.append(Finding(location, "unsafe_git_alias"))
            continue
        allowed = rules.get("format_rules", {}).get("gitconfig", {})
        if not isinstance(allowed, dict):
            continue
        allow_sections = {str(x).casefold() for x in allowed.get("allow_sections", [])}
        allow_keys = {str(x).casefold() for x in allowed.get("allow_keys", [])}
        if section not in allow_sections:
            findings.append(Finding(location, "gitconfig_section_not_allowlisted"))
        elif section != "alias" and f"{section}.{key}" not in allow_keys:
            findings.append(Finding(location, "gitconfig_key_not_allowlisted"))
    return findings


def _audit_npmrc(text: str, rules: dict[str, Any], location: str) -> list[Finding]:
    findings: list[Finding] = []
    fmt = rules.get("format_rules", {}).get("npmrc", {})
    if not isinstance(fmt, dict):
        fmt = {}
    allowed = {str(x).casefold() for x in fmt.get("allow_keys", [])}
    denied = {str(x).casefold() for x in fmt.get("deny_keys", [])}
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", ";")) or "=" not in stripped:
            continue
        key = stripped.split("=", 1)[0].strip().casefold()
        if key in denied or key.startswith("//") or ":_auth" in key:
            findings.append(Finding(location, "sensitive_npmrc_key"))
        elif key not in allowed:
            findings.append(Finding(location, "npmrc_key_not_allowlisted"))
    return findings


def audit_manifest(
    manifest: Any,
    rules: dict[str, Any] | None = None,
    sync_rules: dict[str, Any] | None = None,
    source_username: str | None = None,
    source_hostname: str | None = None,
) -> list[Finding]:
    """Audit the complete portable shape and all strings before publication."""

    source_username, source_hostname = _validated_identities(source_username, source_hostname)
    effective_rules = _rules_or_default(rules)
    if sync_rules is None:
        maybe_sync = effective_rules.get("sync", {})
        sync_rules = maybe_sync if isinstance(maybe_sync, dict) else {}
    findings: list[Finding] = []
    if not isinstance(manifest, dict):
        return [Finding("$", "manifest_not_object")]
    allowed_top = {"schema_version", "source", "modules", "dotfiles"}
    for key in set(manifest) - allowed_top:
        safe_key = _safe_key_for_location(str(key), source_username, source_hostname)
        findings.append(Finding(f"$.{safe_key}", "unknown_manifest_field"))
    if manifest.get("schema_version") != 1:
        findings.append(Finding("$.schema_version", "unsupported_schema_version"))
    source = manifest.get("source")
    if not isinstance(source, dict):
        findings.append(Finding("$.source", "invalid_source_metadata"))
    else:
        source_fields = {"os_family", "fedora_release", "arch"}
        for key in set(source) - source_fields:
            safe_key = _safe_key_for_location(str(key), source_username, source_hostname)
            findings.append(Finding(f"$.source.{safe_key}", "non_neutral_source_field"))
        for key in source_fields & set(source):
            if not isinstance(source[key], (str, int)):
                findings.append(Finding(f"$.source.{key}", "invalid_source_value"))
    if not isinstance(manifest.get("modules"), dict):
        findings.append(Finding("$.modules", "invalid_modules_object"))
    findings.extend(
        _audit_dotfiles(
            manifest,
            effective_rules,
            sync_rules,
            source_username,
            source_hostname,
        )
    )
    findings.extend(_audit_value(manifest, effective_rules, "$", source_username, source_hostname))
    return _dedupe_findings(findings)


def _canonicalize(value: Any, *, parent_key: str | None = None) -> Any:
    if isinstance(value, dict):
        if any(not isinstance(key, str) for key in value):
            raise SanitizationError("Les clés du manifeste JSON doivent être textuelles.")
        return {
            key: _canonicalize(value[key], parent_key=key)
            for key in sorted(value)
        }
    if isinstance(value, (list, tuple)):
        normalized = [_canonicalize(item, parent_key=parent_key) for item in value]
        # A manifest's dotfile entries form a path-keyed collection rather than
        # an ordered user setting. Keep its explicit path order stable; duplicate
        # paths are rejected by audit_manifest instead of being hidden here.
        if parent_key == "dotfiles":
            normalized.sort(key=lambda item: str(item.get("path", "")) if isinstance(item, dict) else "")
        # JSON arrays can encode priorities or ordered arguments (for example,
        # VS Code keybinding rules). Preserve both their order and duplicates;
        # collectors sort their set-like inventories at the point of collection.
        return normalized
    if isinstance(value, float) and not math.isfinite(value):
        raise SanitizationError("Le manifeste contient un nombre JSON non fini.")
    if value is None or isinstance(value, (str, bool, int, float)):
        return value
    raise SanitizationError("Type de valeur non pris en charge dans le manifeste.")


def canonical_json(manifest: Any) -> str:
    """Serialize stable UTF-8 JSON with sorted object keys and a final LF."""

    normalized = _canonicalize(manifest)
    try:
        return json.dumps(normalized, sort_keys=True, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
    except (TypeError, ValueError) as exc:
        raise SanitizationError("Le manifeste ne peut pas être sérialisé en JSON.") from exc


__all__ = [
    "Finding",
    "SanitizationError",
    "audit_manifest",
    "audit_value",
    "canonical_json",
    "load_rules",
    "sanitize_text",
    "sanitize_value",
]
