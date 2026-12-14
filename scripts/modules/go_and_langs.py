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

from scripts.lib.json_safety import JsonSafetyError, JsonSyntaxError, parse_json_text
from scripts.lib.policy_config import PolicyConfigError, load_sync_config
from scripts.lib.toml_safety import TomlSafetyError, parse_toml_bytes


_ROOT = Path(__file__).resolve().parents[2]
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$")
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
_EMPTY: dict[str, Any] = {
    "go_modules": [],
    "mise_tools": [],
    "mise_config_tools": [],
    "asdf_plugins": [],
    "asdf_config_tools": [],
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


def _safe_name(value: Any) -> str | None:
    if not isinstance(value, str) or not _NAME_RE.fullmatch(value):
        return None
    if any(part.casefold() in _PRIVATE_PARTS for part in re.split(r"[._+-]+", value)):
        return None
    return value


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


def _tool_versions(home: Path | None) -> tuple[set[str], bool, bool]:
    if home is None:
        return set(), False, False
    path = home / ".tool-versions"
    present = path.exists() or path.is_symlink()
    try:
        if not present:
            return set(), False, False
        if path.is_symlink() or not path.is_file() or path.stat().st_size > _MAX_CONFIG_BYTES:
            return set(), True, True
        output: set[str] = set()
        malformed = False
        with path.open("r", encoding="utf-8", errors="strict") as stream:
            for line in stream:
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                fields = stripped.split()
                if len(fields) < 2:
                    malformed = True
                    continue
                name = _safe_name(fields[0])
                if name:
                    if name in output:
                        continue
                    if len(output) >= 512:
                        # The file is bounded by _MAX_CONFIG_BYTES, so keep
                        # scanning it to distinguish exactly 512 entries from
                        # an inventory that was actually truncated.
                        malformed = True
                        continue
                    output.add(name)
                else:
                    malformed = True
        return output, malformed, True
    except (OSError, UnicodeError):
        return set(), True, present


def _mise_config_tools(home: Path | None) -> tuple[set[str], bool, bool]:
    if home is None:
        return set(), False, False
    path = home / ".config" / "mise" / "config.toml"
    present = path.exists() or path.is_symlink()
    try:
        if not present:
            return set(), False, False
        if path.is_symlink() or not path.is_file() or path.stat().st_size > _MAX_CONFIG_BYTES:
            return set(), True, True
        with path.open("rb") as stream:
            document = parse_toml_bytes(
                stream.read(_MAX_CONFIG_BYTES + 1), max_bytes=_MAX_CONFIG_BYTES
            )
        tools = document.get("tools", {})
        if not isinstance(tools, dict):
            return set(), True, True
        names = {name for item in tools if (name := _safe_name(item)) is not None}
        return names, len(names) != len(tools), True
    except (OSError, TomlSafetyError):
        return set(), True, present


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
            entries = sorted(os.scandir(directory), key=lambda entry: entry.name.casefold())
        except OSError:
            incomplete = True
            continue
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
    return sorted(modules, key=str.casefold), incomplete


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
        names: set[str] = set()
        incomplete = False
        entries = sorted(os.scandir(specs), key=lambda entry: entry.name.casefold())
        for entry in entries[:4096]:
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
        if len(entries) > 4096:
            incomplete = True
        return sorted(names, key=str.casefold), incomplete
    except OSError:
        return [], True


def _inventory(
    context: Mapping[str, Any], *, include_disabled: bool = False
) -> tuple[dict[str, Any], set[str], bool]:
    result = dict(_EMPTY)
    result = {key: (dict(value) if isinstance(value, dict) else list(value)) for key, value in result.items()}
    available: set[str] = set()
    incomplete = False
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
    if collect_mise and _available(context, "mise"):
        available.add("mise")
        code, output = _run(context, ["mise", "ls", "--installed", "--json"])
        if code == 0:
            try:
                result["mise_tools"] = _parse_mise(output)
                unrecognized = _unrecognized_mise(output)
            except JsonSafetyError:
                # Unsafe or oversized JSON is rejected as one partial source;
                # never fall back to treating its contents as text.
                result["mise_tools"] = []
                incomplete = True
            else:
                incomplete |= unrecognized
            config_names, config_bad, _config_present = _mise_config_tools(home)
            result["mise_config_tools"] = sorted(config_names, key=str.casefold)
            incomplete |= config_bad
            if config_names or config_bad:
                available.add("mise-config")
        else:
            incomplete = True
    elif collect_mise:
        config_names, config_bad, _config_present = _mise_config_tools(home)
        result["mise_config_tools"] = sorted(config_names, key=str.casefold)
        incomplete |= config_bad
        if config_names or config_bad:
            available.add("mise-config")
    if collect_asdf and _available(context, "asdf"):
        available.add("asdf")
        code, output = _run(context, ["asdf", "plugin", "list"])
        if code == 0:
            result["asdf_plugins"] = _parse_name_lines(output)
            config_names, config_bad, _config_present = _tool_versions(home)
            result["asdf_config_tools"] = sorted(config_names, key=str.casefold)
            incomplete |= config_bad
            if config_names or config_bad:
                available.add("asdf-config")
            if _unrecognized_name_lines(output):
                incomplete = True
        else:
            incomplete = True
    elif collect_asdf:
        config_names, config_bad, _config_present = _tool_versions(home)
        result["asdf_config_tools"] = sorted(config_names, key=str.casefold)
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
    return result, available, incomplete


def collect(context: Mapping[str, Any]) -> tuple[dict[str, Any], int, str]:
    """Collect tool IDs; inspect only exact config files and direct GOPATH/bin entries."""
    if not _enabled():
        return dict(_EMPTY), 10, "Module langages désactivé."
    payload, available, incomplete = _inventory(context)
    if not available:
        return payload, 10, "Gestionnaires de langages absents; collecte ignorée."
    count = sum(len(value) for value in payload.values())
    if incomplete:
        return payload, 20, f"Inventaire des langages partiel; {count} identifiant(s) sûr(s) conservé(s)."
    return payload, 0, f"{count} identifiant(s) d’outils et de paquets collecté(s)."


def _validate(payload: Mapping[str, Any]) -> dict[str, list[str]] | None:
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
    result: dict[str, list[str]] = {}
    for field, validator in validators.items():
        raw = payload.get(field, [])
        if not isinstance(raw, list):
            return None
        safe = [validator(item) for item in raw]
        if any(item is None for item in safe):
            return None
        result[field] = sorted(set(safe), key=str.casefold)  # type: ignore[arg-type]
    return result


def apply(payload: Mapping[str, Any], context: Mapping[str, Any]) -> tuple[int, str]:
    """Reinstall missing tool identifiers; SDKMAN changes remain a safe partial."""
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
    installed, available, incomplete = _inventory(context, include_disabled=True)
    if not available:
        return 10, "Gestionnaires de langages absents sur la cible."
    plans: list[list[str]] = []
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
    for field in ("mise_config_tools", "asdf_config_tools"):
        manager = "mise" if field == "mise_config_tools" else "asdf"
        if not requested[field]:
            continue
        if manager not in available:
            incomplete = True
            continue
        current = set(installed["mise_tools" if manager == "mise" else "asdf_plugins"])
        for name in requested[field]:
            if manager == "mise":
                if name not in current:
                    plans.append(["mise", "install", f"{name}@latest"])
            else:
                if name not in current:
                    plans.append(["asdf", "plugin", "add", name])
                code, versions = _run(context, ["asdf", "list", name])
                if code != 0 or not versions.strip():
                    plans.append(["asdf", "install", name, "latest"])
    # asdf plugin IDs alone do not prove that any version of the tool exists.
    asdf_requested = set(requested["asdf_plugins"])
    for name in sorted(asdf_requested, key=str.casefold):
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
