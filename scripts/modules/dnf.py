#!/usr/bin/env python3
"""Conservative DNF5 package and repository inventory for Sava."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import unquote, urlsplit

from scripts.lib.json_safety import JsonSafetyError, JsonSyntaxError, parse_json_text
from scripts.lib.policy_config import PolicyConfigError, load_sync_config


_ROOT = Path(__file__).resolve().parents[2]
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+._-]{0,127}$")
_REPO_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_SYSTEM_PACKAGES = {
    "basesystem", "dnf", "dnf5", "fedora-gpg-keys", "fedora-release",
    "fedora-release-common", "fedora-repos", "fedora-workstation-repositories", "filesystem", "glibc",
    "kernel", "kernel-core", "kernel-modules", "kernel-modules-core",
    "kernel-modules-extra", "microcode_ctl", "rpm", "setup", "systemd",
}
_SYSTEM_REPO_PREFIXES = (
    "fedora", "updates", "rawhide", "fedora-cisco-openh264", "fedora-modular",
)
_FEDORA_OS_REPO_IDS = {
    "fedora", "updates", "fedora-cisco-openh264", "fedora-modular", "updates-modular",
}
_TRUSTED_GPG_KEY_DIRS = (
    Path("/etc/pki/rpm-gpg"),
    Path("/usr/share/pki/rpm-gpg"),
)


def _enabled() -> bool:
    try:
        config = load_sync_config(_ROOT / "config" / "sync.toml")
    except PolicyConfigError:
        return False
    section = config.get("modules", {}).get("dnf", {})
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


def _package_name(line: str) -> str | None:
    candidate = line.strip()
    if not candidate or candidate.startswith("@") or not _NAME_RE.fullmatch(candidate):
        return None
    base = candidate.split(".", 1)[0].casefold()
    if candidate.casefold() in _SYSTEM_PACKAGES or base in _SYSTEM_PACKAGES:
        return None
    folded = candidate.casefold()
    if folded.startswith(("kernel-", "microcode")) or folded.endswith("-firmware"):
        return None
    return candidate


def _raw_repo_id(line: str) -> str | None:
    candidate = line.strip()
    if not candidate:
        return None
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1].strip()
    else:
        candidate = candidate.split()[0]
    if candidate.casefold() in {"main", "repo", "repoid", "repo_id", "id", "name", "enabled", "disabled"}:
        return None
    if "=" in candidate or set(candidate) <= {"-", "="}:
        return None
    if not _REPO_RE.fullmatch(candidate):
        return None
    return candidate


def _repo_id(line: str) -> str | None:
    candidate = _raw_repo_id(line)
    if candidate is None:
        return None
    lower = candidate.casefold()
    if any(lower == prefix or lower.startswith(prefix + "-") for prefix in _SYSTEM_REPO_PREFIXES):
        return None
    return candidate


def _parse_repo_ids(output: str) -> list[str]:
    section_lines = [line.strip() for line in output.splitlines() if line.strip().startswith("[") and line.strip().endswith("]")]
    if section_lines:
        found = {_repo_id(line) for line in section_lines}
        return sorted(item for item in found if item is not None)
    found = {_repo_id(line) for line in output.splitlines()}
    return sorted(item for item in found if item is not None)


def _parse_effective_repo_ids(output: str) -> tuple[list[str], bool]:
    """Parse only the known text table fallback, distinguishing empty from unknown output."""
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    if not lines:
        # DNF5 emits no text when no repositories are configured.
        return [], True

    # Older supported DNF output can report enabled repositories as section
    # headers. Accept only a stream made entirely of valid section IDs; never
    # collect a section from otherwise unknown text.
    if all(line.startswith("[") and line.endswith("]") for line in lines):
        section_ids: set[str] = set()
        for line in lines:
            repo_id = _raw_repo_id(line)
            if repo_id is None:
                return [], False
            if repo_id.casefold() != "main":
                section_ids.add(repo_id)
        return sorted(section_ids), True

    header = " ".join(lines[0].casefold().split())
    has_status = header == "repo id repo name status"
    if header not in {"repo id repo name", "repo id repo name status"}:
        return [], False

    found: set[str] = set()
    for line in lines[1:]:
        columns = line.split()
        if len(columns) < (3 if has_status else 2):
            return [], False
        candidate = columns[0]
        if candidate.casefold() == "main":
            continue
        repo_id = _raw_repo_id(candidate)
        if repo_id is None:
            return [], False
        if has_status and columns[-1].casefold() != "enabled":
            # The command requested enabled repositories. An unexpected status
            # means the text output cannot safely represent that inventory.
            return [], False
        found.add(repo_id)
    return sorted(found), True


def _ids_from_repo_json(value: Any) -> set[str]:
    found: set[str] = set()
    if isinstance(value, list):
        for item in value:
            found.update(_ids_from_repo_json(item))
    elif isinstance(value, dict):
        for key in ("repo_id", "repoid", "repo-id", "id"):
            candidate = value.get(key)
            if isinstance(candidate, str) and _REPO_RE.fullmatch(candidate):
                enabled = value.get("enabled", True)
                is_disabled = enabled is False or enabled == 0 or (
                    isinstance(enabled, str) and enabled.casefold() in {"0", "false", "no", "off"}
                )
                if not is_disabled:
                    found.add(candidate)
                break
        for nested in value.values():
            if isinstance(nested, (dict, list)):
                found.update(_ids_from_repo_json(nested))
    return found


def _list_enabled_repo_ids(context: Mapping[str, Any], dnf: str = "dnf5") -> tuple[list[str], bool]:
    """Use DNF5's effective repository list, never inspect repo files on disk."""
    result = _run(context, [dnf, "repo", "list", "--enabled", "--json"])
    if result.returncode == 0:
        try:
            document = parse_json_text(result.stdout, max_bytes=2 * 1024 * 1024, max_containers=128)
            parsed = _ids_from_repo_json(document)
        except JsonSyntaxError:
            parsed = set()
        except (JsonSafetyError, TypeError):
            # A syntactically valid but unsafe reply is not eligible for the
            # text fallback: report an incomplete effective inventory.
            return [], False
        if parsed:
            return sorted(parsed), True
    result = _run(context, [dnf, "repo", "list", "--enabled"])
    if result.returncode != 0:
        return [], False
    return _parse_effective_repo_ids(result.stdout)


def _config_boolean(config: Mapping[str, str], key: str, default: bool = False) -> bool:
    value = config.get(key)
    if value is None:
        return default
    return str(value).strip().casefold() in {"1", "yes", "true", "on"}


def _config_urls(config: Mapping[str, str]) -> list[str]:
    urls: list[str] = []
    for key in ("baseurl", "metalink", "mirrorlist"):
        raw = config.get(key, "")
        for item in re.split(r"[\s,]+", str(raw).strip()):
            item = item.strip("'\";, ")
            if item:
                urls.append(item)
    return urls


def _is_fedora_https_url(url: str) -> bool:
    try:
        parsed = urlsplit(url)
        host = parsed.hostname
        return bool(
            parsed.scheme.casefold() == "https"
            and host
            and (host.casefold() == "fedoraproject.org" or host.casefold().endswith(".fedoraproject.org"))
            and parsed.username is None
            and parsed.password is None
            and parsed.port in {None, 443}
            and not parsed.fragment
        )
    except ValueError:
        return False


def _trusted_key_dirs(context: Mapping[str, Any]) -> tuple[Path, ...]:
    supplied = context.get("trusted_gpg_key_dirs")
    if isinstance(supplied, (list, tuple)) and all(isinstance(item, (str, Path)) for item in supplied):
        return tuple(Path(item).resolve(strict=False) for item in supplied)
    return tuple(path.resolve(strict=False) for path in _TRUSTED_GPG_KEY_DIRS)


def _trusted_local_gpgkeys(config: Mapping[str, str], context: Mapping[str, Any]) -> bool:
    raw = config.get("gpgkey", "")
    key_urls = [item.strip("'\";, ") for item in re.split(r"[\s,]+", str(raw).strip()) if item.strip("'\";, ")]
    if not key_urls:
        return False
    trusted_dirs = _trusted_key_dirs(context)
    release = context.get("target_fedora_version")
    if not isinstance(release, (str, int)):
        release = context.get("fedora_version", "")
    arch = context.get("arch", "")
    for key_url in key_urls:
        try:
            parsed = urlsplit(key_url)
            if parsed.scheme.casefold() != "file" or parsed.netloc not in {"", "localhost"}:
                return False
            path_text = unquote(parsed.path)
            for name, value in {
                "releasever": str(release),
                "releasever_major": str(release).split(".", 1)[0],
                "basearch": str(arch),
                "arch": str(arch),
            }.items():
                if not value:
                    continue
                path_text = path_text.replace(f"${name}", value).replace(f"${{{name}}}", value)
            key_path = Path(path_text).resolve(strict=False)
            if not key_path.is_file() or not any(key_path.is_relative_to(directory) for directory in trusted_dirs):
                return False
        except (OSError, RuntimeError, ValueError):
            return False
    return True


def _repo_config(context: Mapping[str, Any], dnf: str, repo_id: str) -> dict[str, str] | None:
    """Read DNF5's effective config for one repo without reading repo files.

    DNF5 emits a repository-specific header followed by ``key: value``,
    ``key = value``, or bare option-name rows. Some versions include a colon
    after ``configuration`` before the closing equals signs. Requiring the
    header to name the requested ID is important: a global ``[main]`` section
    must never be treated as a repo.
    """
    if not _REPO_RE.fullmatch(repo_id):
        return None
    result = _run(context, [dnf, f"--dump-repo-config={repo_id}"])
    if result.returncode != 0 or len(result.stdout.encode("utf-8")) > 1_000_000:
        return None
    header_re = re.compile(
        r'^\s*=+\s*["\'](?P<repo>[A-Za-z0-9][A-Za-z0-9._:-]{0,127})["\']\s+repository configuration:?\s*=*\s*$',
        re.IGNORECASE,
    )
    value_re = re.compile(r"^\s*(?P<key>[A-Za-z][A-Za-z0-9_.-]*)\s*[:=]\s*(?P<value>.*?)\s*$")
    bare_key_re = re.compile(r"^\s*(?P<key>[A-Za-z][A-Za-z0-9_.-]*)\s*$")
    saw_header = False
    values: dict[str, str] = {}
    for line in result.stdout.splitlines():
        if not line.strip():
            continue
        header = header_re.fullmatch(line)
        if header:
            if saw_header or header.group("repo").casefold() != repo_id.casefold():
                return None
            saw_header = True
            continue
        if not saw_header:
            # DNF5 must identify the exact effective repo before its values.
            return None
        match = value_re.fullmatch(line)
        if match is not None:
            key = match.group("key").casefold()
            value = match.group("value").strip()
        else:
            bare_key = bare_key_re.fullmatch(line)
            if bare_key is None:
                # Unknown continuation/format: fail closed rather than accidentally
                # accepting incomplete GPG or endpoint settings.
                return None
            key = bare_key.group("key").casefold()
            value = ""
        if key in values:
            # Repeated keys could otherwise hide a remote gpgkey behind a local
            # one, or make the effective setting ambiguous.
            return None
        values[key] = value
    return values if saw_header and values else None


def _verified_fedora_repos(context: Mapping[str, Any], dnf: str) -> list[str]:
    repo_ids, list_available = _list_enabled_repo_ids(context, dnf)
    if not list_available:
        return []
    trusted: list[str] = []
    for repo_id in repo_ids:
        if repo_id.casefold() not in _FEDORA_OS_REPO_IDS:
            continue
        config = _repo_config(context, dnf, repo_id)
        if not config:
            continue
        # The effective repository inventory already came from --enabled;
        # when this option is omitted, DNF's default is enabled. An explicit
        # empty/false value still rejects the repository.
        if not _config_boolean(config, "enabled", True):
            continue
        # DNF5 uses pkg_gpgcheck when present and gpgcheck as its alias when
        # absent. An explicit empty/false package check does not fall back.
        package_gpgcheck = config.get("pkg_gpgcheck", config.get("gpgcheck"))
        if not _config_boolean({"check": package_gpgcheck or ""}, "check"):
            continue
        urls = _config_urls(config)
        if not urls or not all(_is_fedora_https_url(url) for url in urls):
            continue
        if not _trusted_local_gpgkeys(config, context):
            continue
        trusted.append(repo_id)
    return sorted(set(trusted))


def _repo_metadata_signature_options(
    context: Mapping[str, Any],
    dnf: str,
    repo_ids: list[str],
) -> list[str]:
    """Keep metadata signature checking enabled when the verified repo supports it."""
    options: list[str] = []
    for repo_id in repo_ids:
        config = _repo_config(context, dnf, repo_id)
        if config and _config_boolean(config, "repo_gpgcheck"):
            options.append(f"--setopt={repo_id}.repo_gpgcheck=True")
    return options


def _repo_package_signature_options(repo_ids: list[str]) -> list[str]:
    return [f"--setopt={repo_id}.pkg_gpgcheck=True" for repo_id in repo_ids]


def collect(context: Mapping[str, Any]) -> tuple[dict[str, Any], int, str]:
    """Return user-selected packages and third-party repo IDs only."""
    if not _enabled():
        return {"packages": [], "third_party_repository_ids": []}, 10, "module disabled"
    dnf = str(context.get("dnf_command") or "dnf5")
    if dnf != "dnf5":
        # Fedora 44+ uses DNF5 semantics; do not silently fall back to DNF4.
        return {"packages": [], "third_party_repository_ids": []}, 10, "DNF5 unavailable"

    package_result = _run(
        context,
        # DNF5 does not append a separator between result rows. Request an
        # explicit newline so a real multi-package inventory stays parseable.
        [dnf, "repoquery", "--userinstalled", "--qf", "%{name}\\n"],
    )
    if package_result.returncode != 0:
        return {"packages": [], "third_party_repository_ids": []}, 10, "DNF5 inventory unavailable"
    packages: set[str] = set()
    malformed_rows = False
    for line in package_result.stdout.splitlines():
        candidate = line.strip()
        if not candidate:
            continue
        if not _NAME_RE.fullmatch(candidate):
            malformed_rows = True
            continue
        name = _package_name(candidate)
        if name is not None:
            packages.add(name)
    ordered_packages = sorted(packages)

    # Ask DNF5 for the effective repo IDs only. Never walk a repo directory:
    # Fedora 45's packaged definitions live under /usr/share/dnf5/repos.d.
    repo_ids, list_available = _list_enabled_repo_ids(context, dnf)
    third_party_ids = sorted({item for repo_id in repo_ids if (item := _repo_id(repo_id))})
    payload = {
        "packages": ordered_packages,
        # IDs are informational only. Import intentionally never enables an
        # unverified third-party repository or copies its source config.
        "third_party_repository_ids": third_party_ids,
        "repository_auto_enable": False,
    }
    if not list_available:
        return payload, 20, "packages collected; effective repository inventory unavailable"
    if malformed_rows:
        return payload, 20, "package inventory contained invalid rows; invalid values omitted"
    return payload, 0, f"{len(ordered_packages)} package names; {len(third_party_ids)} third-party repo IDs"


def apply(payload: Mapping[str, Any], context: Mapping[str, Any]) -> tuple[int, str]:
    """Install package names from already trusted target repos only."""
    raw_packages = payload.get("packages", [])
    if not isinstance(raw_packages, list):
        return 1, "invalid package manifest"
    if any(not isinstance(item, str) or _package_name(item) != item for item in raw_packages):
        return 1, "invalid package manifest"
    packages = sorted(set(raw_packages))
    repo_ids = payload.get("third_party_repository_ids", [])
    if not isinstance(repo_ids, list) or any(not isinstance(item, str) or not _REPO_RE.fullmatch(item) for item in repo_ids):
        return 1, "invalid repository manifest"
    if payload.get("repository_auto_enable", False) is not False:
        return 1, "repository auto-enable is not permitted"
    has_unverified_repos = bool(repo_ids)
    if not packages:
        return (20, "unverified repositories were not enabled") if has_unverified_repos else (0, "no packages to install")
    dnf = str(context.get("dnf_command") or "dnf5")
    if dnf != "dnf5":
        return 20, "DNF5 unavailable; no package repository was trusted"
    if context.get("dry_run"):
        trusted_repos = _verified_fedora_repos(context, dnf)
        if not trusted_repos:
            return 20, "no enabled Fedora repository passed the local GPG key trust policy"
        detail = f"would install {len(packages)} package names from {len(trusted_repos)} verified Fedora repositories"
        if has_unverified_repos:
            detail += "; source third-party repositories remain disabled"
            return 20, detail
        return 0, detail

    trusted_repos = _verified_fedora_repos(context, dnf)
    if not trusted_repos:
        return 20, "no enabled Fedora repository passed the local GPG key trust policy"
    repo_option = f"--repo={','.join(trusted_repos)}"
    metadata_signature_options = _repo_metadata_signature_options(context, dnf, trusted_repos)
    available_result = _run(
        context,
        [
            dnf,
            repo_option,
            "--setopt=auto_import_local_keys=True",
            *metadata_signature_options,
            "repoquery",
            "--available",
            "--qf",
            "%{name}\\n",
            *packages,
        ],
    )
    availability_known = available_result.returncode == 0
    available_names = (
        {name for line in available_result.stdout.splitlines() if (name := _package_name(line))}
        if availability_known
        else set()
    )
    missing = tuple(sorted(set(packages) - available_names)) if availability_known else ()
    # Report only validated manifest names, never raw package-manager output.
    if isinstance(context, dict):
        context["dnf_unavailable"] = missing
    missing_count = len(missing)
    result = _run(
        context,
        [
            dnf,
            repo_option,
            "--setopt=auto_import_local_keys=True",
            "--setopt=gpgcheck=True",
            *_repo_package_signature_options(trusted_repos),
            *metadata_signature_options,
            "install",
            "-y",
            "--skip-unavailable",
            # DNF5 imports a local key without prompting only when it is from
            # its built-in trusted key directories; remote key URLs were
            # rejected before this command is constructed.
            *packages,
        ],
        privileged=True,
        timeout=max(60, int(context.get("command_timeout", 600))),
    )
    if result.returncode == 0:
        if has_unverified_repos or missing_count or not availability_known:
            details: list[str] = []
            if missing_count:
                details.append(f"{missing_count} target package names unavailable")
            if not availability_known:
                details.append("package availability could not be verified")
            if has_unverified_repos:
                details.append("unverified repositories were not enabled")
            return 20, "; ".join(details)
        return 0, f"{len(packages)} package names processed"
    # Never echo package-manager output: it may contain private repository data.
    return 20, "package installation incomplete; permissions or target availability may differ"
