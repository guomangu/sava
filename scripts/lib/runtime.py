"""Small non-interactive runtime helpers shared with Sava modules.

No helper invokes a shell. Command output is returned to the caller for
parsing, and must never be copied into a user-facing log without sanitizing.
"""

from __future__ import annotations

import os
import re
import subprocess
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit


CommandResult = subprocess.CompletedProcess[str]
CommandRunner = Callable[..., CommandResult]
PROJECT_ROOT = Path(__file__).resolve().parents[2]
_COMMAND_CWD = Path("/")
_DEFAULT_PATH = (
    "/usr/local/sbin",
    "/usr/local/bin",
    "/usr/sbin",
    "/usr/bin",
    "/sbin",
    "/bin",
)
_SENSITIVE_NAME_PARTS = (
    "auth",
    "token",
    "password",
    "passwd",
    "secret",
    "credential",
    "apikey",
    "privatekey",
    "askpass",
)
_PROXY_NAMES = {"http_proxy", "https_proxy", "all_proxy", "ftp_proxy", "no_proxy"}
_SESSION_ENV = (
    "DBUS_SESSION_BUS_ADDRESS",
    "XDG_RUNTIME_DIR",
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "XDG_SESSION_TYPE",
    "XDG_CURRENT_DESKTOP",
    "DESKTOP_SESSION",
)
_SAFE_SESSION_VALUE = re.compile(r"^[A-Za-z0-9_.:,=/%+-]{1,2048}$")
_SAFE_DISPLAY_VALUE = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
_SAFE_SESSION_LABEL = re.compile(r"^[A-Za-z0-9_.:+-]{1,128}$")


def make_command_runner(
    *,
    home: str | os.PathLike[str] | None = None,
    no_sudo: bool = False,
    default_timeout: int = 60,
) -> CommandRunner:
    """Return a bounded command runner suitable for module context injection.

    Calls use argv arrays, a closed stdin, captured output, a stable locale,
    and no implicit confirmation. Privileged commands use only ``sudo -n``;
    lack of non-interactive privilege returns code 77 without prompting.
    """

    if isinstance(default_timeout, bool) or not isinstance(default_timeout, int) or default_timeout < 1:
        default_timeout = 60
    resolved_home = _deterministic_home(home)

    def run_command(
        argv: Sequence[str],
        *,
        privileged: bool = False,
        timeout: int = default_timeout,
    ) -> CommandResult:
        if isinstance(argv, (str, bytes, bytearray)) or not isinstance(argv, Sequence):
            raise TypeError("argv must be a sequence of strings")
        arguments = list(argv)
        if not arguments or any(not isinstance(item, str) or "\x00" in item for item in arguments):
            raise ValueError("argv contains an invalid argument")
        if isinstance(timeout, bool) or not isinstance(timeout, int) or timeout < 1:
            timeout = default_timeout

        requested = arguments
        environment = _command_environment(resolved_home)
        if privileged and os.geteuid() != 0:
            if no_sudo:
                return subprocess.CompletedProcess(requested, 77, "", "")
            if not _sudo_available(environment):
                return subprocess.CompletedProcess(requested, 77, "", "")
            arguments = ["sudo", "-n", "--", *arguments]

        try:
            return subprocess.run(
                arguments,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                check=False,
                env=environment,
                cwd=_COMMAND_CWD,
                close_fds=True,
            )
        except subprocess.TimeoutExpired:
            return subprocess.CompletedProcess(requested, 124, "", "")
        except OSError:
            return subprocess.CompletedProcess(requested, 127, "", "")

    return run_command


def _deterministic_home(home: str | os.PathLike[str] | None) -> str:
    """Use the caller's explicit home, or a neutral stable fallback."""

    if home is None:
        return "/tmp"
    raw = os.fspath(home)
    if not raw or "\x00" in raw or "~" in raw or any(ord(char) < 32 for char in raw):
        return "/tmp"
    candidate = Path(raw)
    if not candidate.is_absolute() or ".." in candidate.parts:
        return "/tmp"
    normalized = os.path.normpath(str(candidate))
    return "/tmp" if normalized == "/" else normalized


def _safe_path(source_path: str | None, home: str) -> str:
    """Prefer system tools, then preserve absolute custom entries and user bins."""

    candidates = list(_DEFAULT_PATH)
    for candidate in (source_path or "").split(os.pathsep):
        if not candidate or "\x00" in candidate or any(ord(char) < 32 for char in candidate):
            continue
        if not Path(candidate).is_absolute():
            continue
        normalized = os.path.normpath(candidate)
        if normalized not in candidates:
            candidates.append(normalized)
    for suffix in (".local/bin", ".npm-global/bin", ".cargo/bin", ".bun/bin", ".deno/bin"):
        candidate = os.path.normpath(str(Path(home) / suffix))
        if candidate not in candidates:
            candidates.append(candidate)
    return os.pathsep.join(candidates)


def _normalized_name(name: str) -> str:
    return "".join(character.casefold() for character in name if character.isalnum())


def _sensitive_name(name: str) -> bool:
    normalized = _normalized_name(name)
    if normalized.startswith("npmconfig"):
        return True
    return any(part in normalized for part in _SENSITIVE_NAME_PARTS)


def _url_has_userinfo(value: str) -> bool:
    """Detect credentials embedded in URL authorities without logging them."""

    if "@" not in value:
        return False
    for token in re.split(r"[\s,;]+", value):
        if not token:
            continue
        try:
            parsed = urlsplit(token)
        except ValueError:
            return True
        if parsed.netloc and "@" in parsed.netloc:
            return True
    # A malformed or scheme-less proxy must not smuggle userinfo through.
    return bool(re.search(r"[^\s/@:]+:[^\s/@]+@[^\s,;]+", value))


def _safe_session_value(name: str, value: str) -> bool:
    if not value or "\x00" in value or any(ord(char) < 32 for char in value):
        return False
    if name in {"DISPLAY", "WAYLAND_DISPLAY"}:
        return bool(_SAFE_DISPLAY_VALUE.fullmatch(value))
    if name in {"XDG_SESSION_TYPE", "XDG_CURRENT_DESKTOP", "DESKTOP_SESSION"}:
        return bool(_SAFE_SESSION_LABEL.fullmatch(value))
    if not _SAFE_SESSION_VALUE.fullmatch(value) or _url_has_userinfo(value):
        return False
    if name == "XDG_RUNTIME_DIR":
        path = Path(value)
        return path.is_absolute() and ".." not in path.parts
    return True


def _command_environment(home: str) -> dict[str, str]:
    """Build a small environment; never inherit arbitrary caller variables."""

    source = os.environ
    environment = {
        "CI": "1",
        "DEBIAN_FRONTEND": "noninteractive",
        "GCM_INTERACTIVE": "never",
        "GIT_TERMINAL_PROMPT": "0",
        "HOME": home,
        "LANG": "C",
        "LC_ALL": "C",
        "PATH": _safe_path(source.get("PATH"), home),
        "PIP_NO_INPUT": "1",
        "PYTHONNOUSERSITE": "1",
        "TMPDIR": "/tmp",
        "USER": Path(home).name or "sava",
        "LOGNAME": Path(home).name or "sava",
        "XDG_CACHE_HOME": str(Path(home) / ".cache"),
        "XDG_CONFIG_HOME": str(Path(home) / ".config"),
        "XDG_DATA_HOME": str(Path(home) / ".local" / "share"),
        "XDG_STATE_HOME": str(Path(home) / ".local" / "state"),
    }

    for name in _SESSION_ENV:
        value = source.get(name)
        if isinstance(value, str) and _safe_session_value(name, value):
            environment[name] = value

    # Only pass proxy variables whose values do not contain URL credentials.
    for name, value in source.items():
        if name.casefold() not in _PROXY_NAMES or not isinstance(value, str) or not value:
            continue
        if _sensitive_name(name) or _url_has_userinfo(value):
            continue
        if any(ord(char) < 32 for char in value):
            continue
        environment[name] = value

    # Derived XDG locations are fixed relative to the explicit HOME rather
    # than inherited from a potentially private or credential-bearing value.
    return environment


def _sudo_available(environment: dict[str, str]) -> bool:
    """Check sudo without a prompt, hiding host-specific error output."""

    try:
        probe = subprocess.run(
            ["sudo", "-n", "--", "true"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=8,
            check=False,
            env=environment,
            cwd=_COMMAND_CWD,
            close_fds=True,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return probe.returncode == 0


__all__ = ["CommandResult", "CommandRunner", "make_command_runner"]
