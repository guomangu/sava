"""Small non-interactive runtime helpers shared with Sava modules.

No helper invokes a shell. Command output is returned to the caller for
parsing, and must never be copied into a user-facing log without sanitizing.
"""

from __future__ import annotations

import os
import subprocess
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any


CommandResult = subprocess.CompletedProcess[str]
CommandRunner = Callable[..., CommandResult]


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
    resolved_home = str(Path(home).expanduser()) if home is not None else None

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
        if privileged and os.geteuid() != 0:
            if no_sudo:
                return subprocess.CompletedProcess(requested, 77, "", "")
            if not _sudo_available():
                return subprocess.CompletedProcess(requested, 77, "", "")
            arguments = ["sudo", "-n", "--", *arguments]

        environment = os.environ.copy()
        environment.update(
            {
                "CI": "1",
                "DEBIAN_FRONTEND": "noninteractive",
                "GIT_TERMINAL_PROMPT": "0",
                "GCM_INTERACTIVE": "never",
                "LC_ALL": "C",
                "LANG": "C",
                "PIP_NO_INPUT": "1",
                "PYTHONNOUSERSITE": "1",
            }
        )
        if resolved_home is not None:
            environment["HOME"] = resolved_home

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
                close_fds=True,
            )
        except subprocess.TimeoutExpired:
            return subprocess.CompletedProcess(requested, 124, "", "")
        except OSError:
            return subprocess.CompletedProcess(requested, 127, "", "")

    return run_command


def _sudo_available() -> bool:
    """Check sudo without a prompt, hiding host-specific error output."""

    try:
        probe = subprocess.run(
            ["sudo", "-n", "--", "true"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=8,
            check=False,
            close_fds=True,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return probe.returncode == 0


__all__ = ["CommandResult", "CommandRunner", "make_command_runner"]
