#!/usr/bin/env python3
"""Export and restore safe npm global package names without npm credentials."""

from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
import tempfile
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from scripts.lib.json_safety import JsonSafetyError, parse_json_text


_PACKAGE_RE = re.compile(
    r"^(?:@[a-z0-9][a-z0-9._~-]*/)?[a-z0-9][a-z0-9._~-]*$"
)
_EXCLUDED = {"npm", "corepack"}
_MAX_OUTPUT_BYTES = 2 * 1024 * 1024
_PATH_NOTE = " Le shell doit inclure ~/.npm-global/bin dans PATH."


def _safe_package(value: Any) -> str | None:
    if not isinstance(value, str) or len(value) > 214 or not _PACKAGE_RE.fullmatch(value):
        return None
    if value.casefold() in _EXCLUDED:
        return None
    return value


def _home(context: Mapping[str, Any]) -> Path | None:
    value = context.get("home")
    if not isinstance(value, (str, os.PathLike)) or not os.fspath(value):
        return None
    return Path(value)


def _run_command(context: Mapping[str, Any], argv: list[str]) -> Any:
    runner = context.get("run_command")
    if not callable(runner):
        raise RuntimeError("runner unavailable")
    return runner(argv, privileged=False, timeout=60)


def _result_parts(result: Any) -> tuple[int, str]:
    code = getattr(result, "returncode", 1)
    stdout = getattr(result, "stdout", "")
    if isinstance(stdout, bytes):
        stdout = stdout.decode("utf-8", errors="replace")
    if not isinstance(stdout, str) or len(stdout.encode("utf-8", errors="replace")) > _MAX_OUTPUT_BYTES:
        raise ValueError("command output is invalid")
    return code if isinstance(code, int) else 1, stdout


def _parse_list(stdout: str) -> list[str]:
    try:
        document = parse_json_text(stdout, max_bytes=_MAX_OUTPUT_BYTES, max_containers=128)
    except (JsonSafetyError, TypeError) as exc:
        raise ValueError("npm output was not valid JSON") from exc
    if not isinstance(document, dict):
        raise ValueError("npm output was not an object")
    dependencies = document.get("dependencies", {})
    if not isinstance(dependencies, dict):
        raise ValueError("npm dependencies were not an object")
    packages = {safe for name in dependencies if (safe := _safe_package(name)) is not None}
    return sorted(packages, key=str.casefold)


def _list_command(
    user_config: Path,
    global_config: Path,
    prefix: Path | None = None,
) -> list[str]:
    command = [
        "npm",
        "list",
        "--global",
        "--depth=0",
        "--json",
        f"--userconfig={user_config}",
        f"--globalconfig={global_config}",
    ]
    if prefix is not None:
        command.append(f"--prefix={prefix}")
    return command


def _install_command(
    user_config: Path,
    global_config: Path,
    prefix: Path,
    packages: list[str],
) -> list[str]:
    return [
        "npm",
        "install",
        "--global",
        f"--prefix={prefix}",
        f"--userconfig={user_config}",
        f"--globalconfig={global_config}",
        *packages,
    ]


def _run_npm(
    context: Mapping[str, Any],
    build_command: Callable[[Path, Path], list[str]],
) -> Any:
    """Run npm with two distinct, empty, private configs that are always removed.

    npm treats a single path used for both user and global configuration
    inconsistently across versions. A private temporary directory also keeps
    these files separate from the user's configuration; the injected runner
    supplies the neutral cwd and sanitized environment.
    """

    with tempfile.TemporaryDirectory(prefix="sava-npm-", dir="/tmp") as directory:
        config_root = Path(directory)
        user_config = config_root / "user.npmrc"
        global_config = config_root / "global.npmrc"
        for path in (user_config, global_config):
            descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            os.close(descriptor)
        if user_config == global_config:
            raise RuntimeError("npm config files must be distinct")
        return _run_command(context, build_command(user_config, global_config))


def collect(context: Mapping[str, Any]) -> tuple[dict[str, Any], int, str]:
    """Collect npm's global package names, ignoring all auth/config files."""

    if not shutil.which("npm"):
        return {"npm": []}, 10, "npm absent; collecte ignorée."
    try:
        result = _run_npm(
            context,
            lambda user, global_: _list_command(user, global_),
        )
        code, stdout = _result_parts(result)
        packages = _parse_list(stdout)
    except (OSError, RuntimeError, subprocess.SubprocessError, ValueError):
        return {"npm": []}, 20, "Liste npm indisponible ou illisible; aucune valeur conservée."
    if code not in {0, 1}:
        return {"npm": []}, 20, "Liste npm incomplète; aucune sortie brute conservée."
    return {"npm": packages}, 0, f"{len(packages)} paquet(s) npm global(aux) collecté(s)."


def apply(payload: Mapping[str, Any], context: Mapping[str, Any]) -> tuple[int, str]:
    """Install missing global packages in a private per-user npm prefix."""

    if not isinstance(payload, Mapping):
        return 1, "Manifeste Node invalide."
    raw_packages = payload.get("npm", [])
    if not isinstance(raw_packages, list):
        return 1, "Liste npm invalide."
    packages = sorted(
        {safe for item in raw_packages if (safe := _safe_package(item)) is not None},
        key=str.casefold,
    )
    if len(packages) != len(raw_packages):
        # Fail closed on any invalid or excluded manifest item; do not partially execute it.
        return 1, "Le manifeste contient un nom de paquet non autorisé."
    if not packages:
        return 10, "Aucun paquet npm déclaré."
    home = _home(context)
    if home is None:
        return 10, "Home cible indisponible."
    if not shutil.which("npm"):
        return 10, "npm absent sur la cible; restauration ignorée."

    prefix = home / ".npm-global"
    try:
        # npm traverses lib/node_modules even when the global inventory is empty.
        for directory in (prefix, prefix / "lib", prefix / "lib/node_modules"):
            try:
                info = directory.lstat()
            except FileNotFoundError:
                if context.get("dry_run", False):
                    return 0, (
                        f"Simulation : {len(packages)} paquet(s) npm à installer; aucune écriture effectuée."
                        + _PATH_NOTE
                    )
                directory.mkdir(mode=0o700)
                info = directory.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid():
                return 20, "Préfixe npm non sûr; restauration ignorée."
        result = _run_npm(
            context,
            lambda user, global_: _list_command(user, global_, prefix),
        )
        code, stdout = _result_parts(result)
        if code not in {0, 1}:
            return 20, "État npm cible indisponible; restauration ignorée."
        installed = set(_parse_list(stdout))
    except (OSError, RuntimeError, subprocess.SubprocessError, ValueError):
        return 20, "État npm cible indisponible; restauration ignorée."

    missing = [package for package in packages if package not in installed]
    if not missing:
        return 0, "Les paquets npm déclarés sont déjà présents."
    if bool(context.get("dry_run", False)):
        return 0, (
            f"Simulation : {len(missing)} paquet(s) npm à installer; aucune écriture effectuée."
            + _PATH_NOTE
        )

    try:
        install_result = _run_npm(
            context,
            lambda user, global_: _install_command(user, global_, prefix, missing),
        )
        install_code = getattr(install_result, "returncode", 1)
    except (OSError, RuntimeError, subprocess.SubprocessError):
        return 20, "Échec d’installation de paquets npm; les modules suivants peuvent continuer."
    if install_code != 0:
        return 20, "Installation npm partielle ou indisponible; sortie brute masquée."
    return 0, f"{len(missing)} paquet(s) npm installé(s) dans le préfixe utilisateur." + _PATH_NOTE


if __name__ == "__main__":
    raise SystemExit("Ce module est lancé par l’orchestrateur Sava.")
