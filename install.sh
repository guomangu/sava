#!/usr/bin/env bash
# Check or install only Sava's runtime prerequisites; never install manifest apps.
set -u

if ((BASH_VERSINFO[0] < 5)); then
    printf 'sava: Bash 5 or later is required.\n' >&2
    exit 1
fi

dry_run=0
no_sudo=${SAVA_NO_SUDO:-0}
for argument in "$@"; do
    case $argument in
        --dry-run) dry_run=1 ;;
        --no-sudo) no_sudo=1 ;;
    esac
done

need_python=0
need_git=0
if ! command -v python3 >/dev/null 2>&1; then
    need_python=1
elif ! python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)' </dev/null >/dev/null 2>&1; then
    need_python=1
fi
command -v git >/dev/null 2>&1 || need_git=1

if ((need_python == 0 && need_git == 0)); then
    exit 0
fi

if ((dry_run)); then
    printf 'sava: dry-run; missing runtime prerequisites were not installed.\n' >&2
    exit 1
fi
if [[ $no_sudo == 1 ]]; then
    printf 'sava: runtime prerequisites are missing and --no-sudo is active.\n' >&2
    exit 1
fi

packages=()
((need_python)) && packages+=(python3)
((need_git)) && packages+=(git)
if command -v dnf5 >/dev/null 2>&1; then
    package_manager=dnf5
elif command -v dnf >/dev/null 2>&1; then
    package_manager=dnf
else
    printf 'sava: no supported Fedora package manager is available to install prerequisites.\n' >&2
    exit 1
fi

if [[ $(id -u 2>/dev/null || printf '1') == 0 ]]; then
    "$package_manager" install -y --setopt=gpgcheck=True "${packages[@]}" </dev/null >/dev/null 2>&1 || {
        printf 'sava: prerequisite installation failed; no interactive prompt was attempted.\n' >&2
        exit 1
    }
else
    if ! command -v sudo >/dev/null 2>&1 || ! sudo -n -- true </dev/null >/dev/null 2>&1; then
        printf 'sava: prerequisites are missing and non-interactive sudo is unavailable.\n' >&2
        exit 1
    fi
    sudo -n -- "$package_manager" install -y --setopt=gpgcheck=True "${packages[@]}" </dev/null >/dev/null 2>&1 || {
        printf 'sava: prerequisite installation failed; no interactive prompt was attempted.\n' >&2
        exit 1
    }
fi

if ! command -v python3 >/dev/null 2>&1 || ! python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)' </dev/null >/dev/null 2>&1 || ! command -v git >/dev/null 2>&1; then
    printf 'sava: required runtime prerequisites remain unavailable.\n' >&2
    exit 1
fi
exit 0
