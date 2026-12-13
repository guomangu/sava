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
    if ((need_python)); then
        printf 'sava: Python 3.11+ is unavailable; dry-run cannot continue.\n' >&2
        exit 1
    fi
    printf 'sava: [SKIPPED] optional prerequisite installation in dry-run.\n' >&2
    exit 0
fi

# Python is the standard-library-only policy verifier. Never use DNF to
# bootstrap it before its effective repositories and local signing keys can
# be checked; Bash continues with user-space work only when Python is present.
if ((need_python)); then
    printf 'sava: Python 3.11+ is unavailable; DNF was not run because its repository policy could not be verified.\n' >&2
    exit 1
fi

if ! command -v dnf5 >/dev/null 2>&1; then
    printf 'sava: [SKIPPED] prerequisite package installation; DNF5 is unavailable.\n' >&2
    exit 0
fi

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P) || {
    printf 'sava: [SKIPPED] prerequisite package installation; project path is unavailable.\n' >&2
    exit 0
}
trusted_repositories=$(PYTHONDONTWRITEBYTECODE=1 python3 "$SCRIPT_DIR/scripts/lib/orchestrator.py" trusted-install-repositories 2>/dev/null)
gate_status=$?
if ((gate_status != 0)) || [[ ! $trusted_repositories =~ ^[A-Za-z0-9._:-]+(,[A-Za-z0-9._:-]+)*$ ]]; then
    printf 'sava: [SKIPPED] prerequisite package installation; no verified Fedora repository set is available.\n' >&2
    exit 0
fi

packages=()
((need_git)) && packages+=(git)
if ((${#packages[@]} == 0)); then
    exit 0
fi
if [[ $no_sudo == 1 ]]; then
    printf 'sava: [SKIPPED] optional system prerequisites; --no-sudo is active.\n' >&2
    exit 0
fi

if [[ $(id -u 2>/dev/null || printf '1') != 0 ]]; then
    if ! command -v sudo >/dev/null 2>&1 || ! sudo -n -- true </dev/null >/dev/null 2>&1; then
        printf 'sava: [SKIPPED] optional system prerequisites; non-interactive sudo is unavailable.\n' >&2
        exit 0
    fi
    sudo -n -- dnf5 "--repo=$trusted_repositories" install -y --setopt=gpgcheck=True "${packages[@]}" </dev/null >/dev/null 2>&1 || {
        printf 'sava: [SKIPPED] optional system prerequisites; the verified DNF5 transaction failed.\n' >&2
        exit 0
    }
else
    dnf5 "--repo=$trusted_repositories" install -y --setopt=gpgcheck=True "${packages[@]}" </dev/null >/dev/null 2>&1 || {
        printf 'sava: [SKIPPED] optional system prerequisites; the verified DNF5 transaction failed.\n' >&2
        exit 0
    }
fi

if ! python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)' </dev/null >/dev/null 2>&1; then
    printf 'sava: Python 3.11+ remains unavailable; Sava cannot continue.\n' >&2
    exit 1
fi
if ! command -v git >/dev/null 2>&1; then
    printf 'sava: [SKIPPED] optional Git integration; core user-space configuration can continue.\n' >&2
fi
exit 0
