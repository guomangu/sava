#!/usr/bin/env bash
# Prepare Sava's required runtime; never install optional tools.
set -u

if ((BASH_VERSINFO[0] < 5)); then
    printf 'sava: Bash 5 or later is required.\n' >&2
    exit 1
fi

has_python311() {
    command -v python3 >/dev/null 2>&1 \
        && python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)' \
            </dev/null >/dev/null 2>&1
}

if has_python311; then
    exit 0
fi

if command -v python3 >/dev/null 2>&1; then
    printf 'sava: Python 3.11+ is required; an existing older or unusable Python will not be upgraded automatically.\n' >&2
    exit 1
fi

# A dry-run must not modify the host, including installing its own prerequisite.
# Stop scanning at `--`, which ends option parsing for the actual CLI too.
dry_run=false
for argument in "$@"; do
    if [[ $argument == -- ]]; then
        break
    fi
    if [[ $argument == --dry-run ]]; then
        dry_run=true
        break
    fi
done

if [[ $dry_run == true ]]; then
    printf 'sava: Python 3.11+ is missing; dry-run will not install packages.\n' >&2
    exit 1
fi

if ((EUID == 0)); then
    # Root already executes this project, so PATH-based resolution also lets
    # isolated tests provide a fake DNF without touching the host.
    dnf_command=$(type -P dnf5 2>/dev/null || true)
    if [[ -z $dnf_command ]]; then
        dnf_command=$(type -P dnf 2>/dev/null || true)
    fi
else
    # Never elevate an executable resolved from the caller's PATH. Fedora
    # installs DNF5 and its compatibility `dnf` command under /usr/bin.
    if [[ -x /usr/bin/dnf5 ]]; then
        dnf_command=/usr/bin/dnf5
    elif [[ -x /usr/bin/dnf ]]; then
        dnf_command=/usr/bin/dnf
    else
        dnf_command=
    fi
fi
if [[ -z $dnf_command ]]; then
    printf 'sava: Python 3.11+ is missing and no Fedora DNF command is available.\n' >&2
    exit 1
fi

# Keep the host's enabled repositories and signature-check policy unchanged.
# DNF stdout/stderr may contain host-specific repository details, so expose only
# a generic result. Never let sudo prompt from this unattended entry point.
if ((EUID == 0)); then
    if ! "$dnf_command" install --assumeyes python3 </dev/null >/dev/null 2>&1; then
        printf 'sava: automatic installation of the required Python runtime failed.\n' >&2
        exit 1
    fi
elif sudo_command=$(type -P sudo 2>/dev/null); then
    if ! "$sudo_command" -n -- "$dnf_command" install --assumeyes python3 </dev/null >/dev/null 2>&1; then
        printf 'sava: automatic installation of the required Python runtime failed without prompting.\n' >&2
        exit 1
    fi
else
    printf 'sava: Python 3.11+ is missing and non-interactive administrative access is unavailable.\n' >&2
    exit 1
fi

if ! has_python311; then
    printf 'sava: Fedora package installation completed, but Python 3.11+ is still unavailable.\n' >&2
    exit 1
fi

exit 0
