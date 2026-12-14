#!/usr/bin/env bash
# Check Sava's required runtime prerequisites; never install optional tools.
set -u

if ((BASH_VERSINFO[0] < 5)); then
    printf 'sava: Bash 5 or later is required.\n' >&2
    exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
    printf 'sava: Python 3.11+ is required; install it with Fedora before running Sava.\n' >&2
    exit 1
fi

if ! python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)' </dev/null >/dev/null 2>&1; then
    printf 'sava: Python 3.11+ is required; install it with Fedora before running Sava.\n' >&2
    exit 1
fi

exit 0
