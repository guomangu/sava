#!/usr/bin/env bash
# The installer is always the first project operation, including --help.
set -u
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P) || exit 1
"$SCRIPT_DIR/install.sh" "$@" || exit $?
export PYTHONDONTWRITEBYTECODE=1
exec python3 -I -S -B "$SCRIPT_DIR/scripts/lib/orchestrator.py" import "$@"
