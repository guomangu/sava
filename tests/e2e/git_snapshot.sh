#!/usr/bin/env bash
# Validate a clean source tree and print the immutable commit to archive.
set -euo pipefail

fail() {
    printf 'E2E FAILED: %s\n' "$1" >&2
    exit 1
}

project_root=${1:-}
[[ -n $project_root ]] || fail 'Project path is required for the E2E source snapshot.'
git -C "$project_root" rev-parse --show-toplevel >/dev/null 2>&1 \
    || fail 'The E2E source snapshot is not a Git repository.'

status=$(git -C "$project_root" status --porcelain=v1 --untracked-files=all 2>/dev/null) \
    || fail 'Could not inspect the E2E source snapshot.'
[[ -z $status ]] \
    || fail 'The E2E source tree has uncommitted changes; commit or stash them before running the E2E.'

commit=$(git -C "$project_root" rev-parse --verify 'HEAD^{commit}' 2>/dev/null) \
    || fail 'Could not resolve the E2E source commit.'
[[ $commit =~ ^[[:xdigit:]]{40,64}$ ]] || fail 'Could not resolve the E2E source commit.'
printf '%s\n' "$commit"
