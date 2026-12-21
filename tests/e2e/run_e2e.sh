#!/usr/bin/env bash
# Isolated Fedora 44 -> 45 export/import smoke and recovery test.
set -euo pipefail

skip() {
    printf 'E2E SKIPPED: %s\n' "$1" >&2
    exit 77
}

fail() {
    printf 'E2E FAILED: %s\n' "$1" >&2
    exit 1
}

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
PROJECT_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/../.." && pwd -P)
command -v git >/dev/null 2>&1 || fail 'Git is required to create a tracked-only build context.'
TESTED_COMMIT=$("$SCRIPT_DIR/git_snapshot.sh" "$PROJECT_ROOT")

command -v podman >/dev/null 2>&1 || skip 'Podman is unavailable.'
command -v python3 >/dev/null 2>&1 || fail 'Python 3 is required to verify the generated manifest.'
command -v timeout >/dev/null 2>&1 || fail 'coreutils timeout is required to bound container operations.'

rootless=$(podman info --format '{{.Host.Security.Rootless}}' 2>/dev/null || true)
[[ $rootless == true ]] || skip 'The E2E requires a working rootless Podman service.'
if ! timeout --signal=TERM --kill-after=2s 10s podman unshare true >/dev/null 2>&1; then
    skip 'Rootless Podman cannot create a user namespace.'
fi

TMP_DIR=
TMP_DIR_RESOLVED=
RUN_ID=
NAME_PREFIX=
SOURCE_CONTAINER=
TARGET_CONTAINER=
SOURCE_IMAGE=
TARGET_IMAGE=
CONTEXT=
TRANSFER=
MANIFEST=

redact_temporary_roots() {
    local text=$1

    # Replace the longer spelling first so a root that contains the other
    # spelling cannot leave a suffix of the resolved path visible.
    if [[ -n $TMP_DIR_RESOLVED && $TMP_DIR_RESOLVED != "$TMP_DIR" ]]; then
        if ((${#TMP_DIR_RESOLVED} >= ${#TMP_DIR})); then
            text=${text//"$TMP_DIR_RESOLVED"/'<TMP_ROOT>'}
            text=${text//"$TMP_DIR"/'<TMP_ROOT>'}
        else
            text=${text//"$TMP_DIR"/'<TMP_ROOT>'}
            text=${text//"$TMP_DIR_RESOLVED"/'<TMP_ROOT>'}
        fi
    else
        text=${text//"$TMP_DIR"/'<TMP_ROOT>'}
    fi
    printf '%s\n' "$text"
}

print_redacted_build_log_tail() {
    local log_file=$1
    local log_tail
    if ! log_tail=$(tail -n 50 -- "$log_file" 2>/dev/null); then
        printf 'Build log tail is unavailable.\n'
        return 1
    fi
    redact_temporary_roots "$log_tail"
}

cleanup() {
    status=$?
    trap - EXIT INT TERM
    cleanup_failed=0

    for container in "$SOURCE_CONTAINER" "$TARGET_CONTAINER"; do
        [[ -n $container ]] || continue
        if podman container exists "$container" >/dev/null 2>&1; then
            if ! podman rm -f "$container" >/dev/null 2>&1; then
                printf 'E2E CLEANUP FAILED: could not remove temporary container %s.\n' "$container" >&2
                cleanup_failed=1
            fi
        else
            probe_status=$?
            if [[ $probe_status -ne 1 ]]; then
                printf 'E2E CLEANUP FAILED: could not verify temporary container %s.\n' "$container" >&2
                cleanup_failed=1
            fi
        fi

        if podman container exists "$container" >/dev/null 2>&1; then
            printf 'E2E CLEANUP FAILED: temporary container %s remains.\n' "$container" >&2
            cleanup_failed=1
        else
            probe_status=$?
            if [[ $probe_status -ne 1 ]]; then
                printf 'E2E CLEANUP FAILED: could not verify removal of temporary container %s.\n' "$container" >&2
                cleanup_failed=1
            fi
        fi
    done

    for image in "$SOURCE_IMAGE" "$TARGET_IMAGE"; do
        [[ -n $image ]] || continue
        if podman image exists "$image" >/dev/null 2>&1; then
            if ! podman image rm -f "$image" >/dev/null 2>&1; then
                printf 'E2E CLEANUP FAILED: could not remove temporary image tag %s.\n' "$image" >&2
                cleanup_failed=1
            fi
        else
            probe_status=$?
            if [[ $probe_status -ne 1 ]]; then
                printf 'E2E CLEANUP FAILED: could not verify temporary image tag %s.\n' "$image" >&2
                cleanup_failed=1
            fi
        fi

        if podman image exists "$image" >/dev/null 2>&1; then
            printf 'E2E CLEANUP FAILED: temporary image tag %s remains.\n' "$image" >&2
            cleanup_failed=1
        else
            probe_status=$?
            if [[ $probe_status -ne 1 ]]; then
                printf 'E2E CLEANUP FAILED: could not verify removal of temporary image tag %s.\n' "$image" >&2
                cleanup_failed=1
            fi
        fi
    done

    if [[ -n $TMP_DIR && ( -e $TMP_DIR || -L $TMP_DIR ) ]]; then
        if ! rm -rf -- "$TMP_DIR"; then
            printf 'E2E CLEANUP FAILED: could not remove temporary directory %s.\n' "${TMP_DIR##*/}" >&2
            cleanup_failed=1
        fi
    fi
    if [[ -n $TMP_DIR && ( -e $TMP_DIR || -L $TMP_DIR ) ]]; then
        printf 'E2E CLEANUP FAILED: temporary directory %s remains.\n' "${TMP_DIR##*/}" >&2
        cleanup_failed=1
    fi

    if [[ $cleanup_failed -ne 0 ]]; then
        status=1
    elif [[ $status -eq 0 ]]; then
        printf 'E2E PASS: Fedora 44 export → Fedora 45 import; commit %s; manifest audit, HOME token, dry-run, backup, idempotence, and cleanup verified.\n' "$TESTED_COMMIT"
    fi
    exit "$status"
}

TMP_DIR=$(mktemp -d "${TMPDIR:-/tmp}/sava-e2e.XXXXXXXX") || fail 'Could not create a private temporary directory.'
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
TMP_DIR_RESOLVED=$(CDPATH= cd -- "$TMP_DIR" 2>/dev/null && pwd -P) \
    || fail 'Could not resolve the private temporary directory.'

chmod 700 "$TMP_DIR"

RUN_ID=${BASHPID:-$$}
NAME_PREFIX="sava-e2e-${RUN_ID}"
SOURCE_CONTAINER="${NAME_PREFIX}-f44"
TARGET_CONTAINER="${NAME_PREFIX}-f45"
SOURCE_IMAGE="localhost/${NAME_PREFIX}:f44"
TARGET_IMAGE="localhost/${NAME_PREFIX}:f45"
F44_BASE=registry.fedoraproject.org/fedora:44
F45_BASE=registry.fedoraproject.org/fedora:45
CONTEXT="$TMP_DIR/context"
TRANSFER="$TMP_DIR/transfer"
MANIFEST="$TRANSFER/sava-manifest.json"
mkdir -p "$CONTEXT" "$TRANSFER"

# The clean-tree check pins a single immutable commit. The archive excludes the
# real machine's ignored manifest and every HOME file, and contains only source
# committed in that exact revision.
git -C "$PROJECT_ROOT" archive --format=tar "$TESTED_COMMIT" | tar -xf - -C "$CONTEXT"

printf 'Pulling the versioned official Fedora base images if needed...\n'
timeout --signal=TERM --kill-after=15s 10m podman pull "$F44_BASE"
timeout --signal=TERM --kill-after=15s 10m podman pull "$F45_BASE"

printf 'Building isolated Fedora 44 and Fedora 45 test images...\n'
if ! timeout --signal=TERM --kill-after=15s 20m podman build \
    --pull=never --tag "$SOURCE_IMAGE" \
    --file "$CONTEXT/tests/e2e/Containerfile.f44-source" "$CONTEXT" \
    >"$TMP_DIR/build-f44.log" 2>&1; then
    print_redacted_build_log_tail "$TMP_DIR/build-f44.log" >&2 || true
    fail 'Could not build the Fedora 44 fixture image.'
fi
if ! timeout --signal=TERM --kill-after=15s 20m podman build \
    --pull=never --tag "$TARGET_IMAGE" \
    --file "$CONTEXT/tests/e2e/Containerfile.f45-target" "$CONTEXT" \
    >"$TMP_DIR/build-f45.log" 2>&1; then
    print_redacted_build_log_tail "$TMP_DIR/build-f45.log" >&2 || true
    fail 'Could not build the Fedora 45 fixture image.'
fi

podman run --rm --detach --name "$SOURCE_CONTAINER" "$SOURCE_IMAGE" >/dev/null
source_git_status=$(podman exec "$SOURCE_CONTAINER" /bin/bash -c \
    'command -v git >/dev/null 2>&1 && printf present || printf absent')
[[ $source_git_status == absent ]] || fail 'Git must not be installed in the export/import fixtures.'
podman exec -i "$SOURCE_CONTAINER" /bin/bash -s <<'SOURCE_FIXTURE'
set -euo pipefail
mkdir -p "$HOME/.config/zed" "$HOME/.config"
cat > "$HOME/.config/zed/settings.json" <<'JSON'
{
  "theme": "One Dark",
  "project_directory": "/home/alice/workspace",
  "tab_size": 2
}
JSON
cat > "$HOME/.config/starship.toml" <<'TOML'
add_newline = false
TOML
SOURCE_FIXTURE

printf 'Running the install-first Fedora 44 export...\n'
set +e
podman exec "$SOURCE_CONTAINER" ./export.sh --no-gui --non-interactive >"$TMP_DIR/export.log" 2>&1
export_status=$?
set -e
case $export_status in
    0|20) ;;
    *) tail -n 40 "$TMP_DIR/export.log" >&2; fail "Fedora 44 export exited with status $export_status." ;;
esac

source_os=$(podman exec "$SOURCE_CONTAINER" python3 -c 'from pathlib import Path; d=dict(line.strip().split("=",1) for line in Path("/etc/os-release").read_text().splitlines() if "=" in line); print(d.get("VERSION_ID", "").strip(chr(34)))')
[[ $source_os == 44 ]] || fail 'The source image did not identify as Fedora 44.'
source_mode=$(podman exec "$SOURCE_CONTAINER" stat -c '%a' /opt/sava/sava-manifest.json)
[[ $source_mode == 600 ]] || fail 'The generated source manifest is not mode 0600.'
podman cp "$SOURCE_CONTAINER:/opt/sava/sava-manifest.json" "$MANIFEST" >/dev/null
chmod 600 "$MANIFEST"

PYTHONPATH="$PROJECT_ROOT" python3 - "$MANIFEST" "$PROJECT_ROOT" <<'VERIFY_MANIFEST'
import json
import sys
import tomllib
from pathlib import Path

manifest_path = Path(sys.argv[1])
project = Path(sys.argv[2])
raw = manifest_path.read_bytes()
manifest = json.loads(raw)
source = manifest.get("source", {})
assert str(source.get("fedora_release")) == "44", "source release must be Fedora 44"
assert "alice" not in raw.decode("utf-8"), "source username leaked into manifest"
assert b"/home/alice" not in raw, "source HOME path was not normalized"
dnf = manifest.get("modules", {}).get("dnf", {})
assert "jq" in dnf.get("packages", []), "fixture DNF package jq was not included"
settings = manifest.get("modules", {}).get("ide_and_editors", {}).get("settings", [])
zed = next((entry for entry in settings if entry.get("path") == ".config/zed/settings.json"), None)
assert zed is not None, "portable Zed settings were not included"
document = json.loads(zed["content"])
assert document.get("theme") == "One Dark"
assert document.get("project_directory") == "{{HOME}}/workspace"
sync = tomllib.loads((project / "config/sync.toml").read_text(encoding="utf-8"))
sys.path.insert(0, str(project))
from scripts.lib.sanitizer import audit_manifest, load_rules
rules = load_rules(project / "config/sanitize-rules.toml")
assert not audit_manifest(manifest, rules=rules, sync_rules=sync, source_username="alice"), "manifest audit failed"
VERIFY_MANIFEST

podman run --rm --detach --name "$TARGET_CONTAINER" "$TARGET_IMAGE" >/dev/null
target_git_status=$(podman exec "$TARGET_CONTAINER" /bin/bash -c \
    'command -v git >/dev/null 2>&1 && printf present || printf absent')
[[ $target_git_status == absent ]] || fail 'Git must not be installed in the export/import fixtures.'
podman cp "$MANIFEST" "$TARGET_CONTAINER:/opt/sava/sava-manifest.json" >/dev/null
podman exec --user 0 "$TARGET_CONTAINER" chown bob:bob /opt/sava/sava-manifest.json
podman exec -i "$TARGET_CONTAINER" /bin/bash -s <<'TARGET_FIXTURE'
set -euo pipefail
mkdir -p "$HOME/.config/zed" "$HOME/.config"
cat > "$HOME/.config/zed/settings.json" <<'JSON'
{
  "theme": "Target Original",
  "target_only": true
}
JSON
TARGET_FIXTURE
target_original_hash=$(podman exec "$TARGET_CONTAINER" sha256sum /home/bob/.config/zed/settings.json | awk '{print $1}')
podman exec "$TARGET_CONTAINER" rpm --version >/dev/null \
    || fail 'The Fedora 45 fixture does not provide rpm.'
if podman exec "$TARGET_CONTAINER" rpm -q jq >/dev/null 2>&1; then
    fail 'The DNF fixture package jq is already present on Fedora 45.'
fi

printf 'Checking the full Fedora 45 import plan without applying changes...\n'
set +e
podman exec "$TARGET_CONTAINER" ./import.sh --dry-run --no-sudo --no-gui >"$TMP_DIR/import-dry-run.log" 2>&1
dry_run_status=$?
set -e
case $dry_run_status in
    0|20) ;;
    *) tail -n 40 "$TMP_DIR/import-dry-run.log" >&2; fail "Fedora 45 import dry-run exited with status $dry_run_status." ;;
esac
grep -q 'Migration inter-version : Fedora 44 → Fedora 45' "$TMP_DIR/import-dry-run.log" \
    || fail 'The importer did not identify the Fedora 44 to Fedora 45 migration.'
if grep -q '\[FAILED\]' "$TMP_DIR/import-dry-run.log"; then
    tail -n 40 "$TMP_DIR/import-dry-run.log" >&2
    fail 'The Fedora 45 dry-run reported a failed module.'
fi
podman exec "$TARGET_CONTAINER" test ! -e /opt/sava/RESTORE_REPORT.md \
    || fail 'The dry-run wrote a restore report.'
before_dry_hash=$(podman exec "$TARGET_CONTAINER" sha256sum /home/bob/.config/zed/settings.json | awk '{print $1}')
[[ $before_dry_hash == "$target_original_hash" ]] \
    || fail 'The dry-run changed the target IDE settings.'
podman exec "$TARGET_CONTAINER" test ! -e /home/bob/.local/state/sava/backups \
    || fail 'The dry-run created a backup directory.'

printf 'Applying the fixture DNF package on Fedora 45...\n'
set +e
podman exec --user 0 "$TARGET_CONTAINER" ./import.sh --only dnf --no-gui \
    >"$TMP_DIR/import-dnf.log" 2>&1
dnf_import_status=$?
set -e
case $dnf_import_status in
    0|20) ;;
    *) tail -n 40 "$TMP_DIR/import-dnf.log" >&2; fail "Fedora 45 DNF import exited with status $dnf_import_status." ;;
esac
podman exec "$TARGET_CONTAINER" rpm -q jq >/dev/null 2>&1 \
    || { tail -n 40 "$TMP_DIR/import-dnf.log" >&2; fail 'The Fedora 45 DNF import did not install jq.'; }
if [[ $dnf_import_status == 20 ]]; then
    printf 'DNF import was PARTIAL (20): jq was installed; other source package names may be unavailable.\n'
fi
root_report_uid=$(podman exec --user 0 "$TARGET_CONTAINER" stat -c '%u' /opt/sava/RESTORE_REPORT.md)
[[ $root_report_uid == 0 ]] || fail 'The root DNF import did not publish its restore report as root.'

printf 'Applying user settings on Fedora 45 and checking backup/idempotence...\n'
podman exec "$TARGET_CONTAINER" ./import.sh --no-sudo --no-gui \
    --only dotfiles_and_shell,ide_and_editors >"$TMP_DIR/import-apply.log" 2>&1 \
    || { tail -n 40 "$TMP_DIR/import-apply.log" >&2; fail 'Target user-settings import failed.'; }
bob_report_uid=$(podman exec "$TARGET_CONTAINER" stat -c '%u' /opt/sava/RESTORE_REPORT.md)
[[ $bob_report_uid == 10001 ]] || fail 'The bob import did not replace the root-owned restore report.'
zed_check=$(podman exec -i "$TARGET_CONTAINER" python3 -I - <<'TARGET_VERIFY'
import json
from pathlib import Path
settings = Path.home() / ".config/zed/settings.json"
data = json.loads(settings.read_text(encoding="utf-8"))
assert data.get("theme") == "One Dark"
assert data.get("project_directory") == "/home/bob/workspace"
assert data.get("tab_size") == 2
print("zed-verified")
TARGET_VERIFY
)
[[ $zed_check == zed-verified ]] || fail 'Zed verification did not run.'
backup_path=$(podman exec "$TARGET_CONTAINER" find /home/bob/.local/state/sava/backups \
    -type f -path '*/.config/zed/settings.json' -print -quit)
[[ -n $backup_path ]] || fail 'The previous target IDE settings were not backed up.'
podman exec "$TARGET_CONTAINER" grep -q 'Target Original' "$backup_path" \
    || fail 'The backup does not contain the original target setting.'
first_hash=$(podman exec "$TARGET_CONTAINER" sha256sum /home/bob/.config/zed/settings.json | awk '{print $1}')
backup_count_before=$(podman exec "$TARGET_CONTAINER" find /home/bob/.local/state/sava/backups \
    -type f -path '*/.config/zed/settings.json' | wc -l)
podman exec "$TARGET_CONTAINER" ./import.sh --no-sudo --no-gui \
    --only dotfiles_and_shell,ide_and_editors >"$TMP_DIR/import-repeat.log" 2>&1 \
    || { tail -n 40 "$TMP_DIR/import-repeat.log" >&2; fail 'Repeated target import failed.'; }
second_hash=$(podman exec "$TARGET_CONTAINER" sha256sum /home/bob/.config/zed/settings.json | awk '{print $1}')
backup_count_after=$(podman exec "$TARGET_CONTAINER" find /home/bob/.local/state/sava/backups \
    -type f -path '*/.config/zed/settings.json' | wc -l)
[[ $first_hash == "$second_hash" ]] || fail 'Repeated import changed the already-restored settings.'
[[ $backup_count_before == "$backup_count_after" ]] || fail 'Repeated import created a duplicate backup.'
