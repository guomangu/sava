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
no_sudo=false
for argument in "$@"; do
    if [[ $argument == -- ]]; then
        break
    fi
    if [[ $argument == --dry-run ]]; then
        dry_run=true
    elif [[ $argument == --no-sudo ]]; then
        no_sudo=true
    fi
done

if [[ $dry_run == true ]]; then
    printf 'sava: Python 3.11+ is missing; dry-run will not install packages.\n' >&2
    exit 1
fi

if [[ $no_sudo == true ]]; then
    printf 'sava: Python 3.11+ is missing and --no-sudo prevents automatic installation.\n' >&2
    exit 1
fi

# Fedora provides GNU coreutils' timeout. Bound each DNF invocation to ten
# minutes, then allow up to thirty seconds for SIGKILL after SIGTERM. This is a
# wall-clock bound even when DNF is waiting outside its network timeout (for
# example, on an RPM database lock); an interrupted package transaction does
# not guarantee a system-level rollback.
if [[ ! -x /usr/bin/timeout ]]; then
    printf 'sava: required timeout utility is unavailable; Python bootstrap stopped.\n' >&2
    exit 1
fi

# Resolve only the standard Fedora system paths. In particular, do not elevate
# or execute a package-manager shim found earlier in a caller-controlled PATH.
if [[ -x /usr/bin/dnf5 ]]; then
    dnf_command=/usr/bin/dnf5
elif [[ -x /usr/bin/dnf ]]; then
    dnf_command=/usr/bin/dnf
else
    dnf_command=
fi
if [[ -z $dnf_command ]]; then
    printf 'sava: Python 3.11+ is missing and no Fedora DNF command is available.\n' >&2
    exit 1
fi

if ((EUID != 0)); then
    sudo_command=$(type -P sudo 2>/dev/null || true)
    if [[ -z $sudo_command ]]; then
        printf 'sava: Python 3.11+ is missing and non-interactive administrative access is unavailable.\n' >&2
        exit 1
    fi
fi

run_dnf() {
    if ((EUID == 0)); then
        /usr/bin/timeout --signal=TERM --kill-after=30s 600s "$dnf_command" "$@"
    else
        "$sudo_command" -n -- /usr/bin/timeout --signal=TERM --kill-after=30s 600s "$dnf_command" "$@"
    fi
}

# Restrict the read-only listing to these exact repo specs; unrelated third-
# party IDs cannot block bootstrap or become package sources. `--enabled` only
# reports IDs that are already active. Parse the documented array schema
# without jq/Python: accepting an unknown or malformed shape would make a later
# --repo option capable of re-enabling a repository that was intentionally
# disabled.
enabled_fedora_repo_ids() {
    local repo_json line trimmed object_id object_enabled selected
    local array_started=false array_ended=false in_object=false
    local object_count=0 object_field_count=0
    local object_has_id=false object_has_name=false object_has_enabled=false
    local previous_closed=false after_comma=false
    local -A seen_ids=()

    if ! repo_json=$(run_dnf repo list --json --enabled fedora updates </dev/null 2>/dev/null); then
        return 1
    fi

    selected=
    while IFS= read -r line || [[ -n $line ]]; do
        trimmed=${line#"${line%%[![:space:]]*}"}
        trimmed=${trimmed%"${trimmed##*[![:space:]]}"}
        [[ -z $trimmed ]] && continue
        [[ $array_ended == true ]] && return 1

        if [[ $trimmed == '[]' ]]; then
            [[ $array_started == false && $object_count -eq 0 ]] || return 1
            array_started=true
            array_ended=true
            continue
        fi

        case $trimmed in
            '[')
                [[ $array_started == false && $object_count -eq 0 ]] || return 1
                array_started=true
                ;;
            ']')
                [[ $array_started == true && $in_object == false ]] || return 1
                if ((object_count > 0)) && [[ $previous_closed != true || $after_comma == true ]]; then
                    return 1
                fi
                array_ended=true
                ;;
            '{')
                [[ $array_started == true && $in_object == false ]] || return 1
                if ((object_count > 0)) && [[ $after_comma != true ]]; then
                    return 1
                fi
                in_object=true
                object_count=$((object_count + 1))
                object_field_count=0
                object_has_id=false
                object_has_name=false
                object_has_enabled=false
                object_id=
                object_enabled=
                previous_closed=false
                after_comma=false
                ;;
            '},'|'}')
                [[ $in_object == true && $object_has_id == true && $object_has_name == true && $object_has_enabled == true ]] || return 1
                [[ $object_enabled == true ]] || return 1
                [[ -z ${seen_ids[$object_id]+present} ]] || return 1
                seen_ids[$object_id]=1
                if [[ $object_id == fedora || $object_id == updates ]]; then
                    if [[ -n $selected ]]; then
                        selected+=,
                    fi
                    selected+=$object_id
                fi
                in_object=false
                if [[ $trimmed == '},' ]]; then
                    after_comma=true
                    previous_closed=false
                else
                    after_comma=false
                    previous_closed=true
                fi
                ;;
            *)
                [[ $in_object == true ]] || return 1
                if [[ $trimmed =~ ^\"id\"[[:space:]]*:[[:space:]]*\"([A-Za-z0-9._+-]+)\"[,]?$ ]]; then
                    [[ $object_has_id == false ]] || return 1
                    object_has_id=true
                    object_id=${BASH_REMATCH[1]}
                elif [[ $trimmed =~ ^\"name\"[[:space:]]*:[[:space:]]*\"[^\"\\]*\"[,]?$ ]]; then
                    [[ $object_has_name == false ]] || return 1
                    object_has_name=true
                elif [[ $trimmed =~ ^\"is_enabled\"[[:space:]]*:[[:space:]]*(true|false)[,]?$ ]]; then
                    [[ $object_has_enabled == false ]] || return 1
                    object_has_enabled=true
                    object_enabled=${BASH_REMATCH[1]}
                else
                    return 1
                fi
                object_field_count=$((object_field_count + 1))
                if ((object_field_count < 3)); then
                    [[ $trimmed == *, ]] || return 1
                else
                    [[ $trimmed != *, ]] || return 1
                fi
                ;;
        esac
    done <<<"$repo_json"

    [[ $array_started == true && $array_ended == true && $in_object == false && -n $selected ]] || return 1
    printf '%s' "$selected"
}

if ! enabled_fedora_repos=$(enabled_fedora_repo_ids); then
    printf 'sava: enabled official Fedora repositories could not be validated; Python bootstrap stopped.\n' >&2
    exit 1
fi

# Restrict bootstrap to Fedora's official `fedora` and `updates` repo IDs for
# this transaction only, after validating they are already enabled. This does
# not change repository configuration. No option overrides gpgcheck or imports
# keys, so each repo's existing signature policy remains authoritative. DNF
# stdout/stderr may contain host-specific details, so expose only a generic
# result. Never let sudo prompt here.
if ((EUID == 0)); then
    if ! run_dnf "--repo=$enabled_fedora_repos" install --assumeyes python3 </dev/null >/dev/null 2>&1; then
        printf 'sava: automatic installation of the required Python runtime failed.\n' >&2
        exit 1
    fi
else
    if ! run_dnf "--repo=$enabled_fedora_repos" install --assumeyes python3 </dev/null >/dev/null 2>&1; then
        printf 'sava: automatic installation of the required Python runtime failed without prompting.\n' >&2
        exit 1
    fi
fi

if ! has_python311; then
    printf 'sava: Fedora package installation completed, but Python 3.11+ is still unavailable.\n' >&2
    exit 1
fi

exit 0
