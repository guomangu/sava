# Shared command-line helpers for the standalone Sava scripts.
# This file is intended to be sourced; it does not change the caller's shell options.

if [[ ${SAVA_COMMON_SH_LOADED:-0} == 1 ]]; then
    return 0
fi
SAVA_COMMON_SH_LOADED=1

SAVA_DRY_RUN=${SAVA_DRY_RUN:-0}
SAVA_NO_SUDO=${SAVA_NO_SUDO:-0}
SAVA_NO_GUI=${SAVA_NO_GUI:-0}
SAVA_PULL_MODELS=${SAVA_PULL_MODELS:-0}
SAVA_CHECK_FIRMWARE=${SAVA_CHECK_FIRMWARE:-0}
SAVA_NON_INTERACTIVE=${SAVA_NON_INTERACTIVE:-1}
SAVA_VERBOSE=${SAVA_VERBOSE:-0}
SAVA_HELP=${SAVA_HELP:-0}

declare -ag SAVA_ONLY=()
declare -ag SAVA_SKIP=()
declare -ag SAVA_MODULE_ORDER=()
declare -gA SAVA_MODULE_STATUS=()
declare -gA SAVA_MODULE_DETAIL=()

sava_log() {
    local level=${1:-INFO}
    local message=${2:-}
    local destination=2

    case ${level^^} in
        DEBUG)
            [[ ${SAVA_VERBOSE:-0} == 1 ]] || return 0
            ;;
        INFO|OK|SKIPPED|PARTIAL|WARN|ERROR)
            ;;
        *)
            level=INFO
            ;;
    esac

    # Keep one log record per line and avoid terminal control-sequence injection.
    message=${message//$'\r'/ }
    message=${message//$'\n'/ }
    message=${message//$'\033'/ }
    printf '[%s] %s\n' "${level^^}" "$message" >&$destination
}

sava_debug() { sava_log DEBUG "${1:-}"; }
sava_info() { sava_log INFO "${1:-}"; }
sava_ok() { sava_log OK "${1:-}"; }
sava_warn() { sava_log WARN "${1:-}"; }
sava_error() { sava_log ERROR "${1:-}"; }

sava_module_status() {
    local module=${1:-}
    local status=${2:-}
    local detail=${3:-}

    if [[ -z $module || ! $module =~ ^[a-z0-9][a-z0-9_-]*$ ]]; then
        sava_error 'Invalid module identifier; status was not recorded.'
        return 2
    fi
    case $status in
        OK|PARTIAL|SKIPPED|FAILED)
            ;;
        *)
            sava_error 'Invalid module status; status was not recorded.'
            return 2
            ;;
    esac

    if [[ ! ${SAVA_MODULE_STATUS[$module]+present} ]]; then
        SAVA_MODULE_ORDER+=("$module")
    fi
    SAVA_MODULE_STATUS[$module]=$status
    # Callers must provide a short, already-redacted summary, never raw command output.
    detail=${detail//$'\r'/ }
    detail=${detail//$'\n'/ }
    detail=${detail//$'\033'/ }
    SAVA_MODULE_DETAIL[$module]=$detail
}

sava_print_module_summary() {
    local module status detail
    for module in "${SAVA_MODULE_ORDER[@]}"; do
        status=${SAVA_MODULE_STATUS[$module]:-FAILED}
        detail=${SAVA_MODULE_DETAIL[$module]:-}
        if [[ -n $detail ]]; then
            sava_log "$status" "$module: $detail"
        else
            sava_log "$status" "$module"
        fi
    done
}

sava_split_csv() {
    local value=${1:-}
    local output_name=${2:-}
    local -n output_ref=$output_name
    local item
    local -A seen=()

    output_ref=()
    [[ -n $value ]] || return 2

    IFS=',' read -r -a _sava_csv_items <<< "$value"
    for item in "${_sava_csv_items[@]}"; do
        item=${item//[[:space:]]/}
        if [[ -z $item || ! $item =~ ^[a-z0-9][a-z0-9_-]*$ ]]; then
            sava_error 'Invalid module list; use comma-separated lowercase module names.'
            output_ref=()
            return 2
        fi
        if [[ ! ${seen[$item]+present} ]]; then
            output_ref+=("$item")
            seen[$item]=1
        fi
    done
}

sava_parse_common_args() {
    SAVA_DRY_RUN=0
    SAVA_NO_SUDO=0
    SAVA_NO_GUI=0
    SAVA_PULL_MODELS=0
    SAVA_CHECK_FIRMWARE=0
    SAVA_NON_INTERACTIVE=1
    SAVA_VERBOSE=0
    SAVA_HELP=0
    SAVA_ONLY=()
    SAVA_SKIP=()

    while (($#)); do
        case $1 in
            --dry-run)
                SAVA_DRY_RUN=1
                shift
                ;;
            --only)
                if (($# < 2)); then
                    sava_error 'Missing value for --only.'
                    return 2
                fi
                if ! sava_split_csv "$2" SAVA_ONLY; then
                    return 2
                fi
                shift 2
                ;;
            --only=*)
                if ! sava_split_csv "${1#*=}" SAVA_ONLY; then
                    return 2
                fi
                shift
                ;;
            --skip)
                if (($# < 2)); then
                    sava_error 'Missing value for --skip.'
                    return 2
                fi
                if ! sava_split_csv "$2" SAVA_SKIP; then
                    return 2
                fi
                shift 2
                ;;
            --skip=*)
                if ! sava_split_csv "${1#*=}" SAVA_SKIP; then
                    return 2
                fi
                shift
                ;;
            --no-sudo)
                SAVA_NO_SUDO=1
                shift
                ;;
            --no-gui)
                SAVA_NO_GUI=1
                shift
                ;;
            --pull-models)
                SAVA_PULL_MODELS=1
                shift
                ;;
            --check-firmware)
                SAVA_CHECK_FIRMWARE=1
                shift
                ;;
            --non-interactive)
                SAVA_NON_INTERACTIVE=1
                shift
                ;;
            --verbose)
                SAVA_VERBOSE=1
                shift
                ;;
            -h|--help)
                SAVA_HELP=1
                shift
                ;;
            --)
                shift
                if (($#)); then
                    sava_error 'Unexpected positional arguments.'
                    return 2
                fi
                ;;
            *)
                sava_error 'Unknown option; use --help for supported options.'
                return 2
                ;;
        esac
    done
}

sava_module_selected() {
    local module=${1:-}
    local item

    if ((${#SAVA_ONLY[@]})); then
        for item in "${SAVA_ONLY[@]}"; do
            [[ $item == "$module" ]] && break
        done
        [[ ${item:-} == "$module" ]] || return 1
    fi
    for item in "${SAVA_SKIP[@]}"; do
        [[ $item == "$module" ]] && return 1
    done
    return 0
}

sava_print_common_help() {
    cat <<'HELP'
Options communes :
  --dry-run             Simule sans modifier le système ni le manifeste
  --only <modules>      Limite aux modules indiqués (liste séparée par des virgules)
  --skip <modules>      Ignore les modules indiqués
  --no-sudo             Ignore les opérations nécessitant les droits système
  --no-gui              Ignore les étapes dépendantes de la session graphique
  --pull-models         Autorise les téléchargements de modèles explicitement déclarés
  --check-firmware      Vérifie les mises à jour firmware en fin d'import
  --non-interactive     Mode sans invite (actif par défaut)
  --verbose             Affiche les messages de diagnostic expurgés
  -h, --help            Affiche cette aide
HELP
}
