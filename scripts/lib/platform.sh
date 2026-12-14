# Fedora-family and session capability detection for Sava.
# Source common.sh before this file; detection is explicit and does not probe the network.

if [[ ${SAVA_PLATFORM_SH_LOADED:-0} == 1 ]]; then
    return 0
fi
SAVA_PLATFORM_SH_LOADED=1

SAVA_OS_ID=${SAVA_OS_ID:-}
SAVA_OS_ID_LIKE=${SAVA_OS_ID_LIKE:-}
SAVA_OS_VERSION_ID=${SAVA_OS_VERSION_ID:-}
SAVA_FEDORA_VERSION=${SAVA_FEDORA_VERSION:-}
SAVA_ARCH=${SAVA_ARCH:-}
SAVA_DNF_COMMAND=${SAVA_DNF_COMMAND:-}
SAVA_HAS_DBUS=0
SAVA_HAS_GUI=0

_sava_unquote_os_release_value() {
    local value=${1:-}
    case $value in
        "\""*"\"") value=${value:1:${#value}-2} ;;
        "'"*"'") value=${value:1:${#value}-2} ;;
    esac
    printf '%s' "$value"
}

sava_detect_platform() {
    local key value release="" like_words

    SAVA_OS_ID=''
    SAVA_OS_ID_LIKE=''
    SAVA_OS_VERSION_ID=''
    if [[ -r /etc/os-release ]]; then
        while IFS='=' read -r key value; do
            case $key in
                ID)
                    SAVA_OS_ID=$(_sava_unquote_os_release_value "$value")
                    ;;
                ID_LIKE)
                    SAVA_OS_ID_LIKE=$(_sava_unquote_os_release_value "$value")
                    ;;
                VERSION_ID)
                    SAVA_OS_VERSION_ID=$(_sava_unquote_os_release_value "$value")
                    ;;
            esac
        done < /etc/os-release
    fi

    SAVA_ARCH=$(uname -m 2>/dev/null || printf 'unknown')
    SAVA_FEDORA_VERSION=''
    if command -v rpm >/dev/null 2>&1; then
        release=$(rpm --eval '%fedora' 2>/dev/null || true)
        [[ $release =~ ^[0-9]+$ ]] && SAVA_FEDORA_VERSION=$release
    fi
    if [[ -z $SAVA_FEDORA_VERSION && $SAVA_OS_VERSION_ID =~ ^([0-9]+) ]]; then
        SAVA_FEDORA_VERSION=${BASH_REMATCH[1]}
    fi

    if command -v dnf5 >/dev/null 2>&1; then
        SAVA_DNF_COMMAND=dnf5
    elif command -v dnf >/dev/null 2>&1; then
        SAVA_DNF_COMMAND=dnf
    else
        SAVA_DNF_COMMAND=''
    fi

    SAVA_HAS_DBUS=0
    if [[ -n ${DBUS_SESSION_BUS_ADDRESS:-} ]]; then
        SAVA_HAS_DBUS=1
    fi
    SAVA_HAS_GUI=0
    if [[ ${SAVA_HAS_DBUS:-0} == 1 && ( -n ${WAYLAND_DISPLAY:-} || -n ${DISPLAY:-} ) ]]; then
        SAVA_HAS_GUI=1
    fi

    return 0
}

sava_is_fedora_like() {
    local like_words=" ${SAVA_OS_ID_LIKE:-} "
    case ${SAVA_OS_ID:-} in
        fedora|ultramarine)
            return 0
            ;;
    esac
    [[ $like_words == *' fedora '* ]]
}

sava_require_supported_platform() {
    if ! sava_is_fedora_like; then
        sava_error 'Unsupported OS family; Sava supports Fedora and Fedora-derived systems.'
        return 1
    fi
    if [[ -z ${SAVA_FEDORA_VERSION:-} ]]; then
        sava_error 'Could not determine Fedora release version.'
        return 1
    fi
    if ((SAVA_FEDORA_VERSION < 44)); then
        sava_error 'Fedora 44 or later is required.'
        return 1
    fi
}

sava_python_supported() {
    command -v python3 >/dev/null 2>&1 || return 1
    python3 -I -S -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)' </dev/null >/dev/null 2>&1
}

sava_bash_supported() {
    ((BASH_VERSINFO[0] >= 5))
}

sava_network_available() {
    sava_python_supported || return 1
    python3 -I -S -c 'from urllib.request import Request, urlopen; request = Request("https://fedoraproject.org/", method="HEAD", headers={"User-Agent": "sava/0.1"}); response = urlopen(request, timeout=4); response.close()' </dev/null >/dev/null 2>&1
}

sava_noninteractive_sudo_available() {
    [[ ${SAVA_NO_SUDO:-0} == 0 ]] || return 1
    if [[ $(id -u 2>/dev/null || printf '1') == 0 ]]; then
        return 0
    fi
    command -v sudo >/dev/null 2>&1 || return 1
    sudo -n -- true </dev/null >/dev/null 2>&1
}

sava_run_privileged() {
    if [[ ${SAVA_NO_SUDO:-0} == 1 ]]; then
        sava_warn 'Skipped privileged operation because --no-sudo is active.'
        return 77
    fi
    if [[ $(id -u 2>/dev/null || printf '1') == 0 ]]; then
        "$@" </dev/null
        return $?
    fi
    if ! command -v sudo >/dev/null 2>&1; then
        sava_warn 'Skipped privileged operation because sudo is unavailable.'
        return 77
    fi
    if ! sudo -n -- true </dev/null >/dev/null 2>&1; then
        sava_warn 'Skipped privileged operation because non-interactive sudo is unavailable.'
        return 77
    fi
    sudo -n -- "$@" </dev/null
}

sava_platform_summary() {
    printf 'os_id=%s\n' "${SAVA_OS_ID:-unknown}"
    printf 'os_version_id=%s\n' "${SAVA_OS_VERSION_ID:-unknown}"
    printf 'fedora_version=%s\n' "${SAVA_FEDORA_VERSION:-unknown}"
    printf 'architecture=%s\n' "${SAVA_ARCH:-unknown}"
    printf 'dnf_command=%s\n' "${SAVA_DNF_COMMAND:-unavailable}"
    printf 'dbus_session=%s\n' "${SAVA_HAS_DBUS:-0}"
    printf 'gui_session=%s\n' "${SAVA_HAS_GUI:-0}"
}
