#!/bin/sh
set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
HOME_DIR="${HOME:-/tmp}"
if [ -n "${XDG_DATA_HOME:-}" ]; then
    case "$XDG_DATA_HOME" in
        /*) DATA_DIR="$XDG_DATA_HOME/Quest3Unlocker" ;;
        *) DATA_DIR="$HOME_DIR/.local/share/Quest3Unlocker" ;;
    esac
else
    DATA_DIR="$HOME_DIR/.local/share/Quest3Unlocker"
fi

AUTO_YES=0
for arg in "$@"; do
    if [ "$arg" = "--yes" ]; then
        AUTO_YES=1
    fi
done

detect_priv() {
    if [ "$(id -u)" -eq 0 ]; then
        PRIV_NAME="root"
        return
    fi
    if command -v doas >/dev/null 2>&1 && { [ -e /etc/doas.conf ] || [ -e /usr/local/etc/doas.conf ]; }; then
        PRIV_NAME="doas"
        return
    fi
    if command -v sudo >/dev/null 2>&1 && { [ -e /etc/sudoers ] || [ -d /etc/sudoers.d ]; }; then
        PRIV_NAME="sudo"
        return
    fi
    for cand in doas sudo run0 pkexec dzdo please pfexec su; do
        if command -v "$cand" >/dev/null 2>&1; then
            PRIV_NAME="$cand"
            return
        fi
    done
    PRIV_NAME=""
}

run_priv_sh() {
    cmd_str="$1"
    case "$PRIV_NAME" in
        root) /bin/sh -c "$cmd_str" ;;
        su) su root -c "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:\$PATH; export PATH; $cmd_str" ;;
        "")
            printf '%s\n' "[!] No privilege escalator (doas/sudo/su) found; run as root: $cmd_str" >&2
            return 1
            ;;
        *) "$PRIV_NAME" /bin/sh -c "$cmd_str" ;;
    esac
}

ask_yes() {
    prompt="$1"
    if [ "$AUTO_YES" -eq 1 ]; then
        return 0
    fi
    if [ ! -t 0 ]; then
        return 1
    fi
    printf '%s [Y/n]: ' "$prompt"
    if ! IFS= read -r ans; then
        return 1
    fi
    case "$ans" in
        ""|y|Y|yes|YES|Yes) return 0 ;;
        *) return 1 ;;
    esac
}

find_python3() {
    for cand in \
        "$SCRIPT_DIR/.venv/bin/python" \
        "$DATA_DIR/venv/bin/python" \
        "$DATA_DIR/python/bin/python3" \
        "$(command -v python3 2>/dev/null || true)" \
        "$(command -v python 2>/dev/null || true)"
    do
        if [ -n "$cand" ] && [ -x "$cand" ]; then
            if "$cand" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 9) else 1)' >/dev/null 2>&1; then
                printf '%s\n' "$cand"
                return 0
            fi
        fi
    done
    return 1
}

build_python_from_source() {
    py_ver="3.12.9"
    py_url="https://www.python.org/ftp/python/$py_ver/Python-$py_ver.tgz"
    missing=""
    if ! command -v cc >/dev/null 2>&1 && ! command -v gcc >/dev/null 2>&1 && ! command -v clang >/dev/null 2>&1; then
        missing="$missing cc/gcc/clang"
    fi
    if ! command -v make >/dev/null 2>&1; then
        missing="$missing make"
    fi
    if ! command -v tar >/dev/null 2>&1; then
        missing="$missing tar"
    fi
    if ! command -v curl >/dev/null 2>&1 && ! command -v wget >/dev/null 2>&1; then
        missing="$missing curl/wget"
    fi
    if [ -n "$missing" ]; then
        printf '%s\n' "[!] Cannot build Python $py_ver from source; missing:$missing" >&2
        return 1
    fi
    if [ ! -f /usr/include/zlib.h ] && [ ! -f /usr/local/include/zlib.h ]; then
        printf '%s\n' "[!] Warning: zlib.h not found in standard include paths (Python zlib module is required)." >&2
    fi
    if [ ! -f /usr/include/ffi.h ] && [ ! -f /usr/local/include/ffi.h ] && ! find /usr/include /usr/local/include -maxdepth 3 -name ffi.h 2>/dev/null | grep -q .; then
        printf '%s\n' "[!] Warning: ffi.h not found (Python ctypes module is required for unicorn)." >&2
    fi
    tmp_dir=$(mktemp -d "${TMPDIR:-/tmp}/q3_py_src.XXXXXX")
    trap 'rm -rf "$tmp_dir"' EXIT INT TERM
    printf '%s\n' "[*] Downloading Python $py_ver source..."
    if command -v curl >/dev/null 2>&1; then
        curl -fSL -o "$tmp_dir/python.tgz" "$py_url"
    else
        wget -qO "$tmp_dir/python.tgz" "$py_url"
    fi
    tar -xzf "$tmp_dir/python.tgz" -C "$tmp_dir"
    jobs=$(nproc 2>/dev/null || getconf _NPROCESSORS_ONLN 2>/dev/null || printf '2')
    mkdir -p "$DATA_DIR/python"
    (
        cd "$tmp_dir/Python-$py_ver"
        ./configure --prefix="$DATA_DIR/python" --with-ensurepip=install
        make -j"$jobs"
        make install
    )
    rm -rf "$tmp_dir"
    trap - EXIT INT TERM
}

install_python3() {
    detect_priv
    pm_cmd=""
    pm_auto=1
    if [ -e /run/ostree-booted ] && command -v rpm-ostree >/dev/null 2>&1; then
        pm_cmd="rpm-ostree install python3 python3-pip"
        pm_auto=0
    elif command -v apt-get >/dev/null 2>&1; then
        pm_cmd="apt-get update && apt-get install -y python3 python3-venv python3-pip"
    elif command -v pacman >/dev/null 2>&1; then
        pm_cmd="pacman -S --needed python python-pip"
    elif command -v dnf >/dev/null 2>&1; then
        pm_cmd="dnf install -y python3 python3-pip"
    elif command -v yum >/dev/null 2>&1; then
        pm_cmd="yum install -y python3 python3-pip"
    elif command -v zypper >/dev/null 2>&1; then
        pm_cmd="zypper install -y python3 python3-pip"
    elif command -v emerge >/dev/null 2>&1; then
        pm_cmd="emerge --ask=n --noreplace dev-lang/python dev-python/pip"
    elif command -v xbps-install >/dev/null 2>&1; then
        pm_cmd="xbps-install -Sy python3 python3-pip"
    elif command -v apk >/dev/null 2>&1; then
        distro_id=""
        if [ -r /etc/os-release ]; then
            distro_id=$(awk -F= '$1=="ID"{gsub(/["'\'']/,"",$2); print tolower($2); exit}' /etc/os-release)
        fi
        if [ "$distro_id" = "chimera" ]; then
            pm_cmd="apk add python python-pip"
        else
            pm_cmd="apk add python3 py3-pip"
        fi
    elif command -v eopkg >/dev/null 2>&1; then
        pm_cmd="eopkg install -y python3 pip"
    elif command -v urpmi >/dev/null 2>&1; then
        pm_cmd="urpmi --auto python3 python3-pip"
    elif command -v swupd >/dev/null 2>&1; then
        pm_cmd="swupd bundle-add python3-basic"
    elif command -v nix-shell >/dev/null 2>&1; then
        pm_cmd="nix-shell -p python3 android-tools"
        pm_auto=0
    elif command -v guix >/dev/null 2>&1; then
        pm_cmd="guix shell python adb fastboot"
        pm_auto=0
    fi

    if [ -n "$pm_cmd" ]; then
        printf '%s\n' "[!] Python >= 3.9 was not found."
        printf '%s\n' "[*] Suggested install command: $pm_cmd"
        if [ "$pm_auto" -eq 1 ] && ask_yes "Install Python 3 now via ${PRIV_NAME:-root}?"; then
            run_priv_sh "$pm_cmd"
            return 0
        fi
        return 1
    fi

    printf '%s\n' "[!] Python >= 3.9 was not found and no system package manager was detected."
    if ask_yes "Download and build Python 3.12 from source into $DATA_DIR/python?"; then
        build_python_from_source
        return 0
    fi
    return 1
}

PY_BIN=$(find_python3 || true)
if [ -z "$PY_BIN" ]; then
    install_python3 || true
    PY_BIN=$(find_python3 || true)
fi

if [ -z "$PY_BIN" ]; then
    printf '%s\n' "[!] Python >= 3.9 is still unavailable. Install Python 3.9+ and re-run." >&2
    exit 1
fi

exec "$PY_BIN" "$SCRIPT_DIR/src/main.py" "$@"
