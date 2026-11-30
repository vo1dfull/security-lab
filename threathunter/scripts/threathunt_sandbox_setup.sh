#!/usr/bin/env bash
# threathunt_sandbox_setup.sh — sets up an isolated Debian container for testing
# threathunt safely. Requires root. Usage:
#   sudo ./threathunt_sandbox_setup.sh          # create container
#   sudo ./threathunt_sandbox_setup.sh --run    # boot container
#   sudo ./threathunt_sandbox_setup.sh --destroy # remove container
set -euo pipefail

NAME="threathunt-sandbox"
ROOT="/var/lib/machines/$NAME"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

need() { command -v "$1" &>/dev/null || { echo "Missing: $1. Install: sudo pacman -S $2"; exit 1; }; }

create() {
    need debootstrap debootstrap
    need systemd-nspawn systemd
    [[ -d "$ROOT" ]] && { echo "Container already exists at $ROOT"; exit 0; }
    echo "==> Creating Debian container at $ROOT (this takes a few minutes)..."
    mkdir -p "$ROOT"
    debootstrap stable "$ROOT" http://deb.debian.org/debian
    echo "==> Installing threathunt dependencies inside container..."
    systemd-nspawn -q -D "$ROOT" -- /bin/bash -c '
        apt-get update -qq
        DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
            bash procps iproute2 pciutils curl lsof whiptail netcat-openbsd python3 iptables
        echo "deps installed"
    '
    # copy scripts into container
    cp "$SCRIPT_DIR/src/threathunt.sh" "$ROOT/usr/local/bin/threathunt"
    cp "$SCRIPT_DIR/scripts/threathunt_test_env.sh" "$ROOT/usr/local/bin/threathunt_test_env.sh"
    cp "$SCRIPT_DIR/scripts/threathunt_test_env_full.sh" "$ROOT/usr/local/bin/threathunt_test_env_full.sh"
    chmod +x "$ROOT"/usr/local/bin/threathunt*
    echo "==> Container ready."
    echo "    Boot it with: sudo $0 --run"
}

run() {
    [[ -d "$ROOT" ]] || { echo "No container. Run: sudo $0"; exit 1; }
    echo "==> Booting container (Ctrl+] three times to exit)..."
    systemd-nspawn -b -D "$ROOT"
}

destroy() {
    if [[ -d "$ROOT" ]]; then
        echo "==> Removing $ROOT ..."
        rm -rf "$ROOT"
        echo "Destroyed."
    else
        echo "No container found."
    fi
}

case "${1:-}" in
    --run)     run ;;
    --destroy) destroy ;;
    *)         create ;;
esac