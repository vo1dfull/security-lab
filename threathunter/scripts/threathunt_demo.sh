#!/usr/bin/env bash
# threathunt_demo.sh — one-command showcase: sync script, run threat sim + scan, cleanup.
# Usage:
#   sudo ./threathunt_demo.sh            # full automated demo (non-interactive)
#   sudo ./threathunt_demo.sh --interactive  # boot container for manual demo
#   sudo ./threathunt_demo.sh --sync      # just sync the latest script
set -euo pipefail

NAME="threathunt-sandbox"
ROOT="/var/lib/machines/$NAME"
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

sync_script() {
    if [[ ! -d "$ROOT" ]]; then
        echo "No container. Create it first: sudo $SRC_DIR/scripts/threathunt_sandbox_setup.sh"
        exit 1
    fi
    cp "$SRC_DIR/src/threathunt.sh" "$ROOT/usr/local/bin/threathunt"
    cp "$SRC_DIR/scripts/threathunt_test_env_full.sh" "$ROOT/usr/local/bin/threathunt_test_env_full.sh" 2>/dev/null || true
    chmod +x "$ROOT/usr/local/bin/threathunt" "$ROOT/usr/local/bin/threathunt_test_env_full.sh" 2>/dev/null || true
    echo "Synced latest threathunt.sh into container."
}

demo_noninteractive() {
    echo "========================================="
    echo "  THREATHUNT DEMO — automated run"
    echo "========================================="
    systemd-nspawn -q -D "$ROOT" -- /bin/bash -c '
        set -e
        echo
        echo ">>> Creating simulated threats..."
        threathunt_test_env.sh 2>/dev/null || threathunt_test_env_full.sh
        echo
        echo ">>> Running full intrusion scan..."
        threathunt intrusion --all
        echo
        echo ">>> Cleaning up threats..."
        threathunt_test_env.sh --cleanup 2>/dev/null || threathunt_test_env_full.sh --cleanup
        echo
        echo ">>> Re-scan after cleanup (should be clean):"
        threathunt intrusion --all
        echo
        echo "========================================="
        echo "  DEMO COMPLETE"
        echo "========================================="
    '
}

demo_interactive() {
    echo "==> Booting container (Ctrl+] three times to exit)..."
    systemd-nspawn -b -D "$ROOT"
}

case "${1:-}" in
    --interactive) sync_script; demo_interactive ;;
    --sync)        sync_script ;;
    *)             sync_script; demo_noninteractive ;;
esac