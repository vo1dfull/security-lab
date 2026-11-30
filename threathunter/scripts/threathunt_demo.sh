#!/usr/bin/env bash
# threathunt_demo.sh — one-command showcase inside the sandbox container:
#   stage a multi-step intrusion -> scan -> ATTACK STORYLINE -> show that the
#   old one-at-a-time fix fails (whack-a-mole) -> COORDINATED EVICTION ->
#   re-scan clean -> cleanup.
# Usage:
#   sudo ./threathunt_demo.sh                # full automated demo (non-interactive)
#   sudo ./threathunt_demo.sh --interactive  # boot container for a manual demo
#   sudo ./threathunt_demo.sh --sync         # just sync the latest scripts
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
    cp "$SRC_DIR/scripts/threathunt_test_env.sh" "$ROOT/usr/local/bin/threathunt_test_env.sh"
    cp "$SRC_DIR/scripts/threathunt_test_env_full.sh" "$ROOT/usr/local/bin/threathunt_test_env_full.sh"
    chmod +x "$ROOT"/usr/local/bin/threathunt*
    echo "Synced latest threathunt scripts into container."
}

demo_noninteractive() {
    echo "========================================="
    echo "  THREATHUNT DEMO — automated run"
    echo "========================================="
    # CAP_NET_ADMIN lets the eviction's CUT step add a firewall rule. The
    # blocked address is 203.0.113.99 (TEST-NET-3, never routed) and the
    # cleanup step removes the rule again.
    systemd-nspawn -q --capability=CAP_NET_ADMIN -D "$ROOT" -- /bin/bash -c '
        pause() { sleep "${1:-2}"; }
        echo
        echo ">>> 1. Staging a multi-step intrusion (brute force -> backdoor -> watchdog -> persistence)..."
        threathunt_test_env_full.sh
        pause 2
        echo
        echo ">>> 2. Scan + ATTACK STORYLINE: separate findings rebuilt into one attack"
        threathunt intrusion --all
        pause 3
        echo
        echo ">>> 3. The old way: kill the implant by hand..."
        pid=$(pgrep -f "^/tmp/th_test_proc" | head -1)
        echo "    kill -9 $pid"
        kill -9 "$pid"; sleep 4
        echo "    ...4 seconds later: $(pgrep -f "^/tmp/th_test_proc" | sed "s/^/PID /" | head -1 || true)  <- it came back (watchdog). Whack-a-mole."
        pause 2
        echo
        echo ">>> 4. COORDINATED EVICTION: cut -> freeze -> preserve -> uproot -> kill -> lock -> verify"
        threathunt evict --yes
        pause 2
        echo
        echo ">>> 5. Re-scan after eviction (the attack should be gone):"
        threathunt story
        echo
        echo ">>> 6. Cleaning up the sandbox..."
        threathunt_test_env_full.sh --cleanup
        echo
        echo "========================================="
        echo "  DEMO COMPLETE"
        echo "  Evidence collected by the eviction: /var/lib/threathunt/cases/ (inside the container)"
        echo "========================================="
    '
}

demo_interactive() {
    echo "==> Booting container (Ctrl+] three times to exit)..."
    systemd-nspawn -b --capability=CAP_NET_ADMIN -D "$ROOT"
}

case "${1:-}" in
    --interactive) sync_script; demo_interactive ;;
    --sync)        sync_script ;;
    *)             sync_script; demo_noninteractive ;;
esac
