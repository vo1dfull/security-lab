#!/usr/bin/env bash
# threathunt_test_env.sh — creates SIMULATED threats to test threathunt detection.
# WARNING: Run only in a VM/container or disposable sandbox. Creates real users,
# processes, and listening ports. Use --cleanup to remove everything it created.
set -u

MARKER="/tmp/threathunt_test_env.marker"
TESTUSER="th_test_backdoor"
TESTPORT=4444

create() {
    echo "Creating test threats..."
    touch "$MARKER"

    # 1. UID-0 clone (critical)
    if ! id "$TESTUSER" &>/dev/null; then
        useradd -o -u 0 -g 0 -s /bin/bash -m "$TESTUSER" 2>/dev/null && echo "created $TESTUSER (UID 0 clone)"
    fi

    # 2. Process executing from /tmp
    cp /bin/sleep /tmp/th_test_proc 2>/dev/null
    /tmp/th_test_proc 300 &>/dev/null &
    echo "started /tmp/th_test_proc (PID $!)"

    # 3. Uncommon listening port
    if command -v nc &>/dev/null; then
        nc -l -p "$TESTPORT" &>/dev/null &
        echo "listening on port $TESTPORT"
    elif command -v python3 &>/dev/null; then
        python3 -c "import socket,time; s=socket.socket(); s.bind(('0.0.0.0',$TESTPORT)); s.listen(1); time.sleep(300)" &>/dev/null &
        echo "listening on port $TESTPORT"
    fi

    # 4. Empty-password account (critical) — requires root + shadow access
    if [[ "$(id -u)" -eq 0 ]]; then
        useradd -m th_test_emptypass 2>/dev/null
        passwd -d th_test_emptypass >/dev/null 2>&1   # truly empty password field
        echo "created th_test_emptypass with empty password"
    fi

    echo
    echo "Done. Run: sudo threathunt   (or threathunt intrusion --all)"
    echo "For the full multi-step attack story, use threathunt_test_env_full.sh instead."
    echo "Then clean up with: sudo $0 --cleanup"
}

cleanup() {
    echo "Cleaning up test threats..."
    pkill -f '^/tmp/th_test_proc' 2>/dev/null   # anchored: don't kill shells that merely mention it
    pkill -f "nc -l -p $TESTPORT" 2>/dev/null
    pkill -f "bind(('0.0.0.0',$TESTPORT))" 2>/dev/null
    rm -f /tmp/th_test_proc
    userdel -rf "$TESTUSER" 2>/dev/null      # -f: a UID-0 account always "has processes"
    userdel -rf th_test_emptypass 2>/dev/null
    rm -f "$MARKER"
    echo "Cleanup complete."
}

case "${1:-}" in
    --cleanup) cleanup ;;
    *) create ;;
esac