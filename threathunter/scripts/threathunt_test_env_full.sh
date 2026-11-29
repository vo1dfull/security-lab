#!/usr/bin/env bash
# threathunt_test_env_full.sh — extended threat simulation for threathunt.
# Creates intrusion + (best-effort) driver signs. Run only in a VM/container.
# Usage: sudo ./threathunt_test_env_full.sh [--cleanup]
set -u

MARKER="/tmp/threathunt_full_env.marker"
TESTUSER="th_test_backdoor"
TESTPORT=4444

create() {
    echo "Creating extended test threats..."
    touch "$MARKER"

    # --- Intrusion: UID-0 clone (critical) ---
    if ! id "$TESTUSER" &>/dev/null; then
        useradd -o -u 0 -g 0 -s /bin/bash -m "$TESTUSER" 2>/dev/null && echo "  + UID-0 clone: $TESTUSER"
    fi

    # --- Intrusion: process from /tmp ---
    cp /bin/sleep /tmp/th_test_proc 2>/dev/null
    /tmp/th_test_proc 300 &>/dev/null &
    echo "  + /tmp process (PID $!)"

    # --- Intrusion: uncommon listening port ---
    if command -v nc &>/dev/null; then
        nc -l -p "$TESTPORT" &>/dev/null & echo "  + listening port $TESTPORT (nc)"
    elif command -v python3 &>/dev/null; then
        python3 -c "import socket,time; s=socket.socket(); s.bind(('0.0.0.0',$TESTPORT)); s.listen(1); time.sleep(300)" &>/dev/null &
        echo "  + listening port $TESTPORT (python)"
    fi

    # --- Intrusion: empty-password account ---
    if [[ "$(id -u)" -eq 0 ]]; then
        useradd -m th_test_emptypass 2>/dev/null
        chpasswd <<< "th_test_emptypass:" 2>/dev/null
        echo "  + empty-password account: th_test_emptypass"
    fi

    # --- Intrusion: failed login burst (auth.log) ---
    if [[ -w /var/log/auth.log ]]; then
        for i in $(seq 1 8); do
            echo "$(date '+%b %e %H:%M:%S') raiden sshd[1234]: Failed password for invalid user admin from 203.0.113.99 port 5000$i ssh2" >> /var/log/auth.log
        done
        echo "  + 8 failed SSH logins from 203.0.113.99"
    else
        echo "  - /var/log/auth.log not writable; skipping failed-login sim"
    fi

    # --- Intrusion: suspicious cron entry ---
    echo "* * * * * root /tmp/.hidden.sh" > /etc/cron.d/th_test_cron 2>/dev/null && echo "  + suspicious cron entry" || echo "  - could not write cron (needs root)"

    # --- Intrusion: SSH authorized_keys backdoor ---
    mkdir -p /root/.ssh 2>/dev/null
    echo "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC... attacker@evil" >> /root/.ssh/authorized_keys 2>/dev/null && echo "  + SSH authorized_keys backdoor" || echo "  - could not write authorized_keys"

    # --- Driver: simulate module load errors (best-effort via dmesg inject not possible) ---
    echo "  - Driver signs are hardware/kernel dependent; see note below"

    echo
    echo "Done. Run: threathunt  (or threathunt intrusion --all)"
    echo "Then clean up: sudo $0 --cleanup"
    echo
    echo "NOTE: Driver checks (missing firmware, module failures) depend on real"
    echo "kernel/dmesg state and cannot be safely simulated. Test them on a host"
    echo "with actual driver issues or by inspecting dmesg manually."
}

cleanup() {
    echo "Cleaning up extended test threats..."
    pkill -f th_test_proc 2>/dev/null
    pkill -f "nc -l -p $TESTPORT" 2>/dev/null
    pkill -f "bind(('0.0.0.0',$TESTPORT))" 2>/dev/null
    rm -f /tmp/th_test_proc /tmp/.hidden.sh
    userdel -r "$TESTUSER" 2>/dev/null
    userdel -r th_test_emptypass 2>/dev/null
    rm -f /etc/cron.d/th_test_cron
    # remove the injected backdoor line
    if [[ -f /root/.ssh/authorized_keys ]]; then
        sed -i '/attacker@evil/d' /root/.ssh/authorized_keys
    fi
    # remove injected failed-login lines
    if [[ -w /var/log/auth.log ]]; then
        sed -i '/203.0.113.99/d' /var/log/auth.log
    fi
    rm -f "$MARKER"
    echo "Cleanup complete."
}

case "${1:-}" in
    --cleanup) cleanup ;;
    *) create ;;
esac