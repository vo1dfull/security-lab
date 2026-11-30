#!/usr/bin/env bash
# threathunt_test_env_full.sh — stages a realistic, multi-step intrusion so you
# can watch ThreatHunter's Attack Storyline reconstruct it and Coordinated
# Eviction remove it.
#
# WARNING: run ONLY in a VM / container / disposable sandbox. It creates real
# users, processes, a listening port, a cron job and an SSH key.
#
# Usage: sudo ./threathunt_test_env_full.sh [--cleanup]
#
# The story it stages (so you know what ThreatHunter should find):
#   T-2m30s  8 failed SSH passwords from 203.0.113.99      (auth.log, backdated)
#   T-45s    ...then a successful SSH login as root        (auth.log, backdated)
#   T+0s     backdoor account th_test_backdoor with UID 0  (a second root)
#   T+1s     watchdog /tmp/.hidden.sh starts. It launches a self-deleting
#            implant (/tmp/th_test_proc) and a bind-shell-style listener on
#            :4444, and respawns either one within 2s if it is killed
#   T+3s     cron job re-launches the watchdog every minute; the cron file is
#            backdated ("timestomped") to 2023 so `ls -l` makes it look old
#   T+4s     attacker SSH key appended to root's authorized_keys
#   T+5s     account th_test_emptypass with an empty password
#
# Only the auth-log TEXT is backdated. Process start times and inode birth
# times are real and can't be faked from userland, which is exactly what
# ThreatHunter relies on to rebuild the timeline.
set -u

MARKER="/tmp/threathunt_full_env.marker"
TESTUSER="th_test_backdoor"
TESTPORT=4444
ATTACKER_IP="203.0.113.99"   # TEST-NET-3 (RFC 5737): documentation range, never routed
WATCHDOG="/tmp/.hidden.sh"
AUTHLOG="/var/log/auth.log"
KEYFILE="/root/.ssh/authorized_keys"

need_root() { [[ "$(id -u)" -eq 0 ]] || { echo "Run as root (inside a sandbox!)"; exit 1; }; }
syslog_ts() { date -d "@$1" '+%b %e %H:%M:%S'; }

create() {
    need_root
    echo "Staging a multi-step intrusion (sandbox only)..."
    : > "$MARKER"
    local now host i
    now=$(date +%s); host=$(hostname 2>/dev/null || echo sandbox)

    # 1. Credential access: password guessing that eventually works.
    #    (Debian 12+ has no rsyslog by default, so create auth.log if needed.)
    if [[ ! -e "$AUTHLOG" ]]; then touch "$AUTHLOG" && echo "authlog" >> "$MARKER"; fi
    for i in $(seq 1 8); do
        echo "$(syslog_ts $((now - 150 + i * 12))) $host sshd[2${i}11]: Failed password for root from $ATTACKER_IP port 5100$i ssh2" >> "$AUTHLOG"
    done
    echo "$(syslog_ts $((now - 45))) $host sshd[2999]: Accepted password for root from $ATTACKER_IP port 51009 ssh2" >> "$AUTHLOG"
    echo "  + T-2m30s  8 failed SSH logins from $ATTACKER_IP, then a successful one (auth.log)"
    sleep 1

    # 2. Persistence + privilege: a second UID-0 account
    id "$TESTUSER" &>/dev/null || useradd -o -u 0 -g 0 -s /bin/bash -m "$TESTUSER" 2>/dev/null
    echo "  + T+0s     UID-0 backdoor account: $TESTUSER"
    sleep 1

    # 3. Watchdog that keeps a self-deleting implant and a listener alive
    cat > "$WATCHDOG" <<'EOF'
#!/bin/bash
# (simulated attacker watchdog) keeps the implant and the backdoor listener alive
exec 9<"$0"; flock -n 9 || exit 0            # only one copy at a time
while true; do
    if ! pgrep -f '^/tmp/th_test_proc' >/dev/null; then
        cp /bin/sleep /tmp/th_test_proc
        /tmp/th_test_proc 3600 &
        sleep 0.3; rm -f /tmp/th_test_proc     # self-delete: now it lives only in memory
    fi
    if ! pgrep -f 'nc -l -p 4444|th_listener' >/dev/null; then
        if command -v nc >/dev/null; then
            nc -l -p 4444 >/dev/null 2>&1 &
        else
            python3 -c "import socket,time; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(('0.0.0.0',4444)); s.listen(1); time.sleep(3600)  # th_listener" >/dev/null 2>&1 &
        fi
    fi
    sleep 2
done
EOF
    chmod +x "$WATCHDOG"
    setsid "$WATCHDOG" </dev/null >/dev/null 2>&1 &
    sleep 1.5
    echo "  + T+1s     watchdog $WATCHDOG -> self-deleting implant + listener on :$TESTPORT"

    # 4. Cron persistence, timestomped to look like it has been there for years
    echo "* * * * * root $WATCHDOG" > /etc/cron.d/th_test_cron
    touch -d '2023-03-14 03:14:15' /etc/cron.d/th_test_cron
    echo "  + T+3s     cron job re-launching the watchdog (file backdated to 2023-03-14)"
    sleep 1

    # 5. A way back in that survives a password change: an SSH key
    if [[ ! -e "$KEYFILE" ]]; then echo "keyfile" >> "$MARKER"; fi
    mkdir -p /root/.ssh && chmod 700 /root/.ssh
    echo "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIThreatHunterTestKeyNotARealKey000000000 attacker@evil" >> "$KEYFILE"
    echo "  + T+4s     attacker SSH key added to $KEYFILE"
    sleep 1

    # 6. An account anyone can log in to
    id th_test_emptypass &>/dev/null || useradd -m th_test_emptypass 2>/dev/null
    passwd -d th_test_emptypass >/dev/null 2>&1
    echo "  + T+5s     account th_test_emptypass with an empty password"

    echo
    echo "Done. Try:"
    echo "  threathunt story                 # the reconstructed attack"
    echo "  kill -9 \$(pgrep -f ^/tmp/th_test_proc); sleep 3; pgrep -f ^/tmp/th_test_proc   # it comes back"
    echo "  threathunt evict                 # coordinated, dependency-ordered removal"
    echo "Clean up afterwards with: sudo $0 --cleanup"
}

cleanup() {
    need_root
    echo "Cleaning up the staged intrusion..."
    pkill -f "$WATCHDOG" 2>/dev/null
    pkill -f '^/tmp/th_test_proc' 2>/dev/null
    pkill -f "nc -l -p $TESTPORT" 2>/dev/null
    pkill -f th_listener 2>/dev/null
    rm -f /tmp/th_test_proc "$WATCHDOG"
    userdel -rf "$TESTUSER" 2>/dev/null      # -f: a UID-0 account always "has processes"
    userdel -rf th_test_emptypass 2>/dev/null
    rm -f /etc/cron.d/th_test_cron
    if [[ -f "$KEYFILE" ]]; then
        sed -i '/attacker@evil/d' "$KEYFILE"
        grep -q 'keyfile' "$MARKER" 2>/dev/null && [[ ! -s "$KEYFILE" ]] && rm -f "$KEYFILE"
    fi
    if [[ -f "$AUTHLOG" ]]; then
        sed -i "/$ATTACKER_IP/d" "$AUTHLOG"
        grep -q 'authlog' "$MARKER" 2>/dev/null && [[ ! -s "$AUTHLOG" ]] && rm -f "$AUTHLOG"
    fi
    while iptables -D INPUT -s "$ATTACKER_IP" -j DROP 2>/dev/null; do :; done
    nft delete table inet threathunt 2>/dev/null
    rm -f "$MARKER"
    echo "Cleanup complete."
    echo "(If ThreatHunter's eviction quarantined files, they stay in its case file:"
    echo " /var/lib/threathunt/cases/ — nothing there is executable.)"
}

case "${1:-}" in
    --cleanup) cleanup ;;
    *) create ;;
esac
