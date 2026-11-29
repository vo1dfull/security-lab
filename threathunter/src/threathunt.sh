#!/usr/bin/env bash
#
# threathunt - combined system health / driver / intrusion-sign checker
# with a terminal GUI (whiptail/dialog) front end.
#
# Modules:
#   health    - disk, memory, CPU, network reachability, services, uptime
#   drivers   - PCI/USB driver binding, kernel module load errors, missing firmware
#   intrusion - failed logins, listening ports, outbound connections, logged-in
#               users, processes executing from /tmp or /dev/shm
#
# Design:
#   - Every check is read-only by default and wrapped so one failure doesn't
#     stop the rest.
#   - Nothing that changes the system runs without you picking it from a menu
#     and confirming. Actions that need root run via `sudo`, which prompts
#     for your password itself when needed — this script never asks for or
#     stores a password directly.
#   - If whiptail or dialog is installed, you get a full terminal GUI: menus,
#     a progress gauge, scrollable result screens, and a findings picker.
#     If neither is installed, it automatically falls back to a plain
#     text menu so the script still works everywhere.
#   - Install once as a `threathunt` command, then run `threathunt` from
#     anywhere.
#
# Usage:
#   threathunt                 interactive GUI (or plain menu as fallback)
#   threathunt --all           run everything, non-interactive, print summary
#   threathunt health|drivers|intrusion [--all]
#   threathunt --install       copy this script to /usr/local/bin/threathunt
#   threathunt --no-gui        force the plain text menu even if a GUI is available

set -u

LOG_FILE="${HOME}/.threathunt.log"
KNOWN_PORTS=(22 80 443 53 123 68 67 25 587 993 995 3306 5432 6379 8080 5353 1900 1716)
# Processes considered benign even on non-standard ports (no finding raised)
BENIGN_PROCS=(spotify kdeconnectd opencode systemd NetworkManager avahi-daemon cupsd)
WORKDIR="$(mktemp -d /tmp/threathunt.XXXXXX 2>/dev/null || echo /tmp)"
trap 'rm -rf "$WORKDIR"' EXIT

# ---------- Colors (plain-text fallback mode only) ----------
if [[ -t 1 ]]; then
    RED=$'\033[0;31m'; GREEN=$'\033[0;32m'; YELLOW=$'\033[1;33m'
    BLUE=$'\033[0;34m'; CYAN=$'\033[0;36m'; NC=$'\033[0m'
else
    RED=''; GREEN=''; YELLOW=''; BLUE=''; CYAN=''; NC=''
fi

# ---------- GUI backend detection ----------
DIALOG=""
FORCE_NO_GUI=0
for d in whiptail dialog; do
    if command -v "$d" &>/dev/null; then DIALOG="$d"; break; fi
done
use_gui() { [[ "$FORCE_NO_GUI" -eq 0 && -n "$DIALOG" && -t 1 ]]; }

# ---------- Shared state ----------
FINDINGS=()
FINDING_FIXES=()
FINDING_SUDO=()     # "1" if the suggested fix needs sudo, else ""
FINDING_LEVELS=()   # info / warn / crit (drives color)
FINDING_RUNCMDS=()  # optional single shell command for "run it now" (empty = show only)
OK_COUNT=0
BUFFER=""           # plain-text results of the module just run (used by both modes)
LAST_SCAN=""        # summary line shown on the live dashboard

log() { echo "[$(date '+%Y-%m-%d %H:%M:%S')] [$1] ${*:2}" >> "$LOG_FILE"; }

# Every check calls these. They log to file AND append to BUFFER (plain text,
# no color codes, since the GUI textbox renders raw text). In plain-CLI
# fallback mode we also echo immediately with color.
say_ok() {
    BUFFER+="[OK]    $*"$'\n'; log "OK" "$*"; OK_COUNT=$((OK_COUNT+1))
    use_gui || echo -e "  ${GREEN}[OK]${NC}    $*"
}
say_flag() {
    BUFFER+="[FLAG]  $*"$'\n'; log "FLAG" "$*"
    use_gui || echo -e "  ${YELLOW}[FLAG]${NC}  $*"
}
say_err() {
    BUFFER+="[FAIL]  $*"$'\n'; log "ERROR" "$*"
    use_gui || echo -e "  ${RED}[FAIL]${NC}  $*"
}
say_info() {
    BUFFER+="[INFO]  $*"$'\n'; log "INFO" "$*"
    use_gui || echo -e "  ${CYAN}[INFO]${NC}  $*"
}
section() {
    BUFFER+=$'\n'"== $1 =="$'\n'
    use_gui || { echo; echo -e "${BLUE}== $1 ==${NC}"; }
}
big() {
    BUFFER+=$'\n'"########## $1 ##########"$'\n'
    use_gui || { echo; echo -e "${BLUE}########## $1 ##########${NC}"; }
}

is_root() { [[ "$(id -u)" -eq 0 ]]; }

# remove_finding idx — drop a finding after it has been addressed
remove_finding() {
    local idx="$1"
    unset 'FINDINGS[idx]' 'FINDING_FIXES[idx]' 'FINDING_SUDO[idx]' 'FINDING_LEVELS[idx]' 'FINDING_RUNCMDS[idx]'
    # re-index arrays
    FINDINGS=("${FINDINGS[@]}")
    FINDING_FIXES=("${FINDING_FIXES[@]}")
    FINDING_SUDO=("${FINDING_SUDO[@]}")
    FINDING_LEVELS=("${FINDING_LEVELS[@]}")
    FINDING_RUNCMDS=("${FINDING_RUNCMDS[@]}")
}

# add_finding "description" "fix text" needs_sudo(0/1) level(info/warn/crit) [run_cmd]
add_finding() {
    local desc="$1"
    for existing in "${FINDINGS[@]}"; do [[ "$existing" == "$desc" ]] && return; done
    FINDINGS+=("$desc"); FINDING_FIXES+=("$2"); FINDING_SUDO+=("${3:-0}"); FINDING_LEVELS+=("${4:-warn}"); FINDING_RUNCMDS+=("${5:-}")
}
reset_findings() { FINDINGS=(); FINDING_FIXES=(); FINDING_SUDO=(); FINDING_LEVELS=(); FINDING_RUNCMDS=(); }

is_known_port() {
    local p="$1"
    for k in "${KNOWN_PORTS[@]}"; do [[ "$p" == "$k" ]] && return 0; done
    return 1
}

# ============================================================
# MODULE 1: HEALTH
# ============================================================

health_disk() {
    section "Disk Usage"
    while IFS= read -r line; do
        local usage mount
        usage=$(awk '{print $5}' <<<"$line" | tr -d '%')
        mount=$(awk '{print $6}' <<<"$line")
        [[ "$usage" =~ ^[0-9]+$ ]] || continue
        if (( usage >= 80 )); then
            say_flag "Disk ($mount) ${usage}% used"
            add_finding "Disk '$mount' is ${usage}% full" "Free space: sudo du -sh $mount/* | sort -rh | head -10   (find what's large), then remove/move files" 0 warn "du -sh $mount/* | sort -rh | head -10"
        else
            say_ok "Disk ($mount) ${usage}% used"
        fi
    done < <(df -hP 2>/dev/null | tail -n +2)
}

health_memory() {
    section "Memory Usage"
    if command -v free &>/dev/null; then
        local total used pct
        total=$(free -m | awk '/^Mem:/{print $2}')
        used=$(free -m | awk '/^Mem:/{print $3}')
        if [[ -n "$total" && "$total" -gt 0 ]]; then
            pct=$(( used * 100 / total ))
            if (( pct >= 85 )); then
                say_flag "Memory ${pct}% used (${used}MB/${total}MB)"
                add_finding "Memory usage is high (${pct}%)" "Find top consumers: ps aux --sort=-%mem | head -10" 0 warn "ps aux --sort=-%mem | head -10"
            else
                say_ok "Memory ${pct}% used (${used}MB/${total}MB)"
            fi
        else
            say_err "Could not read memory totals"
        fi
    else
        say_err "'free' not found"
    fi
}

health_cpu() {
    section "CPU Load"
    if [[ -r /proc/loadavg ]]; then
        local load1 cores
        load1=$(awk '{print $1}' /proc/loadavg)
        cores=$(nproc 2>/dev/null || echo 1)
        say_ok "1-min load avg ${load1} across ${cores} core(s)"
    else
        say_err "/proc/loadavg not readable"
    fi
}

health_network() {
    section "Network Reachability"
    local host="8.8.8.8"
    if command -v ping &>/dev/null && ping -c2 -W2 "$host" &>/dev/null; then
        say_ok "Reached $host via ping"
    elif command -v curl &>/dev/null && curl -s --max-time 3 -o /dev/null "https://$host"; then
        say_ok "Reached $host via curl"
    else
        say_flag "Could not reach $host"
        add_finding "No outbound network reachability to $host" "Check interface: ip a ; check route: ip r ; check DNS: resolvectl status or cat /etc/resolv.conf" 0 warn ""
    fi
}

health_services() {
    section "Key Services"
    if command -v systemctl &>/dev/null; then
        for svc in sshd cron; do
            if systemctl list-unit-files 2>/dev/null | grep -q "^${svc}\.service"; then
                if systemctl is-active --quiet "$svc"; then
                    say_ok "Service $svc active"
                else
                    say_flag "Service $svc installed but inactive"
                    add_finding "Service '$svc' is not active" "Start it: sudo systemctl start $svc   (enable at boot: sudo systemctl enable $svc)" 1 warn "service $svc start 2>/dev/null || systemctl start $svc"
                fi
            fi
        done
    else
        say_info "systemctl not available — skipping service checks"
    fi
}

health_uptime() {
    section "Uptime"
    if command -v uptime &>/dev/null; then
        say_ok "$(uptime -p 2>/dev/null || uptime)"
    else
        say_err "uptime not found"
    fi
}

run_health() {
    big "HEALTH CHECK"
    health_disk; health_memory; health_cpu; health_network; health_services; health_uptime
}

# ============================================================
# MODULE 2: DRIVERS
# ============================================================

drivers_pci() {
    section "PCI Devices Without a Driver"
    if ! command -v lspci &>/dev/null; then
        say_err "lspci not found (install 'pciutils')"
        return
    fi
    local found=0
    while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        found=1
        local slot desc
        slot=$(awk '{print $1}' <<<"$line")
        desc=$(cut -d' ' -f2- <<<"$line")
        say_flag "No driver bound: $desc (slot $slot)"
        add_finding "PCI device '$desc' (slot $slot) has no driver bound" "Inspect: lspci -nnk -s $slot ; then modprobe <suggested-module>" 1 warn ""
    done < <(lspci -k 2>/dev/null | awk '
        /^[0-9a-f]+:/ { slot=$1; desc=$0; has_driver=0 }
        /Kernel driver in use/ { has_driver=1 }
        /^$/ { if (slot != "" && has_driver == 0) print slot, desc; slot="" }
    ')
    [[ "$found" -eq 0 ]] && say_ok "All PCI devices have a driver bound"
}

drivers_modules() {
    section "Kernel Module Load Failures"
    if ! command -v dmesg &>/dev/null; then
        say_err "dmesg not found"
        return
    fi
    local dmesg_out
    dmesg_out=$(dmesg 2>/dev/null) || { say_err "Could not read dmesg (try sudo)"; return; }
    local found=0
    while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        found=1
        say_flag "$line"
        local modname
        modname=$(grep -oE '[a-zA-Z0-9_]+\.ko|[a-zA-Z0-9_-]+: ' <<<"$line" | head -1 | tr -d ': ')
        add_finding "Kernel log error: $line" "sudo modprobe -r ${modname:-<module>} && sudo modprobe ${modname:-<module>}" 1 warn "modprobe -r ${modname:-<module>} && modprobe ${modname:-<module>}"
    done < <(echo "$dmesg_out" | grep -iE 'failed to load|firmware.*fail|cannot find|module verification failed|Unknown symbol|disagrees about version' | tail -10)
    [[ "$found" -eq 0 ]] && say_ok "No module load failures found"
}

drivers_firmware() {
    section "Missing Firmware"
    command -v dmesg &>/dev/null || { say_err "dmesg not found"; return; }
    local found=0
    while IFS= read -r fw; do
        [[ -z "$fw" ]] && continue
        found=1
        say_flag "Missing firmware: $fw"
        add_finding "Firmware file '$fw' is missing" "Install your distro's firmware package, e.g.: sudo apt install linux-firmware" 1 warn ""
    done < <(dmesg 2>/dev/null | grep -oE "firmware: failed to load [^ ]+" | awk '{print $5}' | sort -u)
    [[ "$found" -eq 0 ]] && say_ok "No missing firmware found"
}

run_drivers() {
    big "DRIVER CHECK"
    drivers_pci; drivers_modules; drivers_firmware
}

# ============================================================
# MODULE 3: INTRUSION / BREACH SIGNS
# ============================================================

intrusion_failed_logins() {
    section "Failed Login Attempts"
    local raw="" src=""
    if command -v journalctl &>/dev/null && journalctl -q -n1 &>/dev/null; then
        raw=$(journalctl -u sshd --since "-7 days" 2>/dev/null | grep -i "Failed password" || true)
        src="journalctl"
    fi
    if [[ -z "$raw" && -r /var/log/auth.log ]]; then
        raw=$(grep -i "Failed password" /var/log/auth.log 2>/dev/null | tail -500); src="/var/log/auth.log"
    fi
    if [[ -z "$raw" && -r /var/log/secure ]]; then
        raw=$(grep -i "Failed password" /var/log/secure 2>/dev/null | tail -500); src="/var/log/secure"
    fi
    if [[ -z "$raw" ]]; then
        say_info "No readable auth log found — skipping"
        return
    fi
    say_info "Source: $src — $(wc -l <<<"$raw") failed attempt(s)"
    local flagged=0
    while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        local ip count
        ip=$(awk '{print $1}' <<<"$line"); count=$(awk '{print $2}' <<<"$line")
        if (( count >= 5 )); then
            flagged=1
            say_flag "IP $ip failed login $count times"
            add_finding "Repeated failed logins from $ip ($count attempts)" "Block it: sudo iptables -A INPUT -s $ip -j DROP   (or install fail2ban for automatic handling)" 1 warn "iptables -A INPUT -s $ip -j DROP"
        fi
    done < <(grep -oE 'from [0-9.]+' <<<"$raw" | awk '{print $2}' | sort | uniq -c | awk '{print $2, $1}')
    [[ "$flagged" -eq 0 ]] && say_ok "No single IP exceeded 5 failed attempts"
}

intrusion_ports() {
    section "Listening Ports"
    local cmd lines
    if command -v ss &>/dev/null; then cmd="ss"; lines=$(ss -tulnp 2>/dev/null | tail -n +2)
    elif command -v netstat &>/dev/null; then cmd="netstat"; lines=$(netstat -tulnp 2>/dev/null | tail -n +3)
    else say_err "Neither ss nor netstat found"; return; fi

    [[ -z "$lines" ]] && { say_info "No listening sockets found (or needs root for process names)"; return; }

    local unknown=0 seen=""
    while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        local addr port proc
        if [[ "$cmd" == "ss" ]]; then
            addr=$(awk '{print $5}' <<<"$line")
            proc=$(grep -oE 'users:\(\("[^"]+"' <<<"$line" | sed 's/users:((\"//;s/\"//')
        else
            addr=$(awk '{print $4}' <<<"$line")
            proc=$(awk '{print $NF}' <<<"$line")
        fi
        port=$(grep -oE '[0-9]+$' <<<"$addr")
        [[ -z "$port" ]] && continue
        # de-duplicate v4/v6 and repeated lines
        [[ "$seen" == *"|${port}|${proc}|"* ]] && continue
        seen+="|${port}|${proc}|"

        local benign=0
        for b in "${BENIGN_PROCS[@]}"; do [[ "$proc" == "$b" ]] && benign=1; done

        if is_known_port "$port" || [[ "$benign" -eq 1 ]]; then
            if [[ "$benign" -eq 1 ]]; then
                say_ok "Port $port open (${proc:-unknown}) — known app, OK"
            else
                say_ok "Port $port open (${proc:-unknown}) — common"
            fi
        else
            unknown=1
            if [[ -z "$proc" || "$proc" == "unknown" ]]; then
                say_err "Port $port open (unknown process) — SUSPICIOUS"
                add_finding "Suspicious listening port $port (no owning process found)" "Check what's using it: sudo lsof -i :$port ; if unwanted: sudo ufw deny $port" 1 crit ""
            else
                say_flag "Port $port open (${proc}) — uncommon, verify"
                if [[ "$proc" == "nc" ]]; then
                    add_finding "Uncommon listening port $port (${proc})" "Check what's using it: sudo lsof -i :$port ; if unwanted: sudo ufw deny $port" 1 warn "pkill -f 'nc -l'"
                else
                    add_finding "Uncommon listening port $port (${proc})" "Check what's using it: sudo lsof -i :$port ; if unwanted: sudo ufw deny $port" 1 warn ""
                fi
            fi
        fi
    done <<<"$lines"
    [[ "$unknown" -eq 0 ]] && say_ok "All listening ports are known or benign"
}

intrusion_outbound() {
    section "Active Outbound Connections"
    command -v ss &>/dev/null || { say_info "'ss' not found — skipping"; return; }
    local lines count=0
    lines=$(ss -tnp state established 2>/dev/null | tail -n +2)
    [[ -z "$lines" ]] && { say_ok "No established outbound connections"; return; }
    while IFS= read -r line; do [[ -n "$line" ]] && count=$((count+1)); done <<<"$lines"
    say_info "$count established connection(s) — run 'ss -tnp' to inspect manually"
}

intrusion_users() {
    section "Currently Logged-In Users"
    if command -v who &>/dev/null; then
        local w; w=$(who 2>/dev/null)
        if [[ -z "$w" ]]; then say_ok "No interactive sessions"; else
            while IFS= read -r l; do say_info "$l"; done <<<"$w"
        fi
    else
        say_err "'who' not found"
    fi
}

intrusion_processes() {
    section "Processes Executing From Suspicious Locations"
    command -v ps &>/dev/null || { say_err "'ps' not found"; return; }
    local found=0
    while read -r pid; do
        [[ -z "$pid" ]] && continue
        [[ -r "/proc/$pid/exe" ]] || continue
        local exe_path
        exe_path=$(readlink -f "/proc/$pid/exe" 2>/dev/null)
        if [[ "$exe_path" == /tmp/* || "$exe_path" == /dev/shm/* ]]; then
            found=1
            local cmd; cmd=$(ps -p "$pid" -o cmd= 2>/dev/null)
            say_flag "PID $pid executing from $exe_path — CMD: $cmd"
            add_finding "Process PID $pid executing from $exe_path" "Inspect: ps -p $pid -o pid,ppid,user,cmd ; parent: ps -o ppid= -p $pid ; if unrecognized: sudo kill -9 $pid" 1 warn "kill -9 $pid"
        fi
    done < <(ps -eo pid= 2>/dev/null)
    [[ "$found" -eq 0 ]] && say_ok "No process executables found in /tmp or /dev/shm"
}

intrusion_accounts() {
    section "User Accounts & Privileges"
    local root_clones
    root_clones=$(awk -F: '$3==0 && $1!="root" {print $1}' /etc/passwd 2>/dev/null)
    if [[ -n "$root_clones" ]]; then
        say_err "Extra UID-0 account(s): $root_clones"
        add_finding "Non-root account(s) with UID 0: $root_clones" "Inspect: grep ':0:' /etc/passwd ; remove/fix: sudo usermod -u <newuid> <user> (or delete: sudo userdel -r <user>)" 1 crit "for u in \$(awk -F: '\$3==0 && \$1!=\"root\"{print \$1}' /etc/passwd); do pkill -u \"\$u\" 2>/dev/null; sleep 0.3; userdel -r \"\$u\"; done"
    else
        say_ok "Only 'root' has UID 0"
    fi
    if [[ -r /etc/shadow ]]; then
        local empty locked
        empty=$(awk -F: '$2=="" {print $1}' /etc/shadow 2>/dev/null)
        if [[ -n "$empty" ]]; then
            say_err "Account(s) with empty password: $empty"
            add_finding "Account(s) with empty password: $empty" "Lock them: sudo passwd -l <user>" 1 crit "for u in $empty; do passwd -l \"\$u\"; done"
        else
            say_ok "No accounts with empty passwords"
        fi
        locked=$(awk -F: '$2 ~ /^!/ || $2=="*" || $2=="!!" {c++} END{print c+0}' /etc/shadow 2>/dev/null)
        say_info "$locked account(s) are locked/disabled (non-login)"
    else
        say_info "/etc/shadow not readable — skipping password checks (run as root for full coverage)"
    fi
    local shells
    shells=$(awk -F: '$7 ~ /(bash|sh|zsh|fish|dash)$/ {print $1}' /etc/passwd 2>/dev/null | tr '\n' ' ')
    say_info "Login-shell accounts: ${shells:-none}"
}

intrusion_last_logins() {
    section "Recent Logins"
    if command -v last &>/dev/null; then
        local count
        count=$(last 2>/dev/null | grep -vE "wtmp begins|^$" | wc -l)
        say_info "Total login records: $count"
        last 2>/dev/null | grep -vE "wtmp begins|^$" | head -5 | while IFS= read -r l; do say_info "$l"; done
    elif command -v lastlog &>/dev/null; then
        say_info "lastlog available — run 'lastlog' for full details"
    else
        say_info "'last'/'lastlog' not found — skipping"
    fi
}

run_intrusion() {
    big "INTRUSION / BREACH-SIGN CHECK"
    intrusion_failed_logins; intrusion_ports; intrusion_outbound; intrusion_users; intrusion_processes; intrusion_accounts; intrusion_last_logins
}

# ============================================================
# GUI helpers
# ============================================================

GUI_W=78
GUI_H=22

gui_gauge_run() {
    # gui_gauge_run "Title text" func1 func2 func3 ...
    # Shows a live progress gauge while each function runs IN THE CURRENT
    # SHELL (not a subshell), so FINDINGS/BUFFER updates are preserved.
    local title="$1"; shift
    local funcs=("$@")
    local n=${#funcs[@]}
    local fifo="$WORKDIR/gauge.$$"
    [[ "$n" -eq 0 ]] && return
    mkfifo "$fifo" 2>/dev/null || { for f in "${funcs[@]}"; do "$f"; done; return; }

    # Open the fifo for reading in whiptail first (reader), then open a
    # separate write-only descriptor for feeding it. Using one read-write
    # descriptor (3<>) keeps the write side open forever, so whiptail never
    # sees EOF and the gauge hangs.
    "$DIALOG" --title "threathunt" --gauge "$title" 8 "$GUI_W" 0 < "$fifo" &
    local gauge_pid=$!
    exec 3>"$fifo"

    local i=0
    for f in "${funcs[@]}"; do
        echo "XXX" >&3
        echo "$(( i * 100 / n ))" >&3
        echo "Running: $f" >&3
        echo "XXX" >&3
        "$f"
        i=$((i + 1))
    done
    echo "XXX" >&3
    echo "100" >&3
    echo "Done." >&3
    echo "XXX" >&3

    exec 3>&-
    wait "$gauge_pid" 2>/dev/null
}

gui_show_textbox() {
    local title="$1" text="$2"
    local f="$WORKDIR/results.txt"
    printf '%s\n' "$text" > "$f"
    "$DIALOG" --title "$title" --scrolltext --textbox "$f" "$GUI_H" "$GUI_W"
}

gui_show_summary_and_findings() {
    local title="$1"
    LAST_SCAN="$title at $(date '+%H:%M:%S') — OK: $OK_COUNT  Findings: ${#FINDINGS[@]}"
    local summary="OK checks: $OK_COUNT   |   Findings: ${#FINDINGS[@]}"$'\n\n'"$BUFFER"
    gui_show_textbox "$title - Results" "$summary"
    gui_findings_menu
}

gui_findings_menu() {
    while true; do
        if [[ "${#FINDINGS[@]}" -eq 0 ]]; then
            "$DIALOG" --title "threathunt" --msgbox "No flagged findings. Everything looked clean." 8 "$GUI_W"
            return
        fi
        local menu_args=()
        for i in "${!FINDINGS[@]}"; do
            local tag=""
            [[ "${FINDING_SUDO[$i]}" == "1" ]] && tag=" [sudo]"
            local label="${FINDINGS[$i]}$tag"
            # whiptail menu item text should be one line and not too long
            label="${label:0:$((GUI_W-10))}"
            menu_args+=("$((i+1))" "$label")
        done
        local choice
        choice=$("$DIALOG" --title "Findings (${#FINDINGS[@]})" --menu \
            "Select a finding to see fix options, or Cancel to go back." \
            "$GUI_H" "$GUI_W" 12 "${menu_args[@]}" "0" "Back to main menu" \
            3>&1 1>&2 2>&3) || return
        [[ "$choice" == "0" || -z "$choice" ]] && return
        gui_finding_action "$((choice - 1))"
    done
}

gui_finding_action() {
    local idx="$1"
    local desc="${FINDINGS[$idx]}"
    local fix="${FINDING_FIXES[$idx]}"
    local runcmd="${FINDING_RUNCMDS[$idx]:-}"

    local opts=()
    opts+=("1" "Show the fix command (safe — copy/paste yourself)")
    if [[ -n "$runcmd" ]]; then
        opts+=("2" "Run it now ($runcmd)")
    fi
    opts+=("0" "Back")

    local choice
    choice=$("$DIALOG" --title "Finding" --menu "$desc" "$GUI_H" "$GUI_W" 8 "${opts[@]}" \
        3>&1 1>&2 2>&3) || return

    case "$choice" in
        1)
            "$DIALOG" --title "Suggested fix" --msgbox "$fix" "$GUI_H" "$GUI_W"
            ;;
        2)
            if [[ -z "$runcmd" ]]; then return; fi
            if "$DIALOG" --title "Confirm" --yesno "About to run:\n\n$runcmd\n\nProceed?" "$GUI_H" "$GUI_W"; then
                clear
                echo "Running: $runcmd"
                echo
                if is_root; then
                    eval "$runcmd" && remove_finding "$idx" && echo -e "${GREEN}Fixed and removed from list.${NC}"
                elif command -v sudo &>/dev/null; then
                    eval "sudo $runcmd" && remove_finding "$idx" && echo -e "${GREEN}Fixed and removed from list.${NC}"
                else
                    echo "sudo not found — run this manually as root."
                fi
                echo
                read -rp "Press Enter to return to threathunt..." _
            fi
            ;;
        *) ;;
    esac
}

gui_run_module() {
    local title="$1"; shift
    reset_findings; OK_COUNT=0; BUFFER=""
    gui_gauge_run "Running $title checks..." "$@"
    gui_show_summary_and_findings "$title"
}

dashboard_stats() {
    local load1 cores mem_total mem_used mem_pct fullest up sessions
    load1=$(awk '{print $1}' /proc/loadavg 2>/dev/null || echo "?")
    cores=$(nproc 2>/dev/null || echo 1)
    if command -v free &>/dev/null; then
        mem_total=$(free -m | awk '/^Mem:/{print $2}')
        mem_used=$(free -m | awk '/^Mem:/{print $3}')
        [[ -n "$mem_total" && "$mem_total" -gt 0 ]] && mem_pct=$(( mem_used * 100 / mem_total )) || mem_pct="?"
    else
        mem_pct="?"; mem_used="?"; mem_total="?"
    fi
    fullest=$(df -hP 2>/dev/null | awk 'NR>1{print $5, $6}' | sort -rn | head -1)
    up=$(uptime -p 2>/dev/null || uptime 2>/dev/null)
    sessions=$(who 2>/dev/null | wc -l)
    printf "${CYAN}threathunt — Live Dashboard${NC}\n"
    printf "${BLUE}Date/time${NC} : %s   (%s)\n" "$(date '+%Y-%m-%d %H:%M:%S')" "$(is_root && echo root || echo 'not root')"
    printf '\n'
    printf "${BLUE}CPU load (1m)${NC} : %s across %s core(s)\n" "$load1" "$cores"
    printf "${BLUE}Memory used${NC}   : %s%%  (%sMB / %sMB)\n" "$mem_pct" "$mem_used" "$mem_total"
    printf "${BLUE}Fullest disk${NC}  : %s\n" "${fullest:-n/a}"
    printf "${BLUE}Logged-in${NC}     : %s session(s)\n" "$sessions"
    printf "${BLUE}Uptime${NC}        : %s\n" "$up"
    printf '\n'
    printf "${BLUE}Last scan${NC}     : %s\n" "${LAST_SCAN:-none yet}"
    printf '\n'
    printf "${GREEN}[M]${NC} Open menu    ${GREEN}[R]${NC} Run full scan now    ${RED}[Q]${NC} Quit\n"
    printf "${YELLOW}(screen refreshes automatically every ~2 seconds)${NC}\n"
}

gui_dashboard() {
    local key
    while true; do
        "$DIALOG" --title "threathunt" --infobox "$(dashboard_stats)" "$GUI_H" "$GUI_W" 2>/dev/null
        IFS= read -rs -t 2 -n 1 key 2>/dev/null || key=""
        case "$key" in
            m|M)
                gui_main_menu
                ;;
            r|R)
                reset_findings; OK_COUNT=0; BUFFER=""
                gui_gauge_run "Running full scan..." run_health run_drivers run_intrusion
                gui_show_summary_and_findings "Full Scan"
                ;;
            q|Q)
                clear; exit 0
                ;;
        esac
    done
}

gui_main_menu() {
    while true; do
        local root_tag=""
        is_root || root_tag=" (not root — sudo will prompt as needed)"
        local choice
        choice=$("$DIALOG" --title "threathunt$root_tag" --menu \
            "Combined health / driver / intrusion-sign checker.\nChoose what to run:" \
            "$GUI_H" "$GUI_W" 10 \
            1 "Run everything (health + drivers + intrusion)" \
            2 "Health check only" \
            3 "Driver check only" \
            4 "Intrusion / breach-sign check only" \
            5 "View last findings again" \
            6 "View log file" \
            7 "Install as 'threathunt' command" \
            0 "Exit" \
            3>&1 1>&2 2>&3)
        local rc=$?
        if [[ $rc -ne 0 || -z "$choice" || "$choice" == "0" ]]; then
            clear; exit 0
        fi
        case "$choice" in
            1) reset_findings; OK_COUNT=0; BUFFER=""
               gui_gauge_run "Running full scan..." run_health run_drivers run_intrusion
               gui_show_summary_and_findings "Full Scan" ;;
            2) gui_run_module "Health" run_health ;;
            3) gui_run_module "Drivers" run_drivers ;;
            4) gui_run_module "Intrusion" run_intrusion ;;
            5) gui_findings_menu ;;
            6) if [[ -s "$LOG_FILE" ]]; then
                   "$DIALOG" --title "Log: $LOG_FILE" --scrolltext --textbox "$LOG_FILE" "$GUI_H" "$GUI_W"
               else
                   "$DIALOG" --msgbox "Log file is empty: $LOG_FILE" 8 "$GUI_W"
               fi ;;
            7) gui_install_self ;;
        esac
    done
}

gui_install_self() {
    local target="/usr/local/bin/threathunt"
    local src; src="$(readlink -f "${BASH_SOURCE[0]}")"
    if "$DIALOG" --title "Install" --yesno "Install this script to $target ?\n(requires sudo)" 10 "$GUI_W"; then
        clear
        echo "Installing $src -> $target"
        if sudo cp "$src" "$target" && sudo chmod +x "$target"; then
            echo "Installed. Run it from anywhere with: threathunt"
        else
            echo "Install failed. You can run this script directly instead."
        fi
        read -rp "Press Enter to continue..." _
    fi
}

# ============================================================
# Plain-text fallback menu (no whiptail/dialog installed)
# ============================================================

plain_show_findings_and_act() {
    clear
    if [[ "${#FINDINGS[@]}" -eq 0 ]]; then
        echo
        echo -e "${GREEN}✔ All checks passed — no threats or issues detected.${NC}"
        echo -e "${GREEN}  System status: CLEAN${NC}"
        echo
        return
    fi
    echo
    echo -e "${BLUE}================ FINDINGS (${#FINDINGS[@]}) ================${NC}"
    local has_crit=0
    for i in "${!FINDINGS[@]}"; do
        local lvl="${FINDING_LEVELS[$i]:-warn}" color="$YELLOW"
        [[ "$lvl" == "info" ]] && color="$GREEN"
        [[ "$lvl" == "crit" ]] && { color="$RED"; has_crit=1; }
        echo
        echo -e "${color}$((i+1))) ${FINDINGS[$i]}${NC}"
        local tag=""
        [[ "${FINDING_SUDO[$i]}" == "1" ]] && tag=" ${RED}[needs sudo]${NC}"
        echo -e "   ${CYAN}Suggested fix:${NC}${tag} ${FINDING_FIXES[$i]}"
    done
    echo
    if [[ "$has_crit" -eq 1 ]]; then
        echo -e "${RED}!!! ALERT: critical findings detected — investigate immediately !!!${NC}"
    elif [[ "${#FINDINGS[@]}" -ge 5 ]]; then
        echo -e "${YELLOW}ALERT: ${#FINDINGS[@]} findings — review recommended${NC}"
    else
        echo -e "${GREEN}No critical findings.${NC}"
    fi
    echo
    read -rp "Enter finding number to act on (0 to skip): " pick
    [[ "$pick" == "0" || -z "$pick" ]] && return
    [[ "$pick" =~ ^[0-9]+$ ]] && (( pick >= 1 && pick <= ${#FINDINGS[@]} )) || { echo "Invalid choice."; return; }

    local idx=$((pick - 1))
    echo
    echo -e "${BLUE}Finding:${NC} ${FINDINGS[$idx]}"
    echo "Options:"
    echo "  1) Show the fix command (copy/paste yourself — always safe)"
    local runcmd="${FINDING_RUNCMDS[$idx]:-}"
    if [[ -n "$runcmd" ]]; then
        echo "  2) Run it now (executes: $runcmd)"
    fi
    echo "  3) Dismiss (remove from list without running)"
    echo "  0) Back"
    read -rp "Choose: " opt
    case "$opt" in
        1) echo; echo -e "${CYAN}${FINDING_FIXES[$idx]}${NC}" ;;
        2)
            if [[ -z "$runcmd" ]]; then
                echo "Invalid option."; return
            fi
            echo; echo "About to run:"
            echo -e "${CYAN}${runcmd}${NC}"
            read -rp "Confirm? [y/N]: " confirm
            if [[ "$confirm" =~ ^[Yy]$ ]]; then
                if is_root; then
                    eval "$runcmd" && remove_finding "$idx" && echo -e "${GREEN}✔ Fixed and removed from list.${NC}"
                elif command -v sudo &>/dev/null; then
                    eval "sudo $runcmd" && remove_finding "$idx" && echo -e "${GREEN}✔ Fixed and removed from list.${NC}"
                else
                    say_err "'sudo' not found and not root"
                fi
            else
                echo "Skipped."
            fi
            ;;
        3)
            remove_finding "$idx"
            echo -e "${GREEN}✔ Dismissed and removed from list.${NC}"
            ;;
        *) ;;
    esac
}

plain_print_summary() {
    echo
    echo -e "${BLUE}================ SUMMARY ================${NC}"
    echo "OK checks: $OK_COUNT"
    echo "Findings:  ${#FINDINGS[@]}"
    for i in "${!FINDINGS[@]}"; do
        echo "  $((i+1))) ${FINDINGS[$i]}"
        echo "     Fix: ${FINDING_FIXES[$i]}"
    done
    echo "Full log: $LOG_FILE"
}

plain_install_self() {
    local target="/usr/local/bin/threathunt"
    local src; src="$(readlink -f "${BASH_SOURCE[0]}")"
    echo "Installing $src -> $target (requires sudo)"
    if sudo cp "$src" "$target" && sudo chmod +x "$target"; then
        echo -e "${GREEN}Installed.${NC} Run it from anywhere with: threathunt"
    else
        echo -e "${RED}Install failed.${NC} You can also run this script directly, e.g. './threathunt.sh'"
    fi
}

plain_gauge_run() {
    # Terminal (non-GUI) progress bar. Runs functions in the current shell so
    # FINDINGS/BUFFER stay updated, mirroring gui_gauge_run.
    local title="$1"; shift
    local funcs=("$@")
    local n=${#funcs[@]}
    [[ "$n" -eq 0 ]] && return
    local width=30 i=0 f pos pacman bar cell
    for f in "${funcs[@]}"; do
        pos=$(( i * width / n ))
        # Pac-Man mouth animation: alternates open/closed
        if (( i % 2 == 0 )); then pacman="${YELLOW}C${NC}"; else pacman="${YELLOW}c${NC}"; fi
        bar=""
        for ((k=0; k<width; k++)); do
            if (( k < pos )); then
                bar+=" "            # eaten dots
            elif (( k == pos )); then
                bar+="$pacman"       # pacman head
            else
                bar+="${CYAN}.${NC}" # remaining dots
            fi
        done
        printf '\r[%s] %s%3d%%%s  Running: %s%-24s%s' "$bar" "$YELLOW" "$(( i * 100 / n ))" "$NC" "$GREEN" "$f" "$NC"
        "$f"
        i=$((i + 1))
    done
    bar=""
    for ((k=0; k<width; k++)); do bar+="${GREEN}#${NC}"; done
    printf '\r[%s] %s%3d%%%s  %sDone.%s%-24s\n' "$bar" "$GREEN" 100 "$NC" "$GREEN" "$NC" ""
}

plain_dashboard() {
    local key
    while true; do
        clear
        dashboard_stats
        IFS= read -rs -t 2 -n 1 key 2>/dev/null || key=""
        case "$key" in
            m|M) plain_main_menu ;;
            r|R)
                reset_findings; OK_COUNT=0; BUFFER=""
                plain_gauge_run "Full Scan" run_health run_drivers run_intrusion
                LAST_SCAN="Full Scan at $(date '+%H:%M:%S') — OK: $OK_COUNT  Findings: ${#FINDINGS[@]}"
                plain_show_findings_and_act
                read -rp $'\nPress Enter to return to dashboard...' _ ;;
            q|Q) echo "Exiting."; exit 0 ;;
        esac
    done
}

plain_main_menu() {
    while true; do
        clear
        echo
        echo -e "${BLUE}threathunt${NC}$( is_root && echo ' (root)' || echo ' (not root — sudo will prompt as needed)' )"
        echo "  1) Run everything (health + drivers + intrusion)"
        echo "  2) Health check only"
        echo "  3) Driver check only"
        echo "  4) Intrusion / breach-sign check only"
        echo "  5) View last findings again"
        echo "  6) View log file"
        echo "  7) Install as 'threathunt' command (/usr/local/bin)"
        echo "  0) Exit"
        echo
        read -rp "Choose an option: " choice
        echo
        case "$choice" in
            1) reset_findings; OK_COUNT=0; plain_gauge_run "Full Scan" run_health run_drivers run_intrusion; LAST_SCAN="Full Scan at $(date '+%H:%M:%S') — OK: $OK_COUNT  Findings: ${#FINDINGS[@]}"; plain_show_findings_and_act ;;
            2) reset_findings; OK_COUNT=0; plain_gauge_run "Health" run_health; LAST_SCAN="Health at $(date '+%H:%M:%S') — OK: $OK_COUNT  Findings: ${#FINDINGS[@]}"; plain_show_findings_and_act ;;
            3) reset_findings; OK_COUNT=0; plain_gauge_run "Drivers" run_drivers; LAST_SCAN="Drivers at $(date '+%H:%M:%S') — OK: $OK_COUNT  Findings: ${#FINDINGS[@]}"; plain_show_findings_and_act ;;
            4) reset_findings; OK_COUNT=0; plain_gauge_run "Intrusion" run_intrusion; LAST_SCAN="Intrusion at $(date '+%H:%M:%S') — OK: $OK_COUNT  Findings: ${#FINDINGS[@]}"; plain_show_findings_and_act ;;
            5) plain_show_findings_and_act ;;
            6) less "$LOG_FILE" 2>/dev/null || cat "$LOG_FILE" ;;
            7) plain_install_self ;;
            0) echo "Exiting."; exit 0 ;;
            *) echo "Invalid option." ;;
        esac
        echo -e "${GREEN}✔ Operation completed. Press Enter to return to menu...${NC}"
        read -rp "" _
    done
}

# ============================================================
# Entry point
# ============================================================

install_self_auto() {
    if use_gui; then gui_install_self; else plain_install_self; fi
}

main() {
    touch "$LOG_FILE" 2>/dev/null || { echo "Cannot write log file $LOG_FILE"; exit 1; }
    log "INFO" "===== threathunt run started (args: $* ) ====="

    # Pull out --no-gui if present, anywhere in args
    local args=() a
    for a in "$@"; do
        if [[ "$a" == "--no-gui" ]]; then FORCE_NO_GUI=1; else args+=("$a"); fi
    done
    set -- "${args[@]:-}"
    [[ "${1:-}" == "" ]] && set --

    case "${1:-}" in
        --install)
            install_self_auto; exit 0 ;;
        --all)
            reset_findings; OK_COUNT=0
            run_health; run_drivers; run_intrusion
            plain_print_summary
            exit 0 ;;
        health|drivers|intrusion)
            local mod="$1"
            reset_findings; OK_COUNT=0
            case "$mod" in
                health) run_health ;;
                drivers) run_drivers ;;
                intrusion) run_intrusion ;;
            esac
            if [[ "${2:-}" == "--all" ]]; then
                plain_print_summary
            elif use_gui; then
                gui_show_summary_and_findings "$mod"
            else
                plain_show_findings_and_act
            fi
            exit 0 ;;
        "")
            plain_dashboard
            ;;
        *)
            echo "Usage: threathunt [--all | --install | --no-gui | health|drivers|intrusion [--all]]"
            exit 1
            ;;
    esac
}

main "$@"
