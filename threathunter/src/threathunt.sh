#!/usr/bin/env bash
#
# threathunt - combined system health / driver / intrusion-sign checker
# with a terminal GUI (whiptail/dialog) front end.
#
# Modules:
#   health    - disk, memory, CPU, network reachability, services, uptime
#   drivers   - PCI/USB driver binding, kernel module load errors, missing firmware
#   intrusion - failed logins, listening ports, outbound connections, logged-in
#               users, processes executing from /tmp or /dev/shm, persistence
#   story     - ATTACK STORYLINE: correlates the findings above into
#               reconstructed incidents (timeline, patient zero, ATT&CK
#               kill chain), then COORDINATED EVICTION removes an incident
#               in dependency order: cut -> freeze -> preserve -> uproot ->
#               kill -> lock -> verify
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
#   threathunt story           scan, then tell the attack as a story
#   threathunt evict [--dry-run|--yes]   coordinated, dependency-ordered removal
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
    MAGENTA=$'\033[0;35m'; BOLD=$'\033[1m'; DIM=$'\033[2m'
else
    RED=''; GREEN=''; YELLOW=''; BLUE=''; CYAN=''; NC=''
    MAGENTA=''; BOLD=''; DIM=''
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
LAST_FINDING=""     # description of the most recent add_finding (events attach to it)
QUIET=0             # 1 = record results but print nothing (background re-scans)
INTRUSION_SCANNED=0 # 1 once run_intrusion has fed the storyline since the last reset
SELF="$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null || echo "$0")"

log() { echo "[$(date '+%Y-%m-%d %H:%M:%S')] [$1] ${*:2}" >> "$LOG_FILE"; }

# Every check calls these. They log to file AND append to BUFFER (plain text,
# no color codes, since the GUI textbox renders raw text). In plain-CLI
# fallback mode we also echo immediately with color (unless QUIET=1).
quiet_or_gui() { use_gui || [[ "$QUIET" -eq 1 ]]; }
say_ok() {
    BUFFER+="[OK]    $*"$'\n'; log "OK" "$*"; OK_COUNT=$((OK_COUNT+1))
    quiet_or_gui || echo -e "  ${GREEN}[OK]${NC}    $*"
}
say_flag() {
    BUFFER+="[FLAG]  $*"$'\n'; log "FLAG" "$*"
    quiet_or_gui || echo -e "  ${YELLOW}[FLAG]${NC}  $*"
}
say_err() {
    BUFFER+="[FAIL]  $*"$'\n'; log "ERROR" "$*"
    quiet_or_gui || echo -e "  ${RED}[FAIL]${NC}  $*"
}
say_info() {
    BUFFER+="[INFO]  $*"$'\n'; log "INFO" "$*"
    quiet_or_gui || echo -e "  ${CYAN}[INFO]${NC}  $*"
}
section() {
    BUFFER+=$'\n'"== $1 =="$'\n'
    quiet_or_gui || { echo; echo -e "${BLUE}== $1 ==${NC}"; }
}
big() {
    BUFFER+=$'\n'"########## $1 ##########"$'\n'
    quiet_or_gui || { echo; echo -e "${BLUE}########## $1 ##########${NC}"; }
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
    LAST_FINDING="$desc"
    for existing in "${FINDINGS[@]}"; do [[ "$existing" == "$desc" ]] && return; done
    FINDINGS+=("$desc"); FINDING_FIXES+=("$2"); FINDING_SUDO+=("${3:-0}"); FINDING_LEVELS+=("${4:-warn}"); FINDING_RUNCMDS+=("${5:-}")
}
reset_findings() {
    FINDINGS=(); FINDING_FIXES=(); FINDING_SUDO=(); FINDING_LEVELS=(); FINDING_RUNCMDS=()
    story_reset
}
finding_exists() {
    local f
    for f in "${FINDINGS[@]}"; do [[ "$f" == "$1" ]] && return 0; done
    return 1
}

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
    local all="" raw="" src=""
    local pat='Failed password|Accepted (password|publickey|keyboard-interactive)'
    if command -v journalctl &>/dev/null && journalctl -q -n1 &>/dev/null; then
        # _COMM=sshd matches both sshd.service (Arch/RHEL) and ssh.service (Debian);
        # short-iso keeps the year, which classic syslog lines don't carry
        all=$(journalctl -q --no-pager -o short-iso _COMM=sshd --since "-7 days" 2>/dev/null | grep -E "$pat" || true)
        src="journalctl"
    fi
    if [[ -z "$all" && -r /var/log/auth.log ]]; then
        all=$(grep -E "$pat" /var/log/auth.log 2>/dev/null | tail -1000); src="/var/log/auth.log"
    fi
    if [[ -z "$all" && -r /var/log/secure ]]; then
        all=$(grep -E "$pat" /var/log/secure 2>/dev/null | tail -1000); src="/var/log/secure"
    fi
    raw=$(grep -i "Failed password" <<<"$all" || true)
    if [[ -z "$raw" ]]; then
        if [[ -z "$all" ]]; then say_info "No readable auth log found — skipping"
        else say_ok "No failed SSH logins in $src"; fi
        return
    fi
    say_info "Source: $src — $(wc -l <<<"$raw") failed attempt(s)"
    local flagged=0
    while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        local ip count
        ip=$(awk '{print $1}' <<<"$line"); count=$(awk '{print $2}' <<<"$line")
        if (( count >= 5 )); then
            if ev_ip_blocked "$ip"; then
                say_info "IP $ip failed login $count times — already blocked at the firewall (contained)"
                continue
            fi
            flagged=1
            say_flag "IP $ip failed login $count times"
            add_finding "Repeated failed logins from $ip ($count attempts)" "Block it: sudo iptables -A INPUT -s $ip -j DROP   (or install fail2ban for automatic handling)" 1 warn "iptables -A INPUT -s $ip -j DROP"
            # --- storyline evidence: when did the guessing start and stop?
            local t1 t2 okline okuser okt
            t1=$(log_line_ms "$(grep -F "from $ip port" <<<"$raw" | head -1)")
            t2=$(log_line_ms "$(grep -F "from $ip port" <<<"$raw" | tail -1)")
            story_event "$t1" "Credential Access" "T1110.001 Password Guessing" \
                "$count failed SSH passwords from $ip in $(human_dur $(( (t2 - t1) / 1000 )))" \
                "guessed SSH passwords from $ip" "ip:$ip"
            story_action 1 "ev_block_ip $ip" "ev_ip_blocked $ip" "Block $ip at the firewall" "$ip is blocked"
            # --- did the guessing WORK? (an accepted login from the same IP afterwards)
            okline=$(grep -E "Accepted [a-z-]+ for [^ ]+ from $ip port" <<<"$all" | tail -1)
            if [[ -n "$okline" ]]; then
                okt=$(log_line_ms "$okline")
                okuser=$(grep -oE 'for [^ ]+ from' <<<"$okline" | awk '{print $2}')
                if (( okt >= t1 )); then
                    say_err "IP $ip got IN after $count failures — logged in as '$okuser'"
                    add_finding "Brute force from $ip SUCCEEDED — logged in as '$okuser'" "Block: sudo iptables -I INPUT -s $ip -j DROP ; change the password: sudo passwd $okuser ; sessions: who ; last -i | grep $ip" 1 crit "iptables -I INPUT -s $ip -j DROP"
                    story_event "$okt" "Initial Access" "T1078 Valid Accounts" \
                        "...and it worked: password accepted for '$okuser' from $ip" \
                        "got in as '$okuser'" "ip:$ip user:$okuser"
                    story_action 5 "ev_kill_sessions $ip" "" "End any live session from $ip"
                fi
            fi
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
        local addr port proc pid
        if [[ "$cmd" == "ss" ]]; then
            addr=$(awk '{print $5}' <<<"$line")
            proc=$(grep -oE 'users:\(\("[^"]+"' <<<"$line" | sed 's/users:((\"//;s/\"//')
            pid=$(grep -oE 'pid=[0-9]+' <<<"$line" | head -1 | cut -d= -f2)
        else
            addr=$(awk '{print $4}' <<<"$line")
            proc=$(awk '{print $NF}' <<<"$line")      # netstat prints "PID/name"
            pid=""; [[ "$proc" =~ ^([0-9]+)/(.+)$ ]] && { pid="${BASH_REMATCH[1]}"; proc="${BASH_REMATCH[2]}"; }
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
                story_event 0 "Command and Control" "T1571 Non-Standard Port" \
                    "Port $port is listening but no process admits to owning it" \
                    "hid a listener on port $port" "port:$port"
            else
                say_flag "Port $port open (${proc}) — uncommon, verify"
                if [[ "$proc" == "nc" ]]; then
                    add_finding "Uncommon listening port $port (${proc})" "Check what's using it: sudo lsof -i :$port ; if unwanted: sudo ufw deny $port" 1 warn "pkill -f 'nc -l'"
                else
                    add_finding "Uncommon listening port $port (${proc})" "Check what's using it: sudo lsof -i :$port ; if unwanted: sudo ufw deny $port" 1 warn ""
                fi
                story_port_event "$port" "$proc" "$pid"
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
    local found=0 self pid ppid
    self=$(self_lineage)          # never flag ThreatHunter, the shells that ran it, or its own subshells
    local -A ev_of=()             # flagged PID -> its storyline event (to spot watchdogs)
    while read -r pid ppid; do
        [[ -z "$pid" || "$self" == *" $pid "* || "$ppid" == "$$" ]] && continue
        [[ -r "/proc/$pid/exe" ]] || continue
        local exe_raw exe_path deleted="" cmd user t script
        exe_raw=$(readlink -f "/proc/$pid/exe" 2>/dev/null)
        exe_path="${exe_raw% (deleted)}"
        [[ "$exe_raw" == *" (deleted)" ]] && deleted=1
        # /memfd:* = a binary that never touched the disk (memfd_create + execve)
        if [[ "$exe_path" == /tmp/* || "$exe_path" == /dev/shm/* || "$exe_path" == /var/tmp/* || "$exe_path" == /dev/* || "$exe_path" == /home/*/.?*/* || "$exe_path" == /memfd:* ]]; then
            found=1
            cmd=$(ps -p "$pid" -o cmd= 2>/dev/null); user=$(ps -p "$pid" -o user= 2>/dev/null)
            say_flag "PID $pid executing from $exe_path${deleted:+ (file DELETED — running from memory only)} — CMD: $cmd"
            add_finding "Process PID $pid executing from $exe_path${deleted:+ (deleted from disk)}" "Inspect: ps -p $pid -o pid,ppid,user,cmd ; parent: ps -o ppid= -p $pid ; if unrecognized: sudo kill -9 $pid" 1 "${deleted:+crit}" "kill -9 $pid"
            t=$(proc_started_ms "$pid")
            story_event "$t" "Command and Control,Execution" "T1105 Ingress Tool Transfer" \
                "Implant $exe_path started as PID $pid (user ${user:-?})" \
                "launched a tool dropped in ${exe_path%/*}" \
                "pid:$pid $(proc_parent_entity "$pid") file:$exe_path user:${user:-?}"
            story_pid "$pid"; ev_of[$pid]=$EV_CUR
            if [[ -n "$deleted" && "$exe_path" == /memfd:* ]]; then
                story_event "$t" "Defense Evasion" "T1620 Reflective Code Loading" \
                    "Implant PID $pid runs from an anonymous memory file ($exe_path) — it never existed on disk" \
                    "ran code straight from memory, never touching the disk" "pid:$pid" 1
            elif [[ -n "$deleted" ]]; then
                story_event "$t" "Defense Evasion" "T1070.004 File Deletion" \
                    "Implant's file $exe_path was deleted while it runs — it now exists only in memory" \
                    "deleted that tool from disk so it lives only in memory" "pid:$pid file:$exe_path" 1
            fi
        elif is_interpreter "${exe_path##*/}" && script=$(proc_temp_script "$pid"); then
            # bash /tmp/x.sh, python3 /dev/shm/y.py ... : the interpreter lives in
            # /usr/bin, so the check above never sees the script it is running
            found=1
            cmd=$(ps -p "$pid" -o cmd= 2>/dev/null); user=$(ps -p "$pid" -o user= 2>/dev/null)
            say_flag "PID $pid running script $script via ${exe_path##*/} — CMD: $cmd"
            add_finding "Script $script running as PID $pid (${exe_path##*/})" "Inspect: cat $script ; children: ps -o pid,cmd --ppid $pid ; if unrecognized: sudo kill -9 $pid" 1 warn "kill -9 $pid"
            story_event "$(proc_started_ms "$pid")" "Execution" "$(interp_technique "${exe_path##*/}")" \
                "Script $script started under ${exe_path##*/} as PID $pid" \
                "ran a script from ${script%/*}" \
                "pid:$pid $(proc_parent_entity "$pid") file:$script user:${user:-?}"
            story_pid "$pid"; ev_of[$pid]=$EV_CUR
        fi
    done < <(ps -eo pid=,ppid= 2>/dev/null)
    # A flagged process whose parent is also flagged = a watchdog keeping it alive.
    # Kill the child alone and the parent respawns it (see story_watch_respawn).
    local p pp w
    for p in "${!ev_of[@]}"; do
        pp=$(awk '/^PPid:/{print $2}' "/proc/$p/status" 2>/dev/null)
        [[ -n "$pp" && -n "${ev_of[$pp]:-}" ]] || continue
        w=${ev_of[$pp]}
        EV_ENT[${ev_of[$p]}]+=" pid:$pp"
        if [[ "${EV_TEXT[$w]}" != *WATCHDOG* ]]; then
            say_flag "PID $pp is a WATCHDOG for PID $p — killing $p alone will just respawn it"
            EV_TEXT[$w]+=" — a WATCHDOG: parent of PID $p, respawns it if killed"
            EV_PHRASE[$w]="started a watchdog script that respawns its tools"
        fi
    done
    [[ "$found" -eq 0 ]] && say_ok "No process executables found in /tmp or /dev/shm"
}

intrusion_accounts() {
    section "User Accounts & Privileges"
    local root_clones active="" u t ap
    root_clones=$(awk -F: '$3==0 && $1!="root" {print $1}' /etc/passwd 2>/dev/null)
    for u in $root_clones; do
        if account_contained "$u"; then
            say_flag "UID-0 account '$u' exists but is disabled (contained)"
            add_finding "Disabled UID-0 account '$u' (contained — delete after investigation)" "Inspect, then remove: sudo userdel -rf $u" 1 warn "userdel -rf $u"
        else
            active+="$u "
        fi
    done
    active="${active% }"
    if [[ -n "$active" ]]; then
        say_err "Extra UID-0 account(s): $active"
        add_finding "Non-root account(s) with UID 0: $active" "Inspect: grep ':0:' /etc/passwd ; remove/fix: sudo usermod -u <newuid> <user> (or delete: sudo userdel -rf <user>)" 1 crit "for u in \$(awk -F: '\$3==0 && \$1!=\"root\"{print \$1}' /etc/passwd); do userdel -rf \"\$u\"; done"
        for u in $active; do
            read -r t ap < <(account_born "$u")
            story_event "$t" "Persistence,Privilege Escalation" "T1136.001 Create Account: Local Account" \
                "Account '$u' created with UID 0 — a second root" \
                "created a second root account '$u'" "user:$u" "$ap"
            story_action 6 "ev_lock_account $u" "account_contained $u" "Lock '$u' (password locked, account expired, shell -> nologin)" "'$u' is locked"
        done
    elif [[ -z "$root_clones" ]]; then
        say_ok "Only 'root' has UID 0"
    fi
    if [[ -r /etc/shadow ]]; then
        local empty locked
        empty=$(awk -F: '$2=="" {print $1}' /etc/shadow 2>/dev/null)
        if [[ -n "$empty" ]]; then
            say_err "Account(s) with empty password: $empty"
            add_finding "Account(s) with empty password: $empty" "Lock them: sudo passwd -l <user>" 1 crit "for u in $empty; do passwd -l \"\$u\"; done"
            for u in $empty; do
                read -r t ap < <(account_born "$u")
                story_event "$t" "Persistence" "T1098 Account Manipulation" \
                    "Account '$u' has an empty password — anyone can log in as it" \
                    "left account '$u' with no password" "user:$u" "$ap"
                story_action 6 "ev_lock_account $u" "account_contained $u" "Lock '$u' (password locked, account expired, shell -> nologin)" "'$u' is locked"
            done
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

intrusion_path_check() {
    section "PATH & Suspicious Directories"
    local suspicious=0
    # Check for '.' or empty entries in PATH
    IFS=':' read -ra path_dirs <<< "${PATH:-}"
    for d in "${path_dirs[@]}"; do
        if [[ -z "$d" || "$d" == "." ]]; then
            suspicious=1
            say_err "PATH contains empty or '.' entry — hijack risk"
            add_finding "PATH contains empty or '.' entry" "Fix PATH in ~/.bashrc / /etc/profile; remove '.' and empty entries" 0 warn
        elif [[ -d "$d" && -w "$d" && "$d" != /usr/* && "$d" != /bin && "$d" != /sbin ]]; then
            # writable non-system dir in PATH
            if [[ "$d" == /home/* || "$d" == /tmp/* || "$d" == /opt/* ]]; then
                suspicious=1
                say_flag "PATH includes writable dir: $d"
                add_finding "Writable directory in PATH: $d" "Review: echo \$PATH ; remove untrusted entries" 0 warn
            fi
        fi
    done
    # Hidden directories under home
    local hidden
    hidden=$(find /home -maxdepth 3 -type d -name '.*' 2>/dev/null | head -5)
    if [[ -n "$hidden" ]]; then
        say_info "Hidden dirs under /home: $(echo $hidden | tr '\n' ' ')"
    fi
    [[ "$suspicious" -eq 0 ]] && say_ok "PATH looks clean"
}

intrusion_persistence() {
    section "Persistence (cron jobs, SSH keys)"
    local found=0 f line user p ents
    # cron lines that run things from world-writable/hidden places, pipe
    # downloads into a shell, decode payloads, or open raw sockets
    local cron_re='(/tmp/|/dev/shm/|/var/tmp/|/\.[A-Za-z0-9_]|(curl|wget)[^|]*\|[[:space:]]*(ba|da|z)?sh|base64[[:space:]]+(-d|--decode)|/dev/tcp/|(^|[[:space:]])(nc|ncat|socat)[[:space:]])'
    for f in /etc/crontab /etc/cron.d/* /var/spool/cron/crontabs/* /var/spool/cron/*; do
        [[ -f "$f" && -r "$f" ]] || continue
        while IFS= read -r line; do
            [[ "$line" =~ ^[[:space:]]*(#|$) || "$line" =~ ^[[:space:]]*[A-Za-z_][A-Za-z0-9_]*= ]] && continue
            [[ "$line" =~ $cron_re ]] || continue
            found=1
            if [[ "$f" == /etc/* ]]; then           # system crontab: 6th field is the user
                if [[ "$line" =~ ^[[:space:]]*@ ]]; then user=$(awk '{print $2}' <<<"$line"); else user=$(awk '{print $6}' <<<"$line"); fi
            else user="${f##*/}"; fi                # per-user crontab: file name is the user
            local lvl=warn
            [[ "$line" =~ (/tmp/|/dev/shm/|/var/tmp/|\|[[:space:]]*(ba|da|z)?sh|base64|/dev/tcp/|(^|[[:space:]])(nc|ncat|socat)[[:space:]]) ]] && lvl=crit
            if [[ "$lvl" == crit ]]; then say_err "Suspicious cron job in $f (runs as ${user:-?}): $line"
            else say_flag "Cron job runs from a hidden path in $f (runs as ${user:-?}): $line"; fi
            add_finding "Suspicious cron job in $f: $line" "Inspect: cat $f ; then delete that line (per-user crontabs: sudo crontab -u ${user:-<user>} -e)" 1 "$lvl" ""
            ents="file:$f user:${user:-?}"; local target=""
            while IFS= read -r p; do
                susp_path "$p" && { ents+=" file:$p"; target="${target:-$p}"; }
            done < <(grep -oE '/[^[:space:];|&<>"'"'"']+' <<<"$line")
            # ctime, not mtime: `touch -d` can fake mtime but bumps ctime to "now"
            story_event "$(file_changed_ms "$f")" "Persistence,Execution" "T1053.003 Scheduled Task/Job: Cron" \
                "Cron job planted in $f, runs as ${user:-?}: $line" \
                "scheduled a cron job that runs ${target:-a suspicious command} as ${user:-?}" "$ents"
            local act vfy
            printf -v act 'ev_remove_line %q %q' "$f" "$line"
            printf -v vfy 'ev_line_gone %q %q' "$f" "$line"
            story_action 4 "$act" "$vfy" "Remove the cron line from $f (original kept in the case file)" "cron line gone from $f"
            # Timestomping: content "older" than the inode itself = backdated with touch.
            local b m
            b=$(stat -c %W -- "$f" 2>/dev/null); m=$(stat -c %Y -- "$f" 2>/dev/null)
            if [[ "$b" =~ ^[0-9]+$ && "$m" =~ ^[0-9]+$ ]] && (( b > 0 && m < b - 60 )); then
                say_err "$f is TIMESTOMPED: claims $(date -d "@$m" '+%F') but its inode was born $(date -d "@$b" '+%F %T')"
                add_finding "Forged timestamp on $f — claims $(date -d "@$m" '+%F') but was created $(date -d "@$b" '+%F %T')" "It was backdated (touch -d) to blend in; treat its contents as hostile: cat $f" 1 crit ""
                story_event "$(file_changed_ms "$f")" "Defense Evasion" "T1070.006 Timestomp" \
                    "$f backdated to $(date -d "@$m" '+%F') to blend in — its inode birth time ($(date -d "@$b" '+%F %T')) can't be forged" \
                    "backdated the cron file to $(date -d "@$m" '+%F') so it would blend in" "file:$f"
            fi
        done < "$f"
    done
    # SSH keys added recently = a way back in that survives password changes
    local home now c n last; now=$(date +%s)
    local -A seen_home=()
    while IFS=: read -r user _ _ _ _ home _; do
        [[ -n "$home" && "$home" != "/" && -z "${seen_home[$home]:-}" ]] || continue
        seen_home[$home]=1
        for f in "$home/.ssh/authorized_keys" "$home/.ssh/authorized_keys2"; do
            [[ -f "$f" && -r "$f" ]] || continue
            c=$(stat -c %Z -- "$f" 2>/dev/null || echo 0)
            (( now - c <= 7 * 86400 )) || continue
            found=1
            n=$(grep -cvE '^[[:space:]]*(#|$)' "$f")
            last=$(awk '!/^[[:space:]]*(#|$)/{print $NF}' "$f" | tail -1)
            say_flag "SSH authorized_keys for '$user' changed $(human_dur $((now - c))) ago ($n key(s), newest: '$last')"
            add_finding "SSH authorized_keys for '$user' changed recently ($n keys, newest: '$last')" "Review: cat $f ; delete any key you don't recognize" 1 warn ""
            story_event "$(file_changed_ms "$f")" "Persistence" "T1098.004 SSH Authorized Keys" \
                "SSH key '$last' added to $f" "added an SSH key for '$user'" "user:$user file:$f"
            local act; printf -v act 'ev_quarantine_file %q' "$f"
            story_action 4 "$act" "[[ ! -e $(printf %q "$f") ]]" "Quarantine $f (disables its keys; restorable from the case file)" "$f quarantined"
        done
    done < /etc/passwd
    [[ "$found" -eq 0 ]] && say_ok "No suspicious cron jobs or recently changed SSH keys"
}

run_intrusion() {
    big "INTRUSION / BREACH-SIGN CHECK"
    intrusion_failed_logins; intrusion_ports; intrusion_outbound; intrusion_users; intrusion_processes; intrusion_accounts; intrusion_persistence; intrusion_last_logins; intrusion_path_check
    INTRUSION_SCANNED=1
}

# ============================================================
# ATTACK STORYLINE + COORDINATED EVICTION
# ============================================================
# Scanners hand you a flat list of problems. Attacks are stories: someone got
# in, dug in, and set things up to come back. This engine rebuilds the story
# from the findings above, then takes the attacker out in one coordinated move.
#
#  1. EVIDENCE   Every intrusion check that raises a finding also records an
#                event: WHEN it happened (recovered after the fact from clocks
#                an attacker can't easily forge: inode birth/change time,
#                process start ticks in /proc/PID/stat, auth-log lines), WHAT
#                it is (MITRE ATT&CK tactic + technique), WHICH entities it
#                touches (ip:, user:, pid:, port:, file:) and HOW TO UNDO IT.
#  2. CORRELATE  Union-find joins events that share an entity, then
#                single-linkage clustering joins events less than
#                STORY_WINDOW seconds apart. Every link that merged two groups
#                is kept, so the report can say WHY things belong together.
#  3. NARRATE    Each incident is told in time order: patient zero, ATT&CK
#                kill-chain coverage, how far the attacker got, plain English.
#  4. EVICT      Undo actions run in dependency order:
#                CUT -> FREEZE -> PRESERVE -> UPROOT -> KILL -> LOCK -> VERIFY.
#                Killing a process before removing what respawns it is
#                whack-a-mole; this order makes eviction one-shot.

STORY_WINDOW="${THREATHUNT_STORY_WINDOW:-600}"   # seconds: closer events may be one burst
STORY_MIN_SCORE=40      # below this a group is "loosely related", not an incident
BOOT_GRACE=300          # seconds after boot when everything starts at once: timing proves nothing
RESPAWN_WATCH=5         # seconds to wait for a killed thing to come back
CLK_TCK=$(getconf CLK_TCK 2>/dev/null || echo 100)
BOOT_EPOCH=$(awk '/^btime/{print $2}' /proc/stat 2>/dev/null || echo 0)
ATTACK_TACTICS=("Initial Access" "Execution" "Persistence" "Privilege Escalation" "Defense Evasion" "Credential Access" "Discovery" "Lateral Movement" "Collection" "Command and Control" "Exfiltration" "Impact")
ATTACK_SHORT=(INI EXE PER PRV EVA CRD DIS LAT COL C2 EXF IMP)
PHASE_NAME=("" CUT FREEZE PRESERVE UPROOT KILL LOCK VERIFY)
PHASE_WHY=(""
    "block the attacker's origin first, so they can't watch the response and race it"
    "SIGSTOP can't be caught or ignored: watchdogs can't respawn, implants can't react"
    "grab evidence while it exists: a deleted binary lives only as long as its process"
    "remove what restarts things. Killing before this step = whack-a-mole"
    "now kill the frozen processes; nothing is left to bring them back"
    "lock accounts last: locking never ends sessions that are already running"
    "wait, then re-check every indicator; anything back = a missed persistence path")
CASE_DIR=""

story_reset() {
    EV_TIME=(); EV_APPROX=(); EV_TACTIC=(); EV_TECH=(); EV_TEXT=(); EV_PHRASE=()
    EV_ENT=(); EV_PIDS=(); EV_ACT=(); EV_FIND=()
    EV_CUR=-1; LAST_FINDING=""; INTRUSION_SCANNED=0
}
story_reset

# story_event time_ms "Tactic[,Tactic]" "Txxxx Name" "timeline text" "plain-words phrase" "entities" [approx]
# Attaches to the finding that was just added (LAST_FINDING).
story_event() {
    local i
    for i in "${!EV_TEXT[@]}"; do [[ "${EV_TEXT[$i]}" == "$4" ]] && { EV_CUR=-1; return; }; done
    EV_TIME+=("${1:-0}"); EV_TACTIC+=("$2"); EV_TECH+=("$3"); EV_TEXT+=("$4"); EV_PHRASE+=("$5")
    EV_ENT+=("$6"); EV_APPROX+=("${7:-0}"); EV_PIDS+=(""); EV_ACT+=(""); EV_FIND+=("$LAST_FINDING")
    EV_CUR=$(( ${#EV_TEXT[@]} - 1 ))
}
# story_pid PID — a process that eviction must freeze, preserve and kill
story_pid() { (( EV_CUR >= 0 )) && EV_PIDS[EV_CUR]+="$1 "; return 0; }
# story_action phase "command" "verify-command" "description" ["verified description"]
story_action() {
    (( EV_CUR >= 0 )) && EV_ACT[EV_CUR]+="$1"$'\x1f'"$2"$'\x1f'"$3"$'\x1f'"$4"$'\x1f'"${5:-$4}"$'\n'
    return 0
}

story_port_event() {   # port proc pid
    local port="$1" proc="$2" pid="$3" t=0 exe ents="port:$1"
    if [[ -n "$pid" && -d "/proc/$pid" ]]; then
        t=$(proc_started_ms "$pid")
        exe=$(readlink -f "/proc/$pid/exe" 2>/dev/null); exe="${exe% (deleted)}"
        ents+=" pid:$pid $(proc_parent_entity "$pid")"
        [[ -n "$exe" ]] && susp_path "$exe" && ents+=" file:$exe"
    fi
    story_event "$t" "Command and Control" "T1571 Non-Standard Port" \
        "$proc (PID ${pid:-?}) listening on uncommon port $port" \
        "opened a listener on port $port" "$ents"
    [[ -n "$pid" ]] && story_pid "$pid"
    story_action 7 "" "ev_port_free $port" "" "port $port is closed"
}

# ---------- forensic clocks (all return epoch milliseconds, 0 = unknown) ----------

t_to_ms() {
    local t="${1:-0}" s f
    [[ "$t" == *.* ]] || t="$t.0"
    s="${t%%.*}"; f="${t#*.}000"; f="${f:0:3}"
    [[ "$s" =~ ^[0-9]+$ && "$f" =~ ^[0-9]+$ ]] || { echo 0; return; }
    echo $(( s * 1000 + 10#$f ))
}
# When did this file come into existence? Birth time (statx) can't be set from
# userland, and neither can ctime (touch -d itself bumps it) — so unlike mtime
# these survive an attacker "timestomping" files to look old.
file_born_ms() {
    local t; t=$(stat -c '%.3W' -- "$1" 2>/dev/null)
    [[ "$t" =~ ^[1-9][0-9]*(\.[0-9]+)?$ ]] || t=$(stat -c '%.3Z' -- "$1" 2>/dev/null)
    t_to_ms "$t"
}
# When was this file last changed (content or metadata)? ctime: unforgeable.
file_changed_ms() { t_to_ms "$(stat -c '%.3Z' -- "$1" 2>/dev/null)"; }
# When did a process start? Field 22 of /proc/PID/stat, in clock ticks since boot.
proc_started_ms() {
    local st fields
    { st=$(< "/proc/$1/stat"); } 2>/dev/null || { echo 0; return; }
    st="${st##*) }"; read -ra fields <<<"$st"
    [[ "${fields[19]:-}" =~ ^[0-9]+$ ]] || { echo 0; return; }
    echo $(( BOOT_EPOCH * 1000 + fields[19] * 1000 / CLK_TCK ))
}
# Timestamp at the start of a syslog/journal line.
log_line_ms() {
    local l="$1" ts e a b c
    [[ -z "$l" ]] && { echo 0; return; }
    if [[ "$l" =~ ^([0-9]{4}-[0-9]{2}-[0-9]{2}[T\ ][0-9:.]+([+-][0-9]{2}:?[0-9]{2}|Z)?) ]]; then
        ts="${BASH_REMATCH[1]}"
    else
        read -r a b c _ <<<"$l"; ts="$a $b $c"
    fi
    e=$(date -d "$ts" +%s 2>/dev/null) || { echo 0; return; }
    # classic syslog lines carry no year: a date in the future means last year
    (( e > $(date +%s) + 86400 )) && e=$(date -d "$ts $(( $(date +%Y) - 1 ))" +%s 2>/dev/null || echo "$e")
    echo $(( e * 1000 ))
}
now_ms() { t_to_ms "$(date +%s.%N)"; }
# account_born user -> "epoch_ms approx": its home directory's birth time if
# the home really belongs to it, else the day of its last password change.
account_born() {
    local home uid lastchg
    home=$(awk -F: -v u="$1" '$1==u{print $6; exit}' /etc/passwd 2>/dev/null)
    uid=$(awk -F: -v u="$1" '$1==u{print $3; exit}' /etc/passwd 2>/dev/null)
    if [[ -n "$home" && "$home" != "/" && -d "$home" && "$(stat -c %u -- "$home" 2>/dev/null)" == "$uid" && "$home" != /root ]]; then
        echo "$(file_born_ms "$home") 0"; return
    fi
    lastchg=$(awk -F: -v u="$1" '$1==u{print $3; exit}' /etc/shadow 2>/dev/null)
    [[ "$lastchg" =~ ^[0-9]+$ ]] && { echo "$(( lastchg * 86400 * 1000 )) 1"; return; }
    echo "0 0"
}
human_dur() {
    local s="${1:-0}"; (( s < 0 )) && s=0
    if   (( s < 60 ));    then echo "${s}s"
    elif (( s < 3600 ));  then echo "$((s / 60))m$((s % 60))s"
    elif (( s < 86400 )); then echo "$((s / 3600))h$((s % 3600 / 60))m"
    else echo "$((s / 86400))d$((s % 86400 / 3600))h"; fi
}

# ---------- entity helpers ----------

temp_path() { [[ "$1" == /tmp/* || "$1" == /dev/shm/* || "$1" == /var/tmp/* ]]; }
susp_path() { temp_path "$1" || [[ "$1" == */.[!.]* ]]; }
is_interpreter() { [[ "$1" =~ ^(sh|bash|dash|zsh|ksh|mksh|ash|busybox|python[0-9.]*|perl[0-9.]*|ruby[0-9.]*|php[0-9.]*|lua[0-9.]*|node)$ ]]; }
interp_technique() {
    case "$1" in
        python*) echo "T1059.006 Python" ;;
        *sh|busybox) echo "T1059.004 Unix Shell" ;;
        *) echo "T1059 Command and Scripting Interpreter" ;;
    esac
}
# First /tmp, /dev/shm or /var/tmp path among a process's arguments (fails if none).
proc_temp_script() {
    local a args=() re='(^|[[:space:];&|])((/tmp|/dev/shm|/var/tmp)/[^[:space:];&|]+)'
    { mapfile -d '' -t args < "/proc/$1/cmdline"; } 2>/dev/null || return 1
    for a in "${args[@]:1}"; do
        [[ "$a" =~ $re ]] && { echo "${BASH_REMATCH[2]}"; return 0; }
    done
    return 1
}
# Parent PID as a linking entity — unless the parent is a supervisor that
# spawns unrelated things (init, cron, sshd...), which would link everything.
proc_parent_entity() {
    local pp comm
    pp=$(awk '/^PPid:/{print $2}' "/proc/$1/status" 2>/dev/null)
    [[ "$pp" =~ ^[0-9]+$ ]] && (( pp > 1 )) || return 0
    { comm=$(< "/proc/$pp/comm"); } 2>/dev/null || return 0
    case "$comm" in
        systemd|init|containerd-shim*|dockerd|cron|crond|atd|sshd|sudo|su|login|tmux*|screen) return 0 ;;
    esac
    echo "pid:$pp"
}
# PIDs of this script and every ancestor (so we never flag or kill ourselves).
self_lineage() {
    local p=$$ out=" "
    while [[ "$p" =~ ^[0-9]+$ ]] && (( p > 1 )); do
        out+="$p "
        p=$(awk '/^PPid:/{print $2}' "/proc/$p/status" 2>/dev/null)
    done
    echo "$out"
}
# Contained = the account is expired or has no usable shell. A locked
# password alone is NOT containment: useradd leaves new accounts with a "!"
# password, yet SSH keys and `su` from root still get in.
account_contained() {
    local sh
    sh=$(awk -F: -v u="$1" '$1==u{print $7; exit}' /etc/passwd 2>/dev/null)
    [[ "$sh" == */nologin || "$sh" == */false ]] && return 0
    awk -F: -v u="$1" -v today="$(( $(date +%s) / 86400 ))" '
        $1==u && $8 != "" && $8 <= today { ok=1 }
        END { exit !ok }' /etc/shadow 2>/dev/null
}

# ---------- eviction primitives (run as root by story_run_plan) ----------

ev_block_ip() {
    if command -v iptables &>/dev/null; then
        iptables -C INPUT -s "$1" -j DROP 2>/dev/null || iptables -I INPUT -s "$1" -j DROP
    elif command -v nft &>/dev/null; then
        nft add table inet threathunt 2>/dev/null
        nft add chain inet threathunt input '{ type filter hook input priority -10; }' 2>/dev/null
        nft add rule inet threathunt input ip saddr "$1" drop
    else
        echo "no iptables/nft available"; return 1
    fi
}
ev_ip_blocked() {
    iptables -C INPUT -s "$1" -j DROP 2>/dev/null && return 0
    nft list table inet threathunt 2>/dev/null | grep -qwF "$1"
}
ev_kill_sessions() {   # end live TCP sessions coming from an IP
    local pids
    pids=$(ss -tnp state established dst "$1" 2>/dev/null | grep -oE 'pid=[0-9]+' | cut -d= -f2 | sort -u)
    [[ -z "$pids" ]] && { echo "no live sessions from $1"; return 0; }
    kill -KILL $pids && echo "ended session process(es): $pids"
}
ev_signal() {          # ev_signal STOP|KILL pid...  (one sweep, all at once)
    local sig="$1" ok=0 p; shift
    for p in "$@"; do kill -s "$sig" "$p" 2>/dev/null && ok=$((ok + 1)); done
    echo "$ok of $# process(es) got SIG$sig"
    (( ok > 0 || $# == 0 ))
}
ev_pid_gone() {
    local st
    { st=$(< "/proc/$1/stat"); } 2>/dev/null || return 0
    st="${st##*) }"
    [[ "${st:0:1}" == Z || "${st:0:1}" == X ]]     # zombies are dead, just unreaped
}
ev_preserve_pid() {    # volatile evidence — works even if the binary was deleted
    local pid="$1" d exe sum
    [[ -d "/proc/$pid" ]] || { echo "PID $pid already gone"; return 1; }
    d="${CASE_DIR:-$(case_root)/adhoc}/pid-$pid"; mkdir -p "$d"
    exe=$(readlink "/proc/$pid/exe" 2>/dev/null)
    echo "$exe" > "$d/exe-path.txt"
    cp "/proc/$pid/exe" "$d/exe.bin" 2>/dev/null && chmod 400 "$d/exe.bin"   # 400: kept, never runnable
    tr '\0' ' ' < "/proc/$pid/cmdline" > "$d/cmdline.txt" 2>/dev/null
    tr '\0' '\n' < "/proc/$pid/environ" > "$d/environ.txt" 2>/dev/null
    cat "/proc/$pid/status" > "$d/status.txt" 2>/dev/null
    cat "/proc/$pid/maps"   > "$d/maps.txt" 2>/dev/null
    ls -l "/proc/$pid/fd"   > "$d/open-files.txt" 2>&1
    [[ -s "$d/exe.bin" ]] || { echo "could not copy the binary (kernel thread?)"; return 1; }
    sum=$(sha256sum "$d/exe.bin" | awk '{print $1}')
    if [[ "$exe" == *" (deleted)" ]]; then
        echo "recovered DELETED binary from memory — sha256 ${sum:0:16}…"
    else
        echo "binary + process state saved — sha256 ${sum:0:16}…"
    fi
}
ev_quarantine_file() { # move (not delete) into the case file, defanged
    local f="$1" q dst
    [[ -e "$f" ]] || { echo "already gone"; return 0; }
    q="${CASE_DIR:-$(case_root)/adhoc}/quarantine"; mkdir -p "$q"
    dst="$q/$(tr '/' '_' <<<"$f")"
    mv -f -- "$f" "$dst" && chmod 000 "$dst" && echo "moved to the case file (restore: sudo mv '$dst' '$f')"
}
ev_remove_line() {     # delete one exact line from a file, keeping the original
    local f="$1" line="$2" q tmp
    [[ -f "$f" ]] || { echo "file already gone"; return 0; }
    q="${CASE_DIR:-$(case_root)/adhoc}/quarantine"; mkdir -p "$q"
    cp -p -- "$f" "$q/$(tr '/' '_' <<<"$f").orig"
    tmp=$(mktemp) || return 1
    grep -vxF -- "$line" "$f" > "$tmp"; cat "$tmp" > "$f"; rm -f "$tmp"
    if ! grep -qvE '^[[:space:]]*(#|$)' "$f"; then rm -f -- "$f"; echo "line removed; file now empty, removed"
    else echo "line removed"; fi
}
ev_line_gone() { [[ ! -f "$1" ]] || ! grep -qxF -- "$2" "$1"; }
ev_lock_account() {
    local nl; nl=$(command -v nologin || echo /usr/sbin/nologin)
    usermod -L -e 1 -s "$nl" "$1" && echo "password locked, account expired, shell -> $nl"
}
ev_port_free() {
    if command -v ss &>/dev/null; then ! ss -ltnu 2>/dev/null | awk 'NR>1{print $5}' | grep -qE "[:.]$1\$"
    elif command -v netstat &>/dev/null; then ! netstat -ltnu 2>/dev/null | awk '{print $4}' | grep -qE "[:.]$1\$"
    else return 0; fi
}
# PID of a live process that RUNS a path: its binary is that file, or it is an
# interpreter running it as a script. (Merely mentioning the path doesn't count:
# `pgrep -f /tmp/x` or `cp ... /tmp/x` are not "running" it.)
ev_find_runner() {
    local p="$1" d pid exe a args=() tok
    tok="(^|[[:space:];&|])${p//./\\.}([[:space:];&|]|\$)"
    for d in /proc/[0-9]*; do
        pid="${d#/proc/}"
        [[ "$pid" == "$$" || "$pid" == "$BASHPID" ]] && continue
        { mapfile -d '' -t args < "$d/cmdline"; } 2>/dev/null || continue
        (( ${#args[@]} )) || continue
        exe=$(readlink "$d/exe" 2>/dev/null); exe="${exe% (deleted)}"
        if [[ "$exe" == "$p" || "${args[0]}" == "$p" ]]; then echo "$pid"; return 0; fi
        is_interpreter "${exe##*/}" || continue
        for a in "${args[@]:1}"; do
            [[ "$a" =~ $tok ]] && { echo "$pid"; return 0; }
        done
    done
    return 1
}
ev_not_running() { ! ev_find_runner "$1" >/dev/null; }
case_root() {
    if [[ -n "${THREATHUNT_CASES:-}" ]]; then echo "$THREATHUNT_CASES"
    elif is_root; then echo /var/lib/threathunt/cases
    else echo "$HOME/.threathunt/cases"; fi
}

# ---------- correlation ----------

story_weak_entity() {   # too common to mean "same attack"
    [[ "$1" == "user:root" || "$1" == "user:?" || "$1" == "user:" || "$1" == "pid:1" || "$1" == *: ]]
}
uf_find() { UF_R="$1"; while [[ "${UF[$UF_R]}" != "$UF_R" ]]; do UF_R="${UF[$UF_R]}"; done; }
story_union() {        # a b reason — merge two groups, remember why
    local ra rb
    uf_find "$1"; ra=$UF_R
    uf_find "$2"; rb=$UF_R
    [[ "$ra" == "$rb" ]] && return
    UF[$rb]=$ra
    ST_EDGES+=("$1 $2 $3")
}
story_sort_by_time() {
    local i t
    for i in "$@"; do t=${EV_TIME[$i]}; (( t > 0 )) || t=9999999999999; echo "$t $i"; done \
        | sort -n -k1,1 -k2,2 | awk '{printf "%s ", $2}'
}
# Fills ST_INC (incidents: time-ordered event lists, biggest first),
# ST_ISOLATED (lone events) and ST_EDGES (why each merge happened).
story_build() {
    local i e t r prev_t="" prev_i=""
    ST_EVENTS=(); ST_EDGES=(); ST_INC=(); ST_ISOLATED=()
    for i in "${!EV_TEXT[@]}"; do finding_exists "${EV_FIND[$i]}" && ST_EVENTS+=("$i"); done
    declare -gA UF=()
    for i in "${ST_EVENTS[@]}"; do UF[$i]=$i; done
    # 1) shared entities: same PID, port, file, IP or (non-root) user
    local -A owner=()
    for i in "${ST_EVENTS[@]}"; do
        for e in ${EV_ENT[$i]}; do
            story_weak_entity "$e" && continue
            if [[ -n "${owner[$e]:-}" ]]; then story_union "${owner[$e]}" "$i" "$e"
            else owner[$e]=$i; fi
        done
    done
    # 2) single-linkage clustering in time: neighbours closer than STORY_WINDOW
    #    (except during the boot rush, when every service starts at once)
    local boot_end=$(( (BOOT_EPOCH + BOOT_GRACE) * 1000 ))
    while read -r t i; do
        [[ -z "$t" ]] && continue
        if [[ -n "$prev_t" ]] && (( t - prev_t <= STORY_WINDOW * 1000 && prev_t > boot_end )); then
            story_union "$prev_i" "$i" "time:$(( (t - prev_t) / 1000 ))"
        fi
        prev_t=$t; prev_i=$i
    done < <(for i in "${ST_EVENTS[@]}"; do (( EV_TIME[i] > 0 )) && echo "${EV_TIME[$i]} $i"; done | sort -n -k1,1 -k2,2)
    # 3) groups -> incidents. A group has to earn it: two listeners that
    #    happened to start a minute apart are not an attack.
    local -A grp=()
    for i in "${ST_EVENTS[@]}"; do uf_find "$i"; grp[$UF_R]+="$i "; done
    local lines=()
    ST_WEAK=0
    for r in "${!grp[@]}"; do
        read -ra e <<<"${grp[$r]}"
        # an incident links at least two different findings — one process
        # that is both "in /tmp" and "deleted" is still one finding
        local -A nf=(); local x
        for x in "${e[@]}"; do nf[${EV_FIND[$x]}]=1; done
        if (( ${#nf[@]} >= 2 )); then
            story_score "${e[@]}"
            if (( SC_SCORE >= STORY_MIN_SCORE )); then
                lines+=("${#e[@]} $(story_sort_by_time "${e[@]}")"); unset nf; continue
            fi
            ST_WEAK=$((ST_WEAK + 1))
        fi
        unset nf
        ST_ISOLATED+=("${e[@]}")
    done
    (( ${#lines[@]} )) && mapfile -t ST_INC < <(printf '%s\n' "${lines[@]}" | sort -k1,1nr | cut -d' ' -f2-)
    return 0
}
# Scores one incident: sets SC_SEEN (tactics), SC_NTAC, SC_LINKS, SC_TLINKS, SC_BURST, SC_SCORE, SC_VERDICT
story_score() {
    declare -gA SC_SEEN=()
    local i t e a b r tmin=0 tmax=0 in=" $* " ts=()
    SC_LINKS=0; SC_TLINKS=0
    for i in "$@"; do
        IFS=, read -ra ts <<<"${EV_TACTIC[$i]}"
        for t in "${ts[@]}"; do SC_SEEN[$t]=1; done
        t=${EV_TIME[$i]}
        if (( t > 0 )); then (( tmin == 0 || t < tmin )) && tmin=$t; (( t > tmax )) && tmax=$t; fi
    done
    for e in "${ST_EDGES[@]}"; do
        read -r a b r <<<"$e"
        [[ "$in" == *" $a "* ]] || continue
        if [[ "$r" == time:* ]]; then SC_TLINKS=$((SC_TLINKS + 1)); else SC_LINKS=$((SC_LINKS + 1)); fi
    done
    SC_NTAC=${#SC_SEEN[@]}
    (( tmin == 0 )) && tmax=0
    SC_BURST=$(( (tmax - tmin) / 1000 ))
    local s=$(( (SC_NTAC > 6 ? 6 : SC_NTAC) * 10 + (SC_LINKS > 5 ? 5 : SC_LINKS) * 6 + (SC_BURST <= STORY_WINDOW ? 10 : 0) ))
    SC_SCORE=$(( s > 99 ? 99 : s ))
    if   (( SC_SCORE >= 70 )); then SC_VERDICT="COORDINATED INTRUSION"
    elif (( SC_SCORE >= STORY_MIN_SCORE )); then SC_VERDICT="PROBABLE ATTACK CHAIN"
    else SC_VERDICT="LOOSELY RELATED"; fi
}
story_linked_findings() {   # how many distinct findings sit inside incidents
    local -A f=(); local inc i
    for inc in "${ST_INC[@]}"; do for i in $inc; do f[${EV_FIND[$i]}]=1; done; done
    echo "${#f[@]}"
}
# One line for banners and the dashboard (fails when there is no incident).
story_summary_line() {
    story_build
    (( ${#ST_INC[@]} )) || return 1
    local m; read -ra m <<<"${ST_INC[0]}"
    story_score "${m[@]}"
    local n=${#ST_INC[@]} word="attack"; (( n > 1 )) && word="attacks"
    echo "$(story_linked_findings) of ${#FINDINGS[@]} findings are $n coordinated $word (score $SC_SCORE/100) — started with: ${EV_PHRASE[${m[0]}]}"
}

# ---------- narration ----------

STORY_COLS=76          # fits the 78-column whiptail box as well as a terminal
story_wrap() {   # story_wrap "prefix" "text" — word-wrap to STORY_COLS columns
    local pre="$1" w=$(( STORY_COLS - ${#1} ))
    fold -s -w "$w" <<<"$2" | sed "s|^|$pre|; s| *$||"
}
story_hang() {   # story_hang "first-line prefix" "text" — later lines indented to match
    local pre="$1" plain pad
    plain=$(sed 's/\x1b\[[0-9;]*m//g' <<<"$pre")
    printf -v pad '%*s' "${#plain}" ''
    fold -s -w $(( STORY_COLS - ${#plain} )) <<<"$2" | sed "1s|^|$pre|; 2,\$s|^|$pad|; s| *$||"
}
tactic_color() {
    case "$1" in
        "Initial Access"|"Credential Access"|"Privilege Escalation"|Impact|Exfiltration) printf '%s' "$RED" ;;
        Execution) printf '%s' "$YELLOW" ;;
        Persistence) printf '%s' "$MAGENTA" ;;
        "Defense Evasion") printf '%s' "$CYAN" ;;
        *) printf '%s' "$BLUE" ;;
    esac
}
story_stage() {        # how far did the attacker get? (uses SC_SEEN)
    if [[ -n "${SC_SEEN[Impact]:-}" ]]; then echo "DAMAGE — the attacker is acting on objectives. Respond immediately."
    elif [[ -n "${SC_SEEN[Exfiltration]:-}" ]]; then echo "EXFILTRATION — data is leaving the host."
    elif [[ -n "${SC_SEEN[Lateral Movement]:-}${SC_SEEN[Discovery]:-}${SC_SEEN[Collection]:-}" ]]; then
        echo "EXPANDING — the attacker is exploring the host or moving on from it."
    elif [[ -n "${SC_SEEN[Persistence]:-}${SC_SEEN[Privilege Escalation]:-}${SC_SEEN[Command and Control]:-}" ]]; then
        local has=()
        [[ -n "${SC_SEEN[Persistence]:-}" ]] && has+=("persistence")
        [[ -n "${SC_SEEN[Privilege Escalation]:-}" ]] && has+=("root rights")
        [[ -n "${SC_SEEN[Command and Control]:-}" ]] && has+=("a command channel")
        local list; list=$(printf '%s + ' "${has[@]}"); list="${list% + }"
        echo "ENTRENCHED — the attacker holds ${list}, so they can come back at will. No discovery, lateral movement, exfiltration or impact seen yet: you are ahead of the damage. Evict now."
    elif [[ -n "${SC_SEEN[Initial Access]:-}${SC_SEEN[Execution]:-}" ]]; then
        echo "FOOTHOLD — the attacker got in but hasn't dug in yet."
    else
        echo "ATTEMPT — access was tried; no sign it worked yet."
    fi
}
story_label() {        # short name of an event for the "why linked" table
    local p="${EV_PHRASE[$1]}"
    (( ${#p} > 22 )) && p="${p:0:21}…"
    printf '%s' "$p"
}

story_render_incident() {   # num "event indices"
    local num="$1" evs i first=-1 t0=0 t now e a b r k
    read -ra evs <<<"$2"
    for i in "${evs[@]}"; do (( EV_TIME[i] > 0 && first < 0 )) && { first=$i; t0=${EV_TIME[$i]}; }; done
    (( first < 0 )) && first=${evs[0]}
    story_score "${evs[@]}"
    now=$(now_ms)
    local vcol="$YELLOW"; (( SC_SCORE >= 70 )) && vcol="$RED"
    echo
    echo " ${BOLD}INCIDENT #$num${NC}  ${vcol}${BOLD}${SC_VERDICT}${NC}  ·  correlation score ${BOLD}${SC_SCORE}/100${NC}"
    local pt pl pb
    pt=$(( (SC_NTAC > 6 ? 6 : SC_NTAC) * 10 )); pl=$(( (SC_LINKS > 5 ? 5 : SC_LINKS) * 6 ))
    pb=$(( SC_BURST <= STORY_WINDOW ? 10 : 0 ))
    echo "   ${DIM}(${SC_NTAC} tactics → $pt + ${SC_LINKS} shared-entity links → $pl + one burst → $pb, max 99)${NC}"
    story_hang "   Patient zero  " "${EV_TEXT[$first]}"
    if (( t0 > 0 )); then
        echo "   Started       $(date -d "@$((t0 / 1000))" '+%F %T') · burst $(human_dur "$SC_BURST") · on host $(human_dur $(( (now - t0) / 1000 )))"
    fi
    # kill-chain strip
    local labels="" bars="" n=0
    for k in "${!ATTACK_TACTICS[@]}"; do
        labels+=$(printf '%-4s' "${ATTACK_SHORT[$k]}")
        if [[ -n "${SC_SEEN[${ATTACK_TACTICS[$k]}]:-}" ]]; then bars+="${RED}███${NC} "; n=$((n + 1))
        else bars+="${DIM}░░░${NC} "; fi
    done
    echo "   Kill chain    ${DIM}${labels}${NC}(ATT&CK)"
    echo "                 ${bars}  ${BOLD}$n/12${NC}"
    story_hang "   Stage         " "$(story_stage)"

    echo
    echo " ${BOLD}TIMELINE${NC}  ${DIM}rebuilt from inode birth times, /proc start ticks, auth logs${NC}"
    local ts off tac col
    for i in "${evs[@]}"; do
        t=${EV_TIME[$i]}
        if (( t > 0 )); then
            ts=$(date -d "@$((t / 1000))" +%H:%M:%S); off="+$(human_dur $(( (t - t0) / 1000 )))"
        else ts="--:--:--"; off="?"; fi
        if (( EV_APPROX[i] )); then ts="~$ts"; else ts=" $ts"; fi
        tac="${EV_TACTIC[$i]%%,*}"; col=$(tactic_color "$tac")
        echo "  $ts $(printf '%-8s' "$off") ${col}●${NC} ${col}${BOLD}${tac^^}${NC} ${DIM}· ${EV_TECH[$i]}${NC}"
        story_wrap "                     ${DIM}│${NC} " "${EV_TEXT[$i]}"
    done

    echo
    echo " ${BOLD}IN PLAIN WORDS${NC}"
    local story="" phrases=() last=""
    for i in "${evs[@]}"; do [[ "${EV_PHRASE[$i]}" != "$last" ]] && phrases+=("${EV_PHRASE[$i]}"); last="${EV_PHRASE[$i]}"; done
    for k in "${!phrases[@]}"; do
        if (( k == 0 )); then story="Someone ${phrases[0]}"
        elif (( k == ${#phrases[@]} - 1 )); then story+=", and finally ${phrases[$k]}"
        else story+=", then ${phrases[$k]}"; fi
    done
    story_wrap "   " "$story."

    echo
    echo " ${BOLD}WHY THESE ARE LINKED${NC}  ${DIM}each link merged two parts of the story${NC}"
    local in=" ${evs[*]} " why shown=0
    for pass in entity time; do
        for e in "${ST_EDGES[@]}"; do
            read -r a b r <<<"$e"
            [[ "$in" == *" $a "* ]] || continue
            if [[ "$r" == time:* ]]; then
                [[ "$pass" == time ]] || continue
                why="${r#time:}s apart"
            else
                [[ "$pass" == entity ]] || continue
                why="same ${r%%:*} ${r#*:}"
            fi
            (( ${#why} > 20 )) && why="${why:0:19}…"
            printf '   %-20s %-22s ⇄  %s\n' "$why" "$(story_label "$a")" "$(story_label "$b")"
            shown=$((shown + 1))
        done
    done
    (( shown )) || echo "   (no links)"
}

story_render() {       # the full report
    story_build
    local rule="━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo
    echo "${BLUE}${rule}${NC}"
    if (( ${#ST_INC[@]} == 0 )); then
        echo " ${BOLD}ATTACK STORYLINE${NC} · no coordinated activity"
        echo "${BLUE}${rule}${NC}"
        if (( ${#ST_EVENTS[@]} == 0 )); then
            echo "   No intrusion evidence to correlate."
        else
            story_wrap "   " "${#ST_EVENTS[@]} intrusion finding(s), but they don't add up to an attack: no shared process, file, port, user or IP links them across several ATT&CK tactics. They look like independent issues: handle them one by one from the findings list."
            (( ST_WEAK )) && story_wrap "   " "${DIM}($ST_WEAK loosely related group(s) scored under $STORY_MIN_SCORE/100 and were not treated as incidents.)${NC}"
        fi
        return 0
    fi
    local n=${#ST_INC[@]} word="attack" k=0 inc
    (( n > 1 )) && word="attacks"
    echo " ${BOLD}ATTACK STORYLINE${NC} · ${BOLD}$(story_linked_findings) of ${#FINDINGS[@]}${NC} findings are ${BOLD}$n coordinated $word${NC}"
    echo "${BLUE}${rule}${NC}"
    for inc in "${ST_INC[@]}"; do k=$((k + 1)); story_render_incident "$k" "$inc"; done
    if (( ${#ST_ISOLATED[@]} )); then
        echo
        story_hang " " "Not part of any incident: ${#ST_ISOLATED[@]} isolated finding(s), e.g. \"${EV_TEXT[${ST_ISOLATED[0]}]}\""
    fi
    echo
    if use_gui; then
        echo " NEXT: choose 'Coordinated eviction' to remove incident #1 in dependency order."
    else
        echo " ${GREEN}▶ Next:${NC} ${BOLD}threathunt evict${NC} removes incident #1 in dependency order"
        echo "         ${DIM}(preview it first: threathunt evict --dry-run)${NC}"
    fi
}
story_render_plain() { local RED="" GREEN="" YELLOW="" BLUE="" CYAN="" MAGENTA="" BOLD="" DIM="" NC=""; "$@"; }

# Run the intrusion checks if they haven't fed the storyline yet.
story_ensure_scan() {
    (( INTRUSION_SCANNED )) && return 0
    QUIET=1 run_intrusion
    LAST_SCAN="Intrusion (for storyline) at $(date '+%H:%M:%S') — Findings: ${#FINDINGS[@]}"
}

# ---------- coordinated eviction ----------

story__plan_add() { PLAN_PH+=("$1"); PLAN_CMD+=("$2"); PLAN_DESC+=("$3"); }
story__vfy_add()  { VFY_CMD+=("$1"); VFY_DESC+=("$2"); }
story__acts_for() {    # phase — append that phase's actions from STORY_ACTS
    local x ph cmd vfy desc vdesc
    for x in "${STORY_ACTS[@]}"; do
        IFS=$'\x1f' read -r ph cmd vfy desc vdesc <<<"$x"
        [[ "$ph" == "$1" ]] || continue
        [[ -n "$cmd" ]] && story__plan_add "$ph" "$cmd" "$desc"
        [[ -n "$vfy" ]] && story__vfy_add "$vfy" "$vdesc"
    done
}
proc_label() {
    local exe; exe=$(readlink "/proc/$1/exe" 2>/dev/null)
    if [[ "$exe" == *" (deleted)" ]]; then echo "${exe% (deleted)} — DELETED from disk, recover it from memory"
    else echo "${exe:-?}"; fi
}
# Builds PLAN_* (steps, in phase order) and VFY_* (checks) for incident $1.
story_plan() {
    PLAN_PH=(); PLAN_CMD=(); PLAN_DESC=(); VFY_CMD=(); VFY_DESC=(); STORY_ACTS=()
    local inc_events="${ST_INC[$(( ${1:-1} - 1 ))]:-}"
    [[ -n "$inc_events" ]] || return 1
    local -A seen=(); local pids=() tmpfiles=() i p e ph cmd vfy desc vdesc q
    for i in $inc_events; do
        for p in ${EV_PIDS[$i]}; do
            [[ -z "${seen[p$p]:-}" ]] || continue
            seen[p$p]=1
            ev_pid_gone "$p" || pids+=("$p")
        done
        for e in ${EV_ENT[$i]}; do
            [[ "$e" == file:* ]] || continue
            p="${e#file:}"
            temp_path "$p" && [[ -z "${seen[f$p]:-}" ]] && { seen[f$p]=1; tmpfiles+=("$p"); }
        done
        while IFS=$'\x1f' read -r ph cmd vfy desc vdesc; do
            [[ -n "$ph" && -z "${seen[a$ph$cmd$vfy]:-}" ]] || continue
            seen[a$ph$cmd$vfy]=1
            STORY_ACTS+=("$ph"$'\x1f'"$cmd"$'\x1f'"$vfy"$'\x1f'"$desc"$'\x1f'"$vdesc")
        done <<<"${EV_ACT[$i]}"
    done
    story__acts_for 1
    (( ${#pids[@]} )) && story__plan_add 2 "ev_signal STOP ${pids[*]}" "Freeze ${#pids[@]} process(es) in one sweep: PIDs ${pids[*]}"
    for p in "${pids[@]}"; do story__plan_add 3 "ev_preserve_pid $p" "Capture PID $p ($(proc_label "$p"))"; done
    story__acts_for 4
    for p in "${tmpfiles[@]}"; do
        [[ -e "$p" ]] || continue
        printf -v q 'ev_quarantine_file %q' "$p"
        story__plan_add 4 "$q" "Quarantine dropped file $p"
        story__vfy_add "[[ ! -e $(printf %q "$p") ]]" "$p is off the disk"
    done
    if (( ${#pids[@]} )); then
        story__plan_add 5 "ev_signal KILL ${pids[*]}" "Kill the ${#pids[@]} frozen process(es)"
        for p in "${pids[@]}"; do story__vfy_add "ev_pid_gone $p" "PID $p is dead"; done
    fi
    story__acts_for 5
    story__acts_for 6
    story__acts_for 7
    for p in "${tmpfiles[@]}"; do
        printf -v q 'ev_not_running %q' "$p"
        story__vfy_add "$q" "nothing is running $p again (no respawn)"
    done
    return 0
}
story_render_plan() {
    local k ph last=0
    echo
    echo " ${BOLD}COORDINATED EVICTION PLAN${NC} · incident #1 · ${#PLAN_CMD[@]} steps, ${#VFY_CMD[@]} checks"
    story_wrap " " "Order is the whole point: each phase removes something a later phase depends on."
    for k in "${!PLAN_CMD[@]}"; do
        ph=${PLAN_PH[$k]}
        if (( ph != last )); then
            echo
            story_hang "  ${CYAN}${BOLD}$(printf '%-9s' "${PHASE_NAME[$ph]}")${NC} " "${PHASE_WHY[$ph]}"
            last=$ph
        fi
        story_hang "     $(printf '[%d]' $((k + 1))) " "${PLAN_DESC[$k]}"
    done
    echo
    story_hang "  ${CYAN}${BOLD}VERIFY   ${NC} " "${PHASE_WHY[7]}"
    echo "            ${#VFY_CMD[@]} checks, e.g. \"${VFY_DESC[0]:-}\""
}
# Run the plan. Args: step numbers to skip.
story_run_plan() {
    local -A skip=(); local s k out rc ph last=0 ok=0 bad=0
    for s in "$@"; do skip[$s]=1; done
    CASE_DIR="$(case_root)/$(date +%Y%m%d-%H%M%S)"
    mkdir -p "$CASE_DIR" && chmod 700 "$CASE_DIR"
    story_render_plain story_render > "$CASE_DIR/storyline.txt"
    log "STORY" "eviction started, case file $CASE_DIR"
    echo
    for k in "${!PLAN_CMD[@]}"; do
        ph=${PLAN_PH[$k]}
        (( ph != last )) && { echo "  ${CYAN}${BOLD}${PHASE_NAME[$ph]}${NC}"; last=$ph; }
        if [[ -n "${skip[$((k + 1))]:-}" ]]; then
            echo "    [$((k + 1))] ${PLAN_DESC[$k]}  ${YELLOW}skipped${NC}"
            echo "[step $((k + 1))] SKIPPED ${PLAN_DESC[$k]}" >> "$CASE_DIR/eviction.log"
            continue
        fi
        out=$(eval "${PLAN_CMD[$k]}" 2>&1); rc=$?
        if (( rc == 0 )); then echo "    ${GREEN}✔${NC} [$((k + 1))] ${PLAN_DESC[$k]}"
        else echo "    ${RED}✘${NC} [$((k + 1))] ${PLAN_DESC[$k]}"; fi
        [[ -n "$out" ]] && echo "        ${DIM}${out%%$'\n'*}${NC}"
        printf '[step %d] rc=%d %s\n  cmd: %s\n  out: %s\n' $((k + 1)) "$rc" "${PLAN_DESC[$k]}" "${PLAN_CMD[$k]}" "$out" >> "$CASE_DIR/eviction.log"
        log "EVICT" "step $((k + 1)) rc=$rc ${PLAN_DESC[$k]}"
    done
    echo
    echo "  ${CYAN}${BOLD}VERIFY${NC}  ${DIM}waiting ${RESPAWN_WATCH}s to give anything that respawns a chance to show itself...${NC}"
    sleep "$RESPAWN_WATCH"
    for k in "${!VFY_CMD[@]}"; do
        if eval "${VFY_CMD[$k]}" &>/dev/null; then
            ok=$((ok + 1)); echo "    ${GREEN}✔${NC} ${VFY_DESC[$k]}"
            echo "[verify] PASS ${VFY_DESC[$k]}" >> "$CASE_DIR/eviction.log"
        else
            bad=$((bad + 1)); echo "    ${RED}✘${NC} ${VFY_DESC[$k]}"
            echo "[verify] FAIL ${VFY_DESC[$k]}" >> "$CASE_DIR/eviction.log"
        fi
    done
    # Re-scan: does anything still correlate into an incident?
    reset_findings; OK_COUNT=0; BUFFER=""
    QUIET=1 run_intrusion
    story_build
    (cd "$CASE_DIR" && find . -type f ! -name MANIFEST.sha256 -exec sha256sum {} + > MANIFEST.sha256 2>/dev/null)
    echo
    if (( bad == 0 && ${#ST_INC[@]} == 0 )); then
        echo "  ${GREEN}${BOLD}RESULT: attacker evicted — $ok/$ok indicators verified gone, nothing respawned.${NC}"
    else
        echo "  ${RED}${BOLD}RESULT: eviction incomplete — $bad of $((ok + bad)) checks failed${NC}${RED}$( (( ${#ST_INC[@]} )) && echo ", and remaining findings still form an incident")${NC}"
        echo "  Run 'threathunt story' to see what is left, then 'threathunt evict' again."
    fi
    echo "  Case file (evidence, quarantined files, log, SHA-256 manifest): ${BOLD}$CASE_DIR${NC}"
    LAST_SCAN="Eviction at $(date '+%H:%M:%S') — $ok/$((ok + bad)) checks passed  Findings left: ${#FINDINGS[@]}"
    log "STORY" "eviction finished: $ok ok, $bad failed"
    (( bad == 0 ))
}
# threathunt evict [--dry-run|--yes] — scan, plan, confirm, execute, verify.
story_evict() {
    local mode=ask a ans
    for a in "$@"; do case "$a" in --yes|-y) mode=yes ;; --dry-run|-n) mode=dry ;; esac; done
    if ! is_root && [[ "$mode" != dry ]]; then
        echo "Coordinated eviction needs root (it freezes processes, edits cron, locks accounts)."
        if command -v sudo &>/dev/null; then
            echo "Re-launching under sudo..."
            sudo -- bash "$SELF" evict "$@"
            return
        fi
        return 1
    fi
    echo "${DIM}Scanning for intrusion evidence...${NC}"
    reset_findings; OK_COUNT=0; BUFFER=""
    QUIET=1 run_intrusion
    story_build
    if (( ${#ST_INC[@]} == 0 )); then
        echo "No coordinated attack found — nothing to evict."
        echo "(Isolated findings are still listed by 'threathunt intrusion' and can be fixed one at a time.)"
        return 0
    fi
    story_render
    story_plan 1
    story_render_plan
    echo
    if [[ "$mode" == dry ]]; then echo "${DIM}(dry run — nothing was changed)${NC}"; return 0; fi
    if [[ "$mode" == ask ]]; then
        echo "Type ${BOLD}EVICT${NC} to run every step, ${BOLD}EVICT skip 4 7${NC} to leave steps out, anything else to cancel."
        read -rp "> " ans
        read -ra a <<<"$ans"
        [[ "${a[0]:-}" == "EVICT" || "${a[0]:-}" == "evict" ]] || { echo "Cancelled — nothing was changed."; return 0; }
        [[ "${a[1]:-}" == "skip" ]] && { story_run_plan "${a[@]:2}"; return; }
    fi
    story_run_plan
}

# After a one-off fix (menu option "run it now"), watch whether the thing comes
# straight back. If it does, the user has just met the whack-a-mole problem.
story_watch_respawn() {   # $1 = description of the finding that was just fixed
    local i e p pid back="" paths=() ports=()
    for i in "${!EV_FIND[@]}"; do
        [[ "${EV_FIND[$i]}" == "$1" ]] || continue
        for e in ${EV_ENT[$i]}; do
            case "$e" in
                file:*) temp_path "${e#file:}" && paths+=("${e#file:}") ;;
                port:*) ports+=("${e#port:}") ;;
            esac
        done
    done
    (( ${#paths[@]} + ${#ports[@]} )) || return 0
    mapfile -t paths < <(printf '%s\n' "${paths[@]}" | sort -u | sed '/^$/d')
    mapfile -t ports < <(printf '%s\n' "${ports[@]}" | sort -u | sed '/^$/d')
    echo "Watching ${RESPAWN_WATCH}s to make sure it stays gone..."
    sleep "$RESPAWN_WATCH"
    for p in "${paths[@]}"; do pid=$(ev_find_runner "$p") && back+="   • $p is running again as PID $pid"$'\n'; done
    for p in "${ports[@]}"; do ev_port_free "$p" || back+="   • port $p is listening again"$'\n'; done
    [[ -z "$back" ]] && return 0
    echo
    echo "${RED}${BOLD}⚠  IT CAME BACK.${NC}"
    printf '%s' "$back"
    story_wrap "   " "Something is respawning it: a watchdog, a cron job or a service. Fixing one piece at a time is whack-a-mole."
    story_wrap "   " "Use Coordinated Eviction (E): it freezes the whole attack first, removes what respawns it, then kills everything at once."
    log "STORY" "respawn detected after fixing: $1"
    return 1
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
    local summary="OK checks: $OK_COUNT   |   Findings: ${#FINDINGS[@]}"$'\n' line
    if line=$(story_summary_line); then
        summary+=$'\n'"*** STORYLINE: $line"$'\n'"*** Open it from the findings menu (S), evict it with (E)."$'\n'
    fi
    summary+=$'\n'"$BUFFER"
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
        if story_summary_line >/dev/null; then
            menu_args+=("S" "* Attack storyline: $(story_linked_findings) of these form one attack")
            menu_args+=("E" "* Coordinated eviction (dependency-ordered removal)")
        fi
        local choice
        choice=$("$DIALOG" --title "Findings (${#FINDINGS[@]})" --menu \
            "Select a finding to see fix options, or Cancel to go back." \
            "$GUI_H" "$GUI_W" 12 "${menu_args[@]}" "0" "Back to main menu" \
            3>&1 1>&2 2>&3) || return
        [[ "$choice" == "0" || -z "$choice" ]] && return
        case "$choice" in
            S) gui_story_view; continue ;;
            E) gui_story_evict; continue ;;
        esac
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
                local ran=1
                if is_root; then
                    eval "$runcmd" || ran=0
                elif command -v sudo &>/dev/null; then
                    eval "sudo $runcmd" || ran=0
                else
                    echo "sudo not found — run this manually as root."; ran=0
                fi
                if (( ran )); then
                    if story_watch_respawn "$desc"; then
                        remove_finding "$idx"; echo -e "${GREEN}Fixed and removed from list.${NC}"
                    else
                        echo -e "${YELLOW}Not fixed — the finding stays on the list.${NC}"
                    fi
                fi
                echo
                read -rp "Press Enter to return to threathunt..." _
            fi
            ;;
        *) ;;
    esac
}

gui_story_view() {
    story_ensure_scan
    local f="$WORKDIR/story.txt"
    story_render_plain story_render > "$f"
    "$DIALOG" --title "Attack Storyline" --scrolltext --textbox "$f" "$GUI_H" "$GUI_W"
}

gui_story_evict() {
    if ! is_root; then
        "$DIALOG" --title "Coordinated eviction" --msgbox "Eviction freezes processes, edits cron and locks accounts, so it needs root.\n\nRun:  sudo threathunt evict" 12 "$GUI_W"
        return
    fi
    reset_findings; OK_COUNT=0; BUFFER=""
    QUIET=1 run_intrusion
    story_build
    if (( ${#ST_INC[@]} == 0 )); then
        "$DIALOG" --title "Coordinated eviction" --msgbox "No coordinated attack found — nothing to evict." 8 "$GUI_W"
        return
    fi
    story_plan 1
    local f="$WORKDIR/plan.txt"
    story_render_plain story_render_plan > "$f"
    "$DIALOG" --title "Coordinated eviction plan" --scrolltext --textbox "$f" "$GUI_H" "$GUI_W"
    if "$DIALOG" --title "Confirm" --yesno "Run all ${#PLAN_CMD[@]} eviction steps now?\n\nFiles are quarantined (not deleted) and every step is logged to a case file." 12 "$GUI_W"; then
        clear
        story_run_plan
        echo
        read -rp "Press Enter to return to threathunt..." _
    fi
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
    local story
    if [[ -n "$LAST_SCAN" ]] && story=$(story_summary_line); then
        printf "${RED}Storyline${NC}     : %s\n" "$story"
    fi
    printf '\n'
    printf "${GREEN}[M]${NC} Open menu    ${GREEN}[R]${NC} Run full scan now    ${GREEN}[S]${NC} Storyline    ${GREEN}[E]${NC} Evict    ${RED}[Q]${NC} Quit\n"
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
            s|S) gui_story_view ;;
            e|E) gui_story_evict ;;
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
            8 "Attack storyline (correlate findings into incidents)" \
            9 "Coordinated eviction (dependency-ordered removal)" \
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
            8) gui_story_view ;;
            9) gui_story_evict ;;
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
    local story_line=""
    if story_line=$(story_summary_line); then
        story_wrap "" "${MAGENTA}${BOLD}⚡ STORYLINE:${NC} $story_line"
        echo -e "   ${DIM}S = read the story · E = coordinated eviction${NC}"
        echo
    fi
    if [[ "$has_crit" -eq 1 ]]; then
        echo -e "${RED}!!! ALERT: critical findings detected — investigate immediately !!!${NC}"
    elif [[ "${#FINDINGS[@]}" -ge 5 ]]; then
        echo -e "${YELLOW}ALERT: ${#FINDINGS[@]} findings — review recommended${NC}"
    else
        echo -e "${GREEN}No critical findings.${NC}"
    fi
    echo
    if [[ -n "$story_line" ]]; then
        read -rp "Enter finding number to act on, S = storyline, E = evict (0 to skip): " pick
    else
        read -rp "Enter finding number to act on (0 to skip): " pick
    fi
    [[ "$pick" == "0" || -z "$pick" ]] && return
    case "$pick" in
        s|S) story_render; return ;;
        e|E) story_evict; return ;;
    esac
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
                local ran=1 desc="${FINDINGS[$idx]}"
                if is_root; then
                    eval "$runcmd" || ran=0
                elif command -v sudo &>/dev/null; then
                    eval "sudo $runcmd" || ran=0
                else
                    say_err "'sudo' not found and not root"; ran=0
                fi
                if (( ran )); then
                    if story_watch_respawn "$desc"; then
                        remove_finding "$idx"; echo -e "${GREEN}✔ Fixed and removed from list.${NC}"
                    else
                        echo -e "${YELLOW}Not fixed — the finding stays on the list.${NC}"
                    fi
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
    (( ${#EV_TEXT[@]} )) && story_render
    return 0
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
            s|S) clear; story_ensure_scan; story_render
                read -rp $'\nPress Enter to return to dashboard...' _ ;;
            e|E) clear; story_evict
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
        echo -e "  8) ${MAGENTA}Attack storyline${NC} (correlate findings into incidents)"
        echo -e "  9) ${MAGENTA}Coordinated eviction${NC} (dependency-ordered removal)"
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
            8) story_ensure_scan; story_render ;;
            9) story_evict ;;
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
        story|storyline)
            reset_findings; OK_COUNT=0
            QUIET=1 run_intrusion
            story_render
            exit 0 ;;
        evict)
            shift
            story_evict "$@"
            exit $? ;;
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
            echo "Usage: threathunt [--all | --install | --no-gui | health|drivers|intrusion [--all] | story | evict [--dry-run|--yes]]"
            exit 1
            ;;
    esac
}

main "$@"
