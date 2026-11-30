#!/usr/bin/env python3
"""
logsentry - auth log analyzer with MITRE ATT&CK mapped detections.

Reads Linux auth logs (/var/log/auth.log, /var/log/secure, or `journalctl`
output), reconstructs authentication activity per source IP and user, and
flags attack patterns such as brute force, password spraying, user
enumeration, successful logins after a failure streak, and privilege /
persistence changes.

Pure standard library. Read-only. Python 3.8+.

    python3 logsentry.py /var/log/auth.log
    journalctl -u ssh --no-pager | python3 logsentry.py -
    python3 logsentry.py samples/auth.log --json > report.json
"""

from __future__ import annotations

import argparse
import gzip
import ipaddress
import json
import os
import re
import sys
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta
from typing import Iterable, Iterator, List, Optional, TextIO

__version__ = "1.0.0"

# --------------------------------------------------------------------------- #
# Parsing
# --------------------------------------------------------------------------- #

# Classic syslog:  "Mar 10 14:02:11 host proc[123]: message"
SYSLOG_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<proc>[\w\-./]+)(?:\[(?P<pid>\d+)\])?:\s(?P<msg>.*)$"
)
# RFC 3339 syslog: "2025-03-10T14:02:11.123456+00:00 host proc[123]: message"
ISO_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\s+"
    r"(?P<host>\S+)\s+(?P<proc>[\w\-./]+)(?:\[(?P<pid>\d+)\])?:\s(?P<msg>.*)$"
)

_IP = r"(?P<ip>[0-9a-fA-F:.]+)"
SSH_PATTERNS = [
    ("ssh_fail_invalid", re.compile(rf"Failed (?:password|publickey) for invalid user (?P<user>\S*) from {_IP}")),
    ("ssh_fail", re.compile(rf"Failed (?:password|publickey|keyboard-interactive/pam) for (?P<user>\S+) from {_IP}")),
    ("ssh_invalid_user", re.compile(rf"Invalid user (?P<user>\S*) from {_IP}")),
    ("ssh_success", re.compile(rf"Accepted (?P<method>password|publickey|keyboard-interactive/pam) for (?P<user>\S+) from {_IP}")),
    ("ssh_max_auth", re.compile(rf"maximum authentication attempts exceeded for (?:invalid user )?(?P<user>\S+) from {_IP}")),
]
SUDO_RE = re.compile(r"^\s*(?P<user>\S+) : (?P<rest>.*COMMAND=(?P<cmd>.*))$")
SUDO_FAIL_RE = re.compile(r"(?P<count>\d+) incorrect password attempts?")
USERADD_RE = re.compile(r"new user: name=(?P<user>[^,]+), UID=(?P<uid>\d+)")
# "add 'x' to shadow group 'y'" is a duplicate of the /etc/group change; skip it.
GROUP_ADD_RE = re.compile(r"add '(?P<user>[^']+)' to group '(?P<group>[^']+)'")
PASSWD_RE = re.compile(r"password changed for (?P<user>\S+)")

PRIV_GROUPS = {"sudo", "wheel", "admin", "root", "adm", "docker", "lxd"}
SHELL_CMDS = re.compile(r"(?:^|/)(?:ba|z|k|c|da|fi)?sh(?:\s|$)|/bin/su(?:\s|$)|\bsu\s+-?\s*$|python[\d.]*\s+-c|nc\s+-e|socat\b")


@dataclass
class Event:
    ts: datetime
    host: str
    kind: str
    user: Optional[str] = None
    ip: Optional[str] = None
    detail: str = ""
    raw: str = ""


def _parse_ts(raw: str, year: int) -> Optional[datetime]:
    try:
        if "T" in raw:
            return datetime.strptime(raw, "%Y-%m-%dT%H:%M:%S")
        return datetime.strptime(f"{year} {' '.join(raw.split())}", "%Y %b %d %H:%M:%S")
    except ValueError:
        return None


def parse_line(line: str, year: int) -> Optional[Event]:
    """Turn one log line into an Event, or None if it isn't interesting."""
    line = line.rstrip("\n")
    m = SYSLOG_RE.match(line) or ISO_RE.match(line)
    if not m:
        return None
    ts = _parse_ts(m["ts"], year)
    if ts is None:
        return None
    proc, msg, host = m["proc"], m["msg"], m["host"]

    def ev(kind: str, **kw) -> Event:
        return Event(ts=ts, host=host, kind=kind, raw=line, **kw)

    if proc.startswith("sshd"):
        for kind, rx in SSH_PATTERNS:
            sm = rx.search(msg)
            if sm:
                d = sm.groupdict()
                detail = d.get("method") or ""
                return ev(kind, user=d.get("user") or "<empty>", ip=d.get("ip"), detail=detail)
        return None

    if proc == "sudo":
        sm = SUDO_RE.match(msg)
        if sm:
            failed = SUDO_FAIL_RE.search(sm["rest"])
            if failed or "NOT in sudoers" in sm["rest"]:
                return ev("sudo_fail", user=sm["user"], detail=sm["cmd"].strip())
            return ev("sudo_cmd", user=sm["user"], detail=sm["cmd"].strip())
        return None

    if proc == "useradd":
        sm = USERADD_RE.search(msg)
        if sm:
            return ev("user_created", user=sm["user"], detail=f"UID={sm['uid']}")
        sm = GROUP_ADD_RE.search(msg)
        if sm:
            return ev("group_add", user=sm["user"], detail=sm["group"])
        return None

    if proc in ("usermod", "gpasswd"):
        sm = GROUP_ADD_RE.search(msg)
        if sm:
            return ev("group_add", user=sm["user"], detail=sm["group"])
        return None

    if proc in ("passwd", "chpasswd"):
        sm = PASSWD_RE.search(msg)
        if sm:
            return ev("passwd_change", user=sm["user"])
    return None


def parse_stream(lines: Iterable[str], year: Optional[int] = None) -> List[Event]:
    year = year or datetime.now().year
    events = [e for e in (parse_line(l, year) for l in lines) if e]
    events.sort(key=lambda e: e.ts)
    return events


# --------------------------------------------------------------------------- #
# Detection
# --------------------------------------------------------------------------- #

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass
class Finding:
    rule: str
    title: str
    severity: str
    mitre: str
    first_seen: datetime
    last_seen: datetime
    ip: Optional[str] = None
    user: Optional[str] = None
    count: int = 0
    summary: str = ""
    evidence: List[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["first_seen"] = self.first_seen.isoformat()
        d["last_seen"] = self.last_seen.isoformat()
        return d


@dataclass
class Config:
    brute_threshold: int = 8           # failures from one IP ...
    brute_window: int = 300            # ... inside this many seconds
    spray_users: int = 5               # distinct usernames tried by one IP
    enum_threshold: int = 4            # invalid-user probes from one IP
    compromise_lookback: int = 3600    # success within N s of failures => suspicious
    compromise_min_fails: int = 3
    offhours: tuple = (0, 6)           # [start, end) local hour for "unusual time"
    max_evidence: int = 5


FAIL_KINDS = {"ssh_fail", "ssh_fail_invalid", "ssh_max_auth"}


def _max_in_window(times: List[datetime], window: int) -> tuple:
    """Largest number of timestamps that fit in a sliding window, with bounds."""
    best, best_span, lo = 0, (times[0], times[0]), 0
    for hi, t in enumerate(times):
        while (t - times[lo]).total_seconds() > window:
            lo += 1
        if hi - lo + 1 > best:
            best, best_span = hi - lo + 1, (times[lo], t)
    return best, best_span


def detect(events: List[Event], cfg: Config = Config()) -> List[Finding]:
    findings: List[Finding] = []
    by_ip: dict = defaultdict(list)
    for e in events:
        if e.ip:
            by_ip[e.ip].append(e)

    def ev_lines(evs: List[Event]) -> List[str]:
        return [e.raw for e in evs[: cfg.max_evidence]]

    for ip, evs in by_ip.items():
        fails = [e for e in evs if e.kind in FAIL_KINDS]
        invalid = [e for e in evs if e.kind in ("ssh_invalid_user", "ssh_fail_invalid")]
        successes = [e for e in evs if e.kind == "ssh_success"]

        # T1110.001 brute force
        if len(fails) >= cfg.brute_threshold:
            n, (a, b) = _max_in_window([e.ts for e in fails], cfg.brute_window)
            if n >= cfg.brute_threshold:
                users = sorted({e.user for e in fails})
                findings.append(Finding(
                    "ssh-bruteforce", "SSH brute force", "high", "T1110.001 Password Guessing",
                    a, b, ip=ip, count=len(fails),
                    summary=f"{n} failures in {int((b - a).total_seconds())}s "
                            f"({len(fails)} total) against {len(users)} account(s)",
                    evidence=ev_lines(fails)))

        # T1110.003 password spraying
        tried = {e.user for e in fails}
        if len(tried) >= cfg.spray_users:
            findings.append(Finding(
                "ssh-spray", "Password spraying", "high", "T1110.003 Password Spraying",
                fails[0].ts, fails[-1].ts, ip=ip, count=len(tried),
                summary=f"{len(tried)} distinct accounts tried: "
                        + ", ".join(sorted(tried)[:8]) + (" ..." if len(tried) > 8 else ""),
                evidence=ev_lines(fails)))

        # T1087 account discovery via invalid-user probing
        probed = {e.user for e in invalid}
        if len(probed) >= cfg.enum_threshold:
            findings.append(Finding(
                "ssh-user-enum", "Username enumeration", "medium", "T1087 Account Discovery",
                invalid[0].ts, invalid[-1].ts, ip=ip, count=len(probed),
                summary=f"{len(probed)} non-existent usernames probed",
                evidence=ev_lines(invalid)))

        # T1078 valid account used right after a failure streak
        for s in successes:
            window_start = s.ts - timedelta(seconds=cfg.compromise_lookback)
            prior = [f for f in fails if window_start <= f.ts <= s.ts]
            if len(prior) >= cfg.compromise_min_fails:
                findings.append(Finding(
                    "ssh-success-after-fail", "Login succeeded after failure streak", "critical",
                    "T1078 Valid Accounts", prior[0].ts, s.ts, ip=ip, user=s.user,
                    count=len(prior),
                    summary=f"'{s.user}' logged in via {s.detail} after {len(prior)} failures "
                            f"from the same IP - likely compromised credential",
                    evidence=ev_lines(prior[-(cfg.max_evidence - 1):] + [s])))

        # Successful login from a public IP at an odd hour
        for s in successes:
            if cfg.offhours[0] <= s.ts.hour < cfg.offhours[1] and _is_public(ip):
                findings.append(Finding(
                    "ssh-offhours", "Login at unusual hour", "low", "T1078 Valid Accounts",
                    s.ts, s.ts, ip=ip, user=s.user, count=1,
                    summary=f"'{s.user}' logged in at {s.ts:%H:%M} from public IP",
                    evidence=[s.raw]))

    for e in events:
        if e.kind == "ssh_success" and e.user == "root":
            findings.append(Finding(
                "ssh-root-login", "Direct root SSH login", "high", "T1078.003 Local Accounts",
                e.ts, e.ts, ip=e.ip, user="root", count=1,
                summary=f"root logged in directly via {e.detail} - PermitRootLogin should be 'no'",
                evidence=[e.raw]))
        elif e.kind == "sudo_fail":
            findings.append(Finding(
                "sudo-fail", "Failed sudo attempt", "medium", "T1548.003 Sudo and Sudo Caching",
                e.ts, e.ts, user=e.user, count=1,
                summary=f"'{e.user}' failed sudo for: {e.detail}", evidence=[e.raw]))
        elif e.kind == "sudo_cmd" and SHELL_CMDS.search(e.detail):
            findings.append(Finding(
                "sudo-shell", "Root shell via sudo", "medium", "T1548.003 Sudo and Sudo Caching",
                e.ts, e.ts, user=e.user, count=1,
                summary=f"'{e.user}' spawned an interactive root shell: {e.detail}",
                evidence=[e.raw]))
        elif e.kind == "user_created":
            findings.append(Finding(
                "user-created", "New local account", "medium", "T1136.001 Create Local Account",
                e.ts, e.ts, user=e.user, count=1,
                summary=f"account '{e.user}' created ({e.detail})", evidence=[e.raw]))
        elif e.kind == "group_add" and e.detail in PRIV_GROUPS:
            findings.append(Finding(
                "priv-group-add", "User added to privileged group", "high",
                "T1098 Account Manipulation", e.ts, e.ts, user=e.user, count=1,
                summary=f"'{e.user}' added to '{e.detail}'", evidence=[e.raw]))
        elif e.kind == "passwd_change" and e.user == "root":
            findings.append(Finding(
                "root-passwd", "Root password changed", "medium", "T1098 Account Manipulation",
                e.ts, e.ts, user="root", count=1, summary="root password was changed",
                evidence=[e.raw]))

    findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.first_seen))
    return findings


# Internal ranges. Deliberately narrower than ipaddress.is_private, which also
# treats documentation/test ranges as private and would hide demo attackers.
INTERNAL_NETS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
    "127.0.0.0/8", "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10")]


def _is_public(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not any(a in n for n in INTERNAL_NETS if n.version == a.version)


# --------------------------------------------------------------------------- #
# Stats + attack chains
# --------------------------------------------------------------------------- #

def stats(events: List[Event]) -> dict:
    fails = [e for e in events if e.kind in FAIL_KINDS]
    succ = [e for e in events if e.kind == "ssh_success"]
    ips = defaultdict(int)
    users = defaultdict(int)
    for e in fails:
        ips[e.ip] += 1
        users[e.user] += 1
    hours = [0] * 24
    for e in fails:
        hours[e.ts.hour] += 1
    return {
        "events": len(events),
        "failed_logins": len(fails),
        "successful_logins": len(succ),
        "unique_attacker_ips": len(ips),
        "top_ips": sorted(ips.items(), key=lambda kv: -kv[1])[:5],
        "top_users": sorted(users.items(), key=lambda kv: -kv[1])[:5],
        "fail_by_hour": hours,
        "span": [events[0].ts.isoformat(), events[-1].ts.isoformat()] if events else None,
    }


def attack_chains(events: List[Event], findings: List[Finding]) -> List[dict]:
    """Link a compromised login to what that user did afterwards on the box."""
    chains = []
    for f in findings:
        if f.rule != "ssh-success-after-fail":
            continue
        after = [
            e for e in events
            if e.ts >= f.last_seen and e.kind in ("sudo_cmd", "sudo_fail", "user_created",
                                                   "group_add", "passwd_change")
            and (e.user == f.user or e.kind in ("user_created", "group_add", "passwd_change"))
            and e.ts - f.last_seen <= timedelta(hours=6)
        ]
        steps = [{"ts": f.first_seen.isoformat(), "step": f"brute force from {f.ip}"},
                 {"ts": f.last_seen.isoformat(), "step": f"login as {f.user}"}]
        steps += [{"ts": e.ts.isoformat(), "step": _describe(e)} for e in after]
        chains.append({"ip": f.ip, "user": f.user, "steps": steps})
    return chains


def _describe(e: Event) -> str:
    return {
        "sudo_cmd": f"sudo {e.detail}",
        "sudo_fail": f"failed sudo {e.detail}",
        "user_created": f"created user {e.user}",
        "group_add": f"added {e.user} to {e.detail}",
        "passwd_change": f"changed password of {e.user}",
    }.get(e.kind, e.kind)


# --------------------------------------------------------------------------- #
# Output
# --------------------------------------------------------------------------- #

class C:
    on = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None
    R, G, Y, B, M, CY, DIM, BOLD, X = ("\033[31m", "\033[32m", "\033[33m", "\033[34m",
                                       "\033[35m", "\033[36m", "\033[2m", "\033[1m", "\033[0m")

    @classmethod
    def c(cls, color: str, s: str) -> str:
        return f"{color}{s}{cls.X}" if cls.on else s


SEV_STYLE = {
    "critical": ("\033[1;97;41m", "CRIT"),
    "high": ("\033[1;31m", "HIGH"),
    "medium": ("\033[33m", "MED "),
    "low": ("\033[36m", "LOW "),
    "info": ("\033[2m", "INFO"),
}

BANNER = r"""
  _                            _
 | | ___   __ _ ___  ___ _ __ | |_ _ __ _   _
 | |/ _ \ / _` / __|/ _ \ '_ \| __| '__| | | |
 | | (_) | (_| \__ \  __/ | | | |_| |  | |_| |
 |_|\___/ \__, |___/\___|_| |_|\__|_|   \__, |
          |___/                         |___/
"""

SPARK = " â–â–‚â–ƒâ–„â–…â–†â–‡â–ˆ"


def sparkline(values: List[int]) -> str:
    peak = max(values) or 1
    return "".join(SPARK[round(v / peak * (len(SPARK) - 1))] for v in values)


def bar(n: int, peak: int, width: int = 24) -> str:
    filled = max(1, round(n / peak * width)) if n else 0
    return "â–ˆ" * filled + C.c(C.DIM, "â–‘" * (width - filled))


def render_text(events: List[Event], findings: List[Finding], st: dict,
                chains: List[dict], out: TextIO, verbose: bool) -> None:
    w = out.write
    w(C.c(C.CY, BANNER))
    w(C.c(C.DIM, f"  v{__version__} - auth log analysis mapped to MITRE ATT&CK\n\n"))

    if not events:
        w("  No authentication events found in input.\n")
        return

    a, b = st["span"]
    w(C.c(C.BOLD, "  OVERVIEW\n"))
    w(f"  window      {a.replace('T', ' ')}  ->  {b.replace('T', ' ')}\n")
    w(f"  events      {st['events']}\n")
    w(f"  failed      {C.c(C.R, str(st['failed_logins']))}   "
      f"success {C.c(C.G, str(st['successful_logins']))}   "
      f"attacker IPs {C.c(C.Y, str(st['unique_attacker_ips']))}\n")
    w(f"  fails/hour  {C.c(C.M, sparkline(st['fail_by_hour']))}  "
      f"{C.c(C.DIM, '00h' + ' ' * 18 + '23h')}\n\n")

    if st["top_ips"]:
        w(C.c(C.BOLD, "  TOP SOURCES\n"))
        peak = st["top_ips"][0][1]
        for ip, n in st["top_ips"]:
            w(f"  {ip:<18} {C.c(C.R, bar(n, peak))} {n}\n")
        w("\n")
    if st["top_users"]:
        w(C.c(C.BOLD, "  TARGETED ACCOUNTS\n"))
        peak = st["top_users"][0][1]
        for u, n in st["top_users"]:
            w(f"  {u:<18} {C.c(C.Y, bar(n, peak))} {n}\n")
        w("\n")

    counts = defaultdict(int)
    for f in findings:
        counts[f.severity] += 1
    w(C.c(C.BOLD, f"  FINDINGS ({len(findings)})  "))
    w("  ".join(C.c(SEV_STYLE[s][0], f"{SEV_STYLE[s][1].strip()}:{counts[s]}")
                for s in SEVERITY_ORDER if counts[s]) + "\n")
    if not findings:
        w(C.c(C.G, "  Nothing suspicious detected.\n"))
    for f in findings:
        style, tag = SEV_STYLE[f.severity]
        who = " ".join(x for x in (f.ip and f"ip={f.ip}", f.user and f"user={f.user}") if x)
        w(f"\n  {C.c(style, f' {tag} ')} {C.c(C.BOLD, f.title)}  {C.c(C.DIM, f.mitre)}\n")
        w(f"        {f.summary}\n")
        w(C.c(C.DIM, f"        {f.first_seen:%b %d %H:%M:%S}"
                     + (f" -> {f.last_seen:%H:%M:%S}" if f.last_seen != f.first_seen else "")
                     + (f"  {who}" if who else "") + "\n"))
        if verbose:
            for line in f.evidence:
                w(C.c(C.DIM, f"        | {line}\n"))

    if chains:
        w("\n" + C.c(C.BOLD, "  ATTACK CHAINS\n"))
        for ch in chains:
            w(f"  {C.c(C.R, ch['ip'])} -> {C.c(C.Y, ch['user'])}\n")
            for i, s in enumerate(ch["steps"]):
                last = i == len(ch["steps"]) - 1
                w(f"    {'â””â”€' if last else 'â”œâ”€'} {C.c(C.DIM, s['ts'][11:19])}  {s['step']}\n")

    ips = sorted({f.ip for f in findings
                  if f.ip and f.severity in ("critical", "high") and _is_public(f.ip)})
    if ips:
        w("\n" + C.c(C.BOLD, "  SUGGESTED BLOCKLIST") + C.c(C.DIM, "  (review before applying)\n"))
        for ip in ips:
            w(f"  sudo ufw deny from {ip}\n")
    w("\n")


def open_input(path: str) -> TextIO:
    if path == "-":
        return sys.stdin
    if path.endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return open(path, encoding="utf-8", errors="replace")


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(
        prog="logsentry",
        description="Analyze Linux auth logs for attacks, mapped to MITRE ATT&CK.")
    p.add_argument("logs", nargs="*", default=["/var/log/auth.log"],
                   help="log files (.gz ok) or '-' for stdin [default: /var/log/auth.log]")
    p.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    p.add_argument("-v", "--verbose", action="store_true", help="show raw evidence lines")
    p.add_argument("--year", type=int, help="year for syslog timestamps (default: current)")
    p.add_argument("--min-severity", choices=list(SEVERITY_ORDER), default="info",
                   help="hide findings below this severity")
    p.add_argument("--brute-threshold", type=int, default=Config.brute_threshold)
    p.add_argument("--brute-window", type=int, default=Config.brute_window, metavar="SECONDS")
    p.add_argument("--no-color", action="store_true")
    p.add_argument("--fail-on", choices=list(SEVERITY_ORDER),
                   help="exit 2 if any finding at or above this severity (for CI/cron)")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = p.parse_args(argv)

    if args.no_color:
        C.on = False

    lines: List[str] = []
    for path in args.logs:
        try:
            with open_input(path) if path != "-" else _nullctx(sys.stdin) as fh:
                lines.extend(fh)
        except OSError as exc:
            print(f"logsentry: {path}: {exc.strerror}", file=sys.stderr)
            return 1

    events = parse_stream(lines, args.year)
    cfg = Config(brute_threshold=args.brute_threshold, brute_window=args.brute_window)
    findings = detect(events, cfg)
    floor = SEVERITY_ORDER[args.min_severity]
    findings = [f for f in findings if SEVERITY_ORDER[f.severity] <= floor]
    st = stats(events)
    chains = attack_chains(events, findings)

    if args.json:
        json.dump({"version": __version__, "stats": st, "findings": [f.to_dict() for f in findings],
                   "attack_chains": chains}, sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        render_text(events, findings, st, chains, sys.stdout, args.verbose)

    if args.fail_on and any(SEVERITY_ORDER[f.severity] <= SEVERITY_ORDER[args.fail_on]
                            for f in findings):
        return 2
    return 0


class _nullctx:
    def __init__(self, obj):
        self.obj = obj

    def __enter__(self):
        return self.obj

    def __exit__(self, *a):
        return False


if __name__ == "__main__":
    try:
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8")
        sys.exit(main())
    except (KeyboardInterrupt, BrokenPipeError):
        sys.exit(130)
