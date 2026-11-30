#!/usr/bin/env python3
"""
Generate a synthetic auth.log with a scripted attack story, for demos and tests.

All attacker addresses come from the RFC 5737 documentation ranges
(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), so nothing here points at a
real host. Output is deterministic (fixed seed).

    python3 generate_sample.py > auth.log

Story (Mar 14):
  03:10  198.51.100.23 sprays common usernames (enumeration + spraying)
  09:00  normal admin activity from the office LAN
  13:40  203.0.113.77 brute-forces 'deploy', gets in, escalates and plants
         a backdoor account in the sudo group
  02:47+ a quiet root login from 192.0.2.14 at an odd hour
"""

import random
from datetime import datetime, timedelta

HOST = "web-prod-01"
rng = random.Random(1337)
lines = []
pid = [4000]


def log(ts: datetime, proc: str, msg: str, with_pid: bool = True) -> None:
    pid[0] += rng.randint(1, 40)
    tag = f"{proc}[{pid[0]}]" if with_pid else proc
    lines.append((ts, f"{ts:%b} {ts.day:>2} {ts:%H:%M:%S} {HOST} {tag}: {msg}"))


def port() -> int:
    return rng.randint(32768, 60999)


day = datetime(2026, 3, 14)

# 1) Enumeration + spray from 198.51.100.23
t = day.replace(hour=3, minute=10)
for user in ["admin", "test", "oracle", "postgres", "ubuntu", "git", "ftpuser",
             "pi", "guest", "support", "jenkins", "hadoop"]:
    ip = "198.51.100.23"
    if user in ("ubuntu", "git"):  # real accounts on this box
        log(t, "sshd", f"Failed password for {user} from {ip} port {port()} ssh2")
    else:
        log(t, "sshd", f"Invalid user {user} from {ip} port {port()}")
        t += timedelta(seconds=1)
        log(t, "sshd", f"Failed password for invalid user {user} from {ip} port {port()} ssh2")
    t += timedelta(seconds=rng.randint(20, 70))

# Background noise: low-and-slow scanners
for i in range(18):
    t = day + timedelta(minutes=rng.randint(0, 1439))
    ip = f"192.0.2.{rng.randint(100, 250)}"
    log(t, "sshd", f"Invalid user {rng.choice(['user', 'admin1', 'www'])} from {ip} port {port()}")

# 2) Normal admin day from the LAN
t = day.replace(hour=9, minute=2)
log(t, "sshd", f"Accepted publickey for alice from 10.0.4.21 port {port()} ssh2: ED25519 SHA256:q8x")
t += timedelta(minutes=4)
log(t, "sudo", "  alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/apt update")
t += timedelta(minutes=1)
log(t, "sudo", "  alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/systemctl restart nginx")
t += timedelta(hours=2)
log(t, "sshd", f"Accepted publickey for git from 10.0.4.30 port {port()} ssh2: ED25519 SHA256:k2p")

# 3) The real intrusion: brute force -> success -> escalation -> persistence
ip = "203.0.113.77"
t = day.replace(hour=13, minute=40, second=5)
for _ in range(23):
    log(t, "sshd", f"Failed password for deploy from {ip} port {port()} ssh2")
    t += timedelta(seconds=rng.randint(3, 9))
log(t, "sshd", f"error: maximum authentication attempts exceeded for deploy from {ip} port {port()} ssh2 [preauth]")
t += timedelta(seconds=40)
for _ in range(6):
    log(t, "sshd", f"Failed password for deploy from {ip} port {port()} ssh2")
    t += timedelta(seconds=rng.randint(3, 9))
log(t, "sshd", f"Accepted password for deploy from {ip} port {port()} ssh2")
t += timedelta(minutes=2)
log(t, "sudo", "  deploy : 3 incorrect password attempts ; TTY=pts/1 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/cat /etc/shadow")
t += timedelta(minutes=5)
log(t, "sudo", "  deploy : TTY=pts/1 ; PWD=/tmp ; USER=root ; COMMAND=/bin/bash")
t += timedelta(seconds=30)
log(t, "useradd", "new group: name=sysupdate, GID=1002")
log(t, "useradd", "new user: name=sysupdate, UID=1002, GID=1002, home=/home/sysupdate, shell=/bin/bash, from=/dev/pts/1")
t += timedelta(seconds=12)
log(t, "usermod", "add 'sysupdate' to group 'sudo'")
log(t, "usermod", "add 'sysupdate' to shadow group 'sudo'")
t += timedelta(seconds=8)
log(t, "passwd", "pam_unix(passwd:chauthtok): password changed for root")

# 4) Odd-hour direct root login (next morning)
t = (day + timedelta(days=1)).replace(hour=2, minute=47, second=19)
log(t, "sshd", f"Accepted publickey for root from 192.0.2.14 port {port()} ssh2: RSA SHA256:zz9")

for _, line in sorted(lines, key=lambda x: x[0]):
    print(line)
