# logsentry

Auth log analyzer that turns a wall of `sshd` / `sudo` noise into a short,
prioritized incident report, with every finding mapped to a
[MITRE ATT&CK](https://attack.mitre.org/) technique.

It doesn't just count failed logins. It **links the events into attack chains**,
so you can follow an intruder from brute force to login to privilege escalation to
persistence.

Single file. Pure Python standard library. Read-only.

```
   CRIT  Login succeeded after failure streak  T1078 Valid Accounts
        'deploy' logged in via password after 30 failures from the same IP - likely compromised credential
        Mar 14 13:40:05 -> 13:43:40  ip=203.0.113.77 user=deploy

   HIGH  Password spraying  T1110.003 Password Spraying
        12 distinct accounts tried: admin, ftpuser, git, guest, hadoop, jenkins, oracle, pi ...

  ATTACK CHAINS
  203.0.113.77 -> deploy
    ├─ 13:40:05  brute force from 203.0.113.77
    ├─ 13:43:40  login as deploy
    ├─ 13:45:40  failed sudo /bin/cat /etc/shadow
    ├─ 13:50:40  sudo /bin/bash
    ├─ 13:51:10  created user sysupdate
    ├─ 13:51:22  added sysupdate to sudo
    └─ 13:51:30  changed password of root

  SUGGESTED BLOCKLIST  (review before applying)
  sudo ufw deny from 198.51.100.23
  sudo ufw deny from 203.0.113.77
```

## Try it in 5 seconds

A synthetic log with a full intrusion story is included:

```bash
python3 logsentry.py samples/auth.log --year 2026
python3 logsentry.py samples/auth.log --year 2026 -v      # show raw evidence lines
```

## Use it on a real machine

```bash
sudo python3 logsentry.py                                 # reads /var/log/auth.log
sudo python3 logsentry.py /var/log/secure                 # RHEL / Fedora
sudo python3 logsentry.py /var/log/auth.log*              # include rotated (.gz) logs
journalctl -u ssh -u sudo --no-pager | python3 logsentry.py -   # systemd-only distros (Arch)
```

### Options

| Flag | Purpose |
|---|---|
| `--json` | Machine-readable output (stats, findings, attack chains) |
| `-v` | Print raw log lines as evidence under each finding |
| `--min-severity high` | Hide anything below `high` |
| `--fail-on critical` | Exit code `2` if a finding at or above that severity exists |
| `--brute-threshold N` / `--brute-window S` | Tune brute-force sensitivity (default 8 in 300s) |
| `--year YYYY` | Year for classic syslog timestamps, which don't include one |
| `--no-color` | Plain output (also honors `NO_COLOR`) |

### Cron alert example

```bash
# every hour: if anything critical shows up, mail the JSON report
0 * * * * python3 /opt/logsentry/logsentry.py --json --fail-on critical > /tmp/ls.json || mail -s "logsentry alert" you@example.com < /tmp/ls.json
```

## Detections

| Rule | Severity | ATT&CK | Triggers when |
|---|---|---|---|
| `ssh-success-after-fail` | critical | T1078 Valid Accounts | A login succeeds from an IP with 3+ failures in the previous hour |
| `ssh-bruteforce` | high | T1110.001 Password Guessing | 8+ failures from one IP within 5 minutes (sliding window) |
| `ssh-spray` | high | T1110.003 Password Spraying | One IP tries 5+ different usernames |
| `ssh-root-login` | high | T1078.003 Local Accounts | Direct SSH login as `root` |
| `priv-group-add` | high | T1098 Account Manipulation | User added to `sudo`, `wheel`, `docker`, `lxd`, ... |
| `ssh-user-enum` | medium | T1087 Account Discovery | 4+ non-existent usernames probed from one IP |
| `sudo-fail` | medium | T1548.003 Sudo | Wrong sudo password, or user not in sudoers |
| `sudo-shell` | medium | T1548.003 Sudo | `sudo bash`, `sudo su`, `python -c`, `nc -e`, ... |
| `user-created` | medium | T1136.001 Create Local Account | `useradd` creates an account |
| `root-passwd` | medium | T1098 Account Manipulation | root's password changed |
| `ssh-offhours` | low | T1078 Valid Accounts | Successful login from a public IP between 00:00 and 06:00 |

## How it works

1. **Parse.** Regexes normalize classic syslog and RFC 3339 lines from `sshd`,
   `sudo`, `useradd`, `usermod`, and `passwd` into typed events. Everything else
   is ignored.
2. **Detect.** Events are grouped per source IP. Brute force uses a sliding time
   window, so slow scanners don't trip it but bursts do. The other rules are
   threshold- or pattern-based.
3. **Correlate.** Every critical "success after failures" finding becomes the root
   of an attack chain: what that user (or any new account) did on the box in the
   next 6 hours.

## Sample data

`samples/generate_sample.py` builds `samples/auth.log` deterministically. Every
attacker IP is in the RFC 5737 documentation ranges (`192.0.2.0/24`,
`198.51.100.0/24`, `203.0.113.0/24`), so none of them belong to a real host.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## Limitations

- Classic syslog has no year, so pass `--year` when reading old logs.
- Doesn't see logins that never reach the auth log (e.g. web app accounts).
- Thresholds are heuristics. Tune them for internet-facing vs. internal hosts.
