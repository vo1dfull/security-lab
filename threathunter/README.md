# Threat Hunter — Mini SOC Script

A Bash script that gives a quick security snapshot of a Linux machine, like a tiny Security Operations Center (SOC) dashboard in your terminal.

## What it checks

| Section | What it does |
|---|---|
| System | Hostname and uptime |
| Network | Active TCP/UDP connections (`ss -tun`) |
| Listening ports | Services waiting for connections (`ss -tuln`) |
| Process hunt | Top 5 processes by CPU and by memory |
| Suspicious processes | Flags processes running from `/tmp/` or `/dev/shm/`, common hiding spots for malware |
| Authentication hunt | Counts "failed" entries in the last 200 journal lines and warns at 5 or more |

## How to run

```bash
chmod +x threathunter.sh
./threathunter.sh
```

Some checks (like reading the system journal) show more when run with `sudo`.

## Requirements

- Linux with `bash`, `ss` (iproute2), `ps`, and `journalctl` (systemd)

## Ideas to extend

- Save the output to a timestamped report file
- Check for new user accounts or changes to `/etc/passwd`
- Look for unexpected cron jobs
- uh
