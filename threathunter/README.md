# ThreatHunter

**A single terminal command that unifies system health, driver, and intrusion-sign
checks — with guided, confirmation-gated fixes.**

> One machine, half a dozen unrelated tools. ThreatHunter closes the loop:
> detect → triage → fix, on one host, with no agents to deploy.

---

## ★ What makes ThreatHunter different: Attack Storyline + Coordinated Eviction

Host scanners like Lynis, rkhunter, chkrootkit and LinPEAS give you a **flat list**
of problems. A real attack isn't a list. Someone got in, dug in, and set things
up so they can come back. ThreatHunter rebuilds that **story** from its own
findings, then removes the attacker **in one coordinated move**.

**1. It reconstructs the attack after the fact, with no agent installed beforehand.**
Every intrusion finding is stamped with *when* it happened, using clocks an
attacker can't easily fake:

| Evidence | Clock used | Why it can't be faked from userland |
|---|---|---|
| dropped files, new accounts | inode **birth time** (statx) | `touch -d` changes mtime, never birth time |
| cron / SSH-key changes | inode **ctime** | `touch -d` *itself* bumps ctime to "now" |
| implants, listeners | **start ticks** in `/proc/PID/stat` | written by the kernel when the process starts |
| brute force / logins | auth log lines | (text; used for ordering) |

The findings are then correlated (union-find over shared PIDs, ports, files, IPs
and users, plus clustering of events that happen close together in time) into
**incidents**. Each incident gets a timeline, a *patient zero*, MITRE ATT&CK
kill-chain coverage, how far the attacker got, a plain-English summary, and a
"why these are linked" list, so every conclusion can be checked.

**2. It solves the whack-a-mole problem.** If you kill the malware, its watchdog
respawns it. If you delete the backdoor user, it's still logged in. If you
remove the SSH key while the attacker is connected, they notice. ThreatHunter
detects this *live*: after a one-off fix it watches for 5 s and warns
**"IT CAME BACK"**. Then `threathunt evict` runs a **dependency-ordered** plan:

```
CUT      block the attacker's IP          so they can't watch you respond
FREEZE   SIGSTOP every implicated process SIGSTOP can't be caught: nothing can react or respawn
PRESERVE copy evidence out of /proc      a deleted binary exists only while its process lives
UPROOT   remove cron lines, keys, droppers  (moved to a case file, never deleted)
KILL     SIGKILL the frozen processes     nothing is left to bring them back
LOCK     disable backdoor accounts        locking never ends sessions already running
VERIFY   wait, re-check every indicator   anything back = a missed persistence path
```

Every step is logged into a **case file** (`/var/lib/threathunt/cases/<time>/`)
with the recovered binaries, quarantined files, the storyline and a SHA-256
manifest (chain of custody).

Along the way, two new detections show up in the story: **timestomped files**
(content claims 2023, but the inode was born today) and **self-deleting
implants** (running from memory only). ThreatHunter recovers these byte-for-byte
from `/proc/PID/exe`.

<details>
<summary><b>Sample output</b> (from <code>scripts/threathunt_test_env_full.sh</code>)</summary>

```
 ATTACK STORYLINE · 10 of 17 findings are 1 coordinated attack

 INCIDENT #1  COORDINATED INTRUSION  ·  correlation score 99/100
   (7 tactics → 60 + 6 shared-entity links → 30 + one burst → 10, max 99)
   Patient zero  8 failed SSH passwords from 203.0.113.99 in 1m24s
   Kill chain    INI EXE PER PRV EVA CRD DIS LAT COL C2  EXF IMP (ATT&CK)
                 ███ ███ ███ ███ ███ ███ ░░░ ░░░ ░░░ ███ ░░░ ░░░   7/12
   Stage         ENTRENCHED — the attacker holds persistence + root
                 rights + a command channel, so they can come back at will.

 TIMELINE  rebuilt from inode birth times, /proc start ticks, auth logs
   11:00:33 +0s      ● CREDENTIAL ACCESS · T1110.001 Password Guessing
                     │ 8 failed SSH passwords from 203.0.113.99 in 1m24s
   11:02:06 +1m33s   ● INITIAL ACCESS · T1078 Valid Accounts
                     │ ...and it worked: password accepted for 'root'
   11:02:53 +2m20s   ● PERSISTENCE · T1136.001 Create Account: Local Account
                     │ Account 'th_test_backdoor' created with UID 0
   11:02:53 +2m20s   ● EXECUTION · T1059.004 Unix Shell
                     │ Script /tmp/.hidden.sh started under bash as PID
                     │ 7023 — a WATCHDOG: parent of PID 7028, respawns it
  ~11:02:53 +2m20s   ● DEFENSE EVASION · T1070.004 File Deletion
                     │ Implant's file /tmp/th_test_proc was deleted while
                     │ it runs — it now exists only in memory
   11:02:55 +2m22s   ● DEFENSE EVASION · T1070.006 Timestomp
                     │ /etc/cron.d/th_test_cron backdated to 2023-03-14
                     │ to blend in — its inode birth time can't be forged
   ...

 WHY THESE ARE LINKED  each link merged two parts of the story
   same pid 7023        opened a listener on … ⇄  started a watchdog sc…
   same file /tmp/.hid… started a watchdog sc… ⇄  scheduled a cron job …
   47s apart            got in as 'root'       ⇄  created a second root…

  RESULT: attacker evicted — 12/12 indicators verified gone, nothing respawned.
```
</details>

How it works, and why each design decision was made: [`docs/ATTACK_STORYLINE.md`](docs/ATTACK_STORYLINE.md).

---

## Propositions

1. **Unified view** — health, drivers, and intrusion signs in one command, one
   dashboard, one findings list.
2. **Read-only by default** — nothing changes the system unless you pick it from a
   menu and confirm. sudo-gated fixes always prompt for confirmation.
3. **Zero hard dependencies** — plain-text mode needs no TUI library; whiptail/
   dialog is an optional upgrade. Works on any Linux.
4. **Noise reduction** — de-duplicated findings, a benign-process allowlist for
   known background apps, and severity tagging (info/warn/crit) with an ALERT
   banner for critical issues. The Attack Storyline then shows which findings
   belong to the same attack, and refuses to call unrelated noise an incident.
5. **Honest scope** — a single-host security dashboard inspired by SOC triage
   workflows, not a full SIEM.

---

## Features

> **Note:** A whiptail/dialog-based GUI front end is present in the code (it is
> used for scan results and findings when whiptail/dialog is installed), but the
> default entry point opens the terminal dashboard.

- **Health**: disk, memory, CPU load, network reachability, key services, uptime
- **Drivers**: PCI devices without a driver, kernel module load failures, missing firmware
- **Intrusion signs**: failed logins (and whether the brute force *succeeded*),
  listening ports, outbound connections, logged-in users, processes and scripts
  in `/tmp` or `/dev/shm` (incl. self-deleted implants and their watchdogs),
  account/privilege audit, persistence (suspicious cron jobs, timestomped files,
  new SSH keys), recent login history, PATH checks
- **Attack Storyline**: correlates findings into incidents with timeline,
  patient zero, ATT&CK kill chain and plain-English summary
- **Coordinated Eviction**: dependency-ordered removal with evidence
  preservation, a case file, and verification that nothing respawned
- **Terminal dashboard** with a Pac-Man-style progress bar and color-coded findings
- **Findings picker**: select a flagged issue to view or run its suggested fix
- **Plain-text fallback menu** when no whiptail/dialog is installed
- **Logging** to `~/.threathunt.log`

---

## Usage

```bash
threathunt                 # live terminal dashboard
threathunt --all           # run everything, non-interactive, print summary
threathunt health|drivers|intrusion [--all]
threathunt story           # scan, then tell the attack as a story
threathunt evict --dry-run # show the coordinated eviction plan, change nothing
threathunt evict           # run it (asks you to type EVICT; needs root)
threathunt --no-gui        # force plain text menu
threathunt --install       # copy to /usr/local/bin/threathunt
```

Dashboard keys: `M` menu · `R` run full scan · `S` storyline · `E` evict · `Q` quit.
In menus: type a number + Enter. Findings: `1` show fix, `2` run fix, `3` dismiss;
`S` / `E` at the findings prompt open the storyline / eviction.

### Try it safely (sandbox only)
```bash
sudo ./scripts/threathunt_sandbox_setup.sh   # Debian container via systemd-nspawn
sudo ./scripts/threathunt_demo.sh            # stage attack → story → whack-a-mole → evict → clean
```
Or, inside any disposable VM/container: `sudo scripts/threathunt_test_env_full.sh`,
then `threathunt story`, then `threathunt evict`, then `... --cleanup`.

---

## Where to store the script (run natively)

| Location | Scope | Notes |
|---|---|---|
| `/usr/local/bin/threathunt` | System-wide (all users) | Recommended. Requires sudo. |
| `~/.local/bin/threathunt` | Current user only | No sudo needed; add `~/.local/bin` to `PATH` if missing. |
| `/opt/threathunt/threathunt.sh` | Custom location | Run via full path or symlink into a PATH dir. |

### Install (system-wide)
```bash
sudo cp src/threathunt.sh /usr/local/bin/threathunt
sudo chmod +x /usr/local/bin/threathunt
threathunt --all          # verify it works
```

### Install (user-local, no sudo)
```bash
mkdir -p ~/.local/bin
cp src/threathunt.sh ~/.local/bin/threathunt
chmod +x ~/.local/bin/threathunt
# ensure ~/.local/bin is on PATH (add to ~/.bashrc if missing):
export PATH="$HOME/.local/bin:$PATH"
threathunt --all
```

### Run without installing
```bash
chmod +x src/threathunt.sh
./src/threathunt.sh            # terminal dashboard
./src/threathunt.sh --all      # non-interactive full scan
```

---

## Requirements

- bash ≥ 4.4, coreutils, procps, iproute2, util-linux, systemd
- Optional (GUI): `whiptail` or `dialog` (`sudo pacman -S libnewt` / `dialog`)
- Optional: `pciutils`, `inetutils`, `curl`, `lsof`, `iptables` or `nft` (eviction's CUT step)

---

## Repository layout

```
threathunter/
├── README.md
├── src/
│   └── threathunt.sh               # everything: checks, storyline, eviction, UI
├── docs/
│   └── ATTACK_STORYLINE.md         # how correlation + eviction work, and why
├── scripts/
│   ├── threathunt_test_env.sh      # simple simulated threats
│   ├── threathunt_test_env_full.sh # multi-step intrusion for the storyline
│   ├── threathunt_sandbox_setup.sh # disposable Debian container
│   └── threathunt_demo.sh          # one-command showcase
└── config/
    └── threathunt-sandbox.nspawn   # container config for /etc/systemd/nspawn/
```

---

## License

MIT.
