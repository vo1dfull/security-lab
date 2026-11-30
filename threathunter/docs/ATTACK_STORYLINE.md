# Attack Storyline + Coordinated Eviction

How ThreatHunter turns a list of findings into the story of an attack, and
then removes the attacker in one move. Everything lives in `src/threathunt.sh`,
in the section `ATTACK STORYLINE + COORDINATED EVICTION`.

---

## The problem

1. **Lists hide attacks.** A scan of a compromised host might give 17 findings:
   a strange port, a process in `/tmp`, a new account, a cron job, some
   failed logins… Ten of them are one attacker; the rest are noise. A human has
   to work that out, and under pressure they often don't.
2. **Fixing pieces makes it worse.** Attackers plan for cleanup. A watchdog
   respawns the implant you kill. Cron restarts the watchdog. The SSH key lets
   them back in after you change the password. Each fix that fails also warns
   the attacker that you've found them.

## Part 1: Evidence (every finding gets a "when", "what", "who" and "undo")

Each intrusion check that calls `add_finding` also calls `story_event`:

```bash
story_event <time_ms> "<ATT&CK tactic(s)>" "<technique>" "<timeline text>" "<plain-words phrase>" "<entities>"
story_pid    <pid>                     # a process eviction must freeze/preserve/kill
story_action <phase> <cmd> <verify> <description>   # how to undo it, and how to prove it's undone
```

**When**: recovered *after the fact*, so ThreatHunter doesn't need to have been
running during the attack:

| Source | Function | Notes |
|---|---|---|
| inode birth time (`stat %W`) | `file_born_ms` | can't be set from userland; falls back to ctime |
| inode change time (`stat %Z`) | `file_changed_ms` | `touch -d` sets mtime but bumps ctime to *now* |
| `/proc/PID/stat` field 22 + `btime` | `proc_started_ms` | kernel-recorded process start, 10 ms precision |
| auth log timestamp | `log_line_ms` | handles syslog (no year) and ISO formats |
| home dir birth / shadow `lastchg` | `account_born` | marked `~` (approximate) when only the day is known |

mtime is never used for the timeline. It's the one clock an attacker controls.
That is also how **timestomping** is detected: a file whose content claims to be
older than the inode itself (`mtime < birth time`) was backdated on purpose.

**Entities** are typed tokens: `ip:203.0.113.99`, `pid:7023`, `port:4444`,
`file:/tmp/.hidden.sh`, `user:th_test_backdoor`. A process also gets its
parent's PID, unless the parent is a supervisor such as `systemd`, `cron` or
`sshd`, because those spawn unrelated things all day.

## Part 2: Correlation (`story_build`)

1. **Shared entities (union-find).** Two events that touch the same PID, port,
   file, IP or non-root user are merged. `user:root` is ignored as a link,
   since it would join everything.
2. **Time (single-linkage clustering).** Events sorted by time are merged when
   neighbours are less than `STORY_WINDOW` (600 s) apart. This is skipped in
   the first `BOOT_GRACE` (300 s) after boot, because every service starts at
   once then and closeness in time proves nothing.
3. **Explainability.** Every union that joined two *different* groups is kept
   (`ST_EDGES`). That is a spanning forest, so the "WHY THESE ARE LINKED"
   section lists the minimum set of reasons that hold the incident together.
4. **A group has to earn the word "incident".** Score =
   `min(tactics,6)×10 + min(entity links,5)×6 + 10 if inside one burst`
   (max 99). Groups under 40 are reported as isolated findings. That is why two
   harmless listeners that started a minute apart are *not* called an attack.

Then `story_render` tells each incident in time order: patient zero (the
earliest event), ATT&CK kill-chain strip, stage reached (ATTEMPT → FOOTHOLD →
ENTRENCHED → EXPANDING → EXFILTRATION → DAMAGE), timeline, plain words, links.

## Part 3: Coordinated Eviction (`story_plan`, `story_run_plan`)

The undo actions of every event in the incident are de-duplicated and sorted
into phases. **The order is the feature:**

| # | Phase | What | Why it must come here |
|---|---|---|---|
| 1 | CUT | firewall-block attacker IPs | otherwise they watch you respond and race you |
| 2 | FREEZE | one `SIGSTOP` sweep over every implicated PID | SIGSTOP can't be caught or ignored: watchdogs can't respawn, implants can't wipe themselves |
| 3 | PRESERVE | copy `/proc/PID/exe`, cmdline, environ, maps, fds | a deleted binary exists only while its process does; after KILL it is gone forever |
| 4 | UPROOT | remove cron lines, quarantine SSH keys and dropped files | if you kill before this, cron/watchdogs bring it back (whack-a-mole) |
| 5 | KILL | one `SIGKILL` sweep, end live sessions from the IP | frozen processes die without a chance to react |
| 6 | LOCK | lock + expire + `nologin` the backdoor accounts | locking never ends sessions already running, so it comes after KILL |
| 7 | VERIFY | wait 5 s, run every action's verify command, re-scan | proves eviction worked; anything back = a missed persistence path |

Safety rules:
- Only members of a scored incident are touched; isolated findings never are.
- The plan is shown first. `EVICT` runs it, `EVICT skip 4 7` leaves steps out,
  and `--dry-run` changes nothing.
- Nothing is deleted. Files are *moved* into the case file (mode 000, restore
  command printed), and accounts are *disabled*, not removed.
- ThreatHunter never flags or kills itself or its parent shells (`self_lineage`).

### Case file

`/var/lib/threathunt/cases/<YYYYmmdd-HHMMSS>/`:
`storyline.txt`, `eviction.log`, `pid-<N>/` (recovered `exe.bin` with mode 400,
cmdline, environ, maps, open files, status), `quarantine/`, and
`MANIFEST.sha256` over all of it.

## The whack-a-mole detector (`story_watch_respawn`)

The original "Run it now" fix still works. But after it runs, ThreatHunter
waits 5 s and checks whether the same file is executing again, or the port is
listening again. If so, it prints **IT CAME BACK**, keeps the finding on the
list, and points to Coordinated Eviction. "Running" means the process's binary
*is* that file, or an interpreter is running it as a script. A `pgrep` that
merely mentions the path doesn't count.

## Honest scope

- Commercial EDRs (CrowdStrike, SentinelOne…) build attack storylines from
  kernel telemetry collected by an agent that was installed *before* the attack.
  ThreatHunter's twist is doing it **agentless and retroactively** from
  forensic timestamps already on disk, in one bash script, and pairing it with
  an ordered, verified eviction.
- A kernel rootkit can lie to `/proc` itself. Correlation can only be as good
  as the evidence the host still tells the truth about.
- Correlation shows *likely* relationships and always prints why. It is triage
  for a human, not a verdict.

## Try it

```bash
sudo scripts/threathunt_test_env_full.sh          # sandbox only!
threathunt story
kill -9 $(pgrep -f ^/tmp/th_test_proc); sleep 3; pgrep -f ^/tmp/th_test_proc   # it's back
sudo threathunt evict
sudo scripts/threathunt_test_env_full.sh --cleanup
```
