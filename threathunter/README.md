# ThreatHunter

A combined system health / driver / intrusion-sign checker with a terminal
dashboard (and an optional whiptail/dialog GUI). Read-only by default; nothing
that changes the system runs without an explicit menu choice and confirmation.

## Features

> **Note:** A whiptail/dialog-based GUI front end is under development and is
> present in the code but not yet wired into the default entry point. The default
> run uses the terminal dashboard.

- **Health**: disk, memory, CPU load, network reachability, key services, uptime
- **Drivers**: PCI devices without a driver, kernel module load failures, missing firmware
- **Intrusion signs**: failed logins, listening ports, outbound connections, logged-in
  users, processes running from `/tmp` or `/dev/shm`, user-account/privilege checks,
  recent login history
- **Terminal dashboard** with a Pac-Man-style progress bar and color-coded findings
- **Findings picker**: select a flagged issue to view or run its suggested fix
  (sudo-gated, with confirmation)
- **Plain-text fallback menu** when no whiptail/dialog is installed
- **Logging** to `~/.threathunt.log`

## Usage

```bash
threathunt                 # live terminal dashboard
threathunt --all           # run everything, non-interactive, print summary
threathunt health|drivers|intrusion [--all]
threathunt --no-gui        # force plain text menu
threathunt --install       # copy to /usr/local/bin/threathunt
```

Dashboard keys: `M` menu · `R` run full scan · `Q` quit.
In menus: type a number + Enter. Textbox screens: Tab then Enter (or Esc) to close.

## Requirements

- bash, coreutils, procps, iproute2, util-linux, systemd
- Optional (GUI): `whiptail` or `dialog` (`sudo pacman -S libnewt` / `dialog`)
- Optional: `pciutils`, `inetutils`, `curl`, `lsof`

## Where to store the script (run natively)

Store the script in a directory on your `PATH` so you can invoke it as `threathunt`
from anywhere:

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
./threathunt.sh --all      # non-interactive full scan
```

## Threat simulation (testing only)

`threathunt_test_env.sh` creates simulated threats (UID-0 clone, /tmp process,
uncommon port, empty-password account) and `--cleanup` removes them.
**Use only in a VM/container.**

## Repository layout

```
src/threathunt.sh                  # main script (terminal dashboard + checks)
scripts/threathunt_test_env.sh     # basic threat simulator (UID-0, /tmp, port, empty pw)
scripts/threathunt_test_env_full.sh # extended threat sim (failed logins, cron, SSH backdoor, ...)
scripts/threathunt_demo.sh         # one-command showcase runner
scripts/threathunt_sandbox_setup.sh # creates an isolated Debian container (systemd-nspawn)
config/threathunt-sandbox.nspawn   # container config for /etc/systemd/nspawn/
README.md
```

## Demo / Sandbox

A one-command showcase script is included:

```bash
sudo ./scripts/threathunt_demo.sh              # full automated demo
sudo ./scripts/threathunt_demo.sh --interactive # boot container for manual demo
sudo ./scripts/threathunt_demo.sh --sync        # sync latest threathunt.sh into container
```

`threathunt_sandbox_setup.sh` creates an isolated Debian container (systemd-nspawn).
`threathunt_test_env.sh` / `threathunt_test_env_full.sh` simulate threats for testing
(UID-0 clone, /tmp process, uncommon port, failed logins, etc.) and `--cleanup`
removes them. **Use only in a VM or container.**

## License

MIT
```
