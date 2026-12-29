# DotDoctor

CLI tool for Arch Linux and CachyOS diagnostics, system upgrades, and maintenance.

Arch Linux / CachyOS · Python 3.11+ · MIT · [Reference](docs/reference.md) · [Releases](https://github.com/m1tyarch/DotDoctor/releases)

https://github.com/user-attachments/assets/95b6e91f-29d0-471b-8d28-54b76437d8cc

<sub>Illustrative report. Checks depend on your installed tools and configuration.</sub>

## Install

Requires an Arch-based Linux distribution with `pacman`, `systemd`, and Python 3.11+.
Without `pacman`, DotDoctor says so in one line and exits with 3.

### Arch package (recommended)

Installs `/usr/bin/dotdoctor`, Bash/Zsh/Fish completions, and tracks dependencies via `pacman` (see [packaging/aur/README.md](packaging/aur/README.md)):

```bash
git clone https://github.com/m1tyarch/DotDoctor.git
cd DotDoctor/packaging/aur/dotdoctor-git
makepkg -si
```

### Isolated install (`pipx`)

```bash
pipx install git+https://github.com/m1tyarch/DotDoctor.git
```

## Usage

| Command | Behavior | Privileges |
| --- | --- | --- |
| `dotdoctor` | Parallel read-only scan across enabled checks. On TTY, prompts to run upgrades or fixes when findings exist (`[y/N/?]`; `?` shows the plan first). | Regular user |
| `dotdoctor --sysup` (`-u`) | Pre-flight checks → snapshot (`snapper`/`timeshift`) → mirrors → keyring → `paru`/`yay`/`pacman -Syu` → Flatpak → `paccache` → Oh-My-Zsh → `fwupd` → local rebuilds → `.pacnew` and post-flight checks. | `sudo` (cached up front) |
| `dotdoctor --rebuild [NAME]` | [Rebuild stale local projects](#local-rebuilds) or force one by name. Use `--rebuild-all` to force all. | Regular user |
| `dotdoctor --fix` (`-f`) | Interactive remediation (`[y/N/?]`, where `?` shows the exact commands first) for cache, orphans, unused Flatpaks, `.pacnew`, journal, failed units, TRIM, Btrfs scrub, timers and overdue jobs, Arch notices, AUR rebuilds, backups, and missing package files. | `sudo` per action |

Flags:

* `-a`, `--all` — include `PASS` checks in output.
* `-v`, `--verbose` — print detailed findings, package version lists, and per-check timings.
* `-o`, `--only <category>` — run only a check category (`updates`, `security`, `hygiene`, `storage`, `runtime`; repeatable).
* `-d`, `--disable-check <id>` — skip a check for this run (repeatable, e.g. `-d sys.firmware`).
* `-q`, `--quiet` — suppress output when scan passes cleanly.
* `-c`, `--config <path>` — use a specific YAML config file.
* `--json` / `--json-output <path>` — emit structured JSON to stdout or a file.
* `-V`, `--version` — print version and exit.

## Local rebuilds

Register trusted projects by placing one TOML file per component in
`~/.config/dotdoctor/rebuild.d/` (or `$XDG_CONFIG_HOME/dotdoctor/rebuild.d/`).
The filename supplies the name. The first build establishes a baseline.

```bash
dotdoctor --rebuild              # build stale components
dotdoctor --rebuild hyprplane    # force one component
dotdoctor --rebuild-all          # force every registered component
```

A scan reports stale components under `sys.local-rebuild` without executing
recipe commands. After a package update, DotDoctor checks the inputs again
before offering a reboot. When only local builds are pending, `--sysup` runs
them without starting a package transaction. Use `-d sys.local-rebuild` to
skip this integration for a scan or system update.

For Hyprland plugins, copy the [Hyprplane recipe](examples/rebuild.d/hyprplane.toml)
and set `directory` to your checkout. It checks the installed Hyprland ABI,
runs a clean build and CTest, then replaces the library atomically. The current
session keeps using its loaded plugin. An optional [post_install hook](examples/hyprplane/README.md) stages
the tested plugin for automatic verification at the next login.

For other projects, track files such as library binaries, headers or lockfiles.

```toml
# ~/.config/dotdoctor/rebuild.d/my-tool.toml
directory = "~/src/my-tool"
trigger = "files"
files = ["Makefile", "/usr/lib/libexample.so"]
build = [["make", "clean"], ["make"], ["make", "test"]]
artifact = "my-tool"
target = "~/.local/bin/my-tool"
verify = ["./my-tool", "--version"]
```

Only register projects you trust. Their commands run as your user during
updates. See [recipe options and recovery](docs/reference.md#local-rebuilds).

## Checks

Runs up to **27 modular checks** concurrently based on installed tools and configuration:

| Category | Coverage | Tools |
| --- | --- | --- |
| **Updates** | Official packages, AUR, Flatpak, firmware, Oh-My-Zsh, registered local projects | `checkupdates`, `paru`/`yay`, `flatpak`, `fwupdmgr`, `git` |
| **Integrity & Security** | Local DB consistency, signing keyrings, missing package files, unread Arch news, CVEs, foreign library ABI rebuilds | `pacman -Dk`/`-Qkq`, `arch-audit`, `checkrebuild` |
| **Hygiene** | Orphan packages, pacman cache, unused Flatpak runtimes, `.pacnew`/`.pacsave` files, journal disk usage | `pacman`, `paccache`, `flatpak`, `pacdiff`, `journalctl` |
| **Hardware & Storage** | Disk space (`/` and `/boot`), mount capacity/inodes/read-only state, S.M.A.R.T. (cached `sudo` only), TRIM, Btrfs errors & scrub age | `findmnt`, `lsblk`, `smartctl`, `btrfs` |
| **Services & Runtime** | Failed system/user units, maintenance timers, reboot detection (kernel mismatch, `pacman.log`, deleted libraries in `/proc/*/maps`), backup freshness | `systemctl`, `journalctl` |

`sys.backup` is opt-in and omitted unless configured. `sys.network` is reported only when HTTPS connectivity checks fail.

## Automation

```bash
dotdoctor --json                     # structured report to stdout
dotdoctor --json-output report.json  # save report to file
```

JSON fields: `schema_version` (`"1.0"`), `dotdoctor_version`, `profile`, `summary` (`PASS`, `OUTD`, `WARN`, `FAIL`, `SKIP`), `exit_code`, and `results`.

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Clean scan (`PASS`/`SKIP` only), or `--sysup` completed without errors. |
| `1` | One or more `WARN` or `OUTD` findings, or pre-flight network/disk check failed in `--sysup`. |
| `2` | One or more `FAIL` findings, a local rebuild failed, or snapshot/preflight/package transaction failed in `--sysup`. |
| `3` | Configuration error, `sudo` authentication failure/timeout, or no `pacman` (not an Arch-based system). |

## Configuration

Works out of the box with built-in defaults. To customize thresholds, disabled checks, timers, or backup monitoring:

```bash
mkdir -p ~/.config/dotdoctor
cp dotdoctor.example.yml ~/.config/dotdoctor/config.yml
```

Search order: `-c`/`--config` → `DOTDOCTOR_CONFIG` → `$XDG_CONFIG_HOME/dotdoctor/config.yml` (or `.yaml`) → `/etc/dotdoctor/config.yml` (or `.yaml`) → built-in defaults.

## Documentation

* [Reference](docs/reference.md) — check IDs, JSON schema, configuration schema, and backup adapter examples.
* [Example config](dotdoctor.example.yml) — all 27 check IDs and config keys.
* [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md) · [MIT License](LICENSE)
