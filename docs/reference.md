# Reference

[Back to DotDoctor](../README.md)

Detailed behavior for the current system-maintenance CLI. Start with the
[README](../README.md) for installation and everyday commands.

[Commands and reports](#commands-and-reports) · [Configuration](#configuration) ·
[Updates and fixes](#updates-and-fixes) · [Tools](#tools) · [Development](#development)

## Commands and reports

### 1. Diagnostic / Dry-Run Scan (Default)

Run parallel system diagnostic checks:

```bash
dotdoctor
```

The audit starts without changing packages or starting repairs. After reporting,
the default command can offer an update and supported fixes; these start only
after confirmation. Every prompt defaults to no, so Enter declines. The update
and fix prompts read `[y/N/?]`, and `?` answers before anything runs, then asks
again as a plain `[y/N]`:

- At "Update everything now?" it prints the --sysup plan: the snapshot, mirror,
  package and cleanup commands in order, how much the official packages download
  (cached ones count as 0; AUR builds and Flatpak are not counted), the stages
  skipped, and the undo command when a snapshot is taken. Accepting runs exactly
  that plan.
- At "Apply fixes for detected issues now?" it lists the fixes to be offered.
- At a single fix it prints the exact commands and one line on what they change. EOF declines these prompts; redirected input can
still accept actions if it supplies an affirmative answer.

The current CLI has four modes and the `version` subcommand. The former `scan`,
`--env`, `--profile`, `python-dev`, and `cpp-dev` interfaces are no longer supported.

Show expanded details (e.g. all available update package versions):

```bash
dotdoctor -v
```

Show all checks including passed ones:

```bash
dotdoctor -a
# or
dotdoctor --all
```

Export report to JSON:

```bash
dotdoctor --json-output report.json
```

JSON export is implemented for the default command and `--fix`, and contains the
latest scan/fix report. Successful accepted updates are followed by a new scan;
if an accepted update fails, the default command exports its pre-update report
and returns the update failure code. `--sysup` does not export a JSON report.
The top-level report includes `schema_version` (`"1.0"`), `dotdoctor_version`,
`profile` (`"system"`), `exit_code`, an execution `summary` (`{"PASS": ..., "OUTD": ..., "WARN": ..., "FAIL": ..., "SKIP": ...}`),
and an array of `results` with `check_id`, `severity`, `message`, `remediation`,
and `details`; the terminal token `OLD` is serialized as `OUTD`.
See the illustrative [example report](../artifacts/example-report.json).

Disable specific checks:

```bash
dotdoctor --disable-check sys.firmware --disable-check sys.shell-omz
```

Run only specific check categories (`updates`, `security`, `hygiene`, `storage`, `runtime`), or suppress clean output in scheduled jobs:

```bash
dotdoctor --only updates --only security
dotdoctor --quiet --json-output report.json
```

### 2. Comprehensive System Upgrade

Run full sequential system upgrade flow:

```bash
dotdoctor --sysup
```

### 3. Interactive Auto-Fix

Interactively resolve detected system hygiene issues:

```bash
dotdoctor --fix
```

Automated fixes include cleaning pacman package cache (`paccache`), removing unused
Flatpak runtimes, safely vacuuming journal logs, reviewing `.pacnew` files (`pacdiff`),
removing orphan packages, enabling maintenance timers, resetting failed systemd units (`reset-failed`),
initiating overdue Btrfs scrubs, and requesting system reboot when required.
You can also review Arch notices and confirm that you completed the required steps
without starting a system upgrade. This saves only the displayed URLs. The news
check may access archlinux.org during `--fix`. With `checkrebuild` and an AUR helper,
you can review and rebuild flagged foreign packages as a regular user. Prebuilt
`-bin` packages are excluded. DotDoctor rechecks compatibility afterward.

## Local rebuilds

Use `dotdoctor --rebuild`, `dotdoctor --rebuild NAME` or `dotdoctor --rebuild-all`.
See the [setup examples](../README.md#local-rebuilds). Each TOML file in the
user configuration directory under `dotdoctor/rebuild.d/` defines one project.
Use letters, digits, underscores, dots and hyphens for the filename stem.
Start with a letter, digit or underscore.

- `directory` is an absolute checkout path or starts with `~/`.
- `trigger = "files"` requires a nonempty `files` array. Relative paths start
  at the checkout. DotDoctor compares SHA-256 content hashes.
- `trigger = "hyprland-abi"` reads `abiHash` from the installed
  `/usr/bin/Hyprland --version-json`. Optional `files` add extra inputs.
- `build` lists commands in order. Each command is an array of arguments
  executed directly in the checkout. There is no implicit shell expansion.
  `timeout` sets a per-command limit in seconds, defaulting to 1800.
- For one output file, set `artifact` and `target`. The latter must be an
  absolute path or start with `~/`. DotDoctor saves the previous file and
  replaces the target atomically. A failed optional `verify` command or an
  input change during the build restores the previous file or removes a new
  installation. A missing or empty target triggers another build.
- Alternatively, supply an `install` command. Custom command side effects
  have no automatic rollback. Both installation options are optional.

- An optional `post_install` command runs after successful installation,
  verification and an input recheck. A failed hook fails the build and
  restores a managed target. Other hook side effects remain. The executable
  path supports a leading `~/`. DotDoctor passes `DOTDOCTOR_TARGET` and
  `DOTDOCTOR_TARGET_SHA256` for file installs and `DOTDOCTOR_HYPRLAND_ABI`
  for Hyprland triggers. Unused variables are empty. See the
  [Hyprplane example](../examples/hyprplane/README.md).

Changes to the parsed recipe also trigger a rebuild. Unlisted source edits
require a named or forced rebuild. DotDoctor refuses to build as root.
Commands run without interactive input. Inspect the latest `build.log`,
backup `previous` and success `stamp` in
`${XDG_STATE_HOME:-~/.local/state}/dotdoctor/rebuild/NAME/`.
Failed builds remain pending and independent builds continue. A standalone
rebuild returns 2 on failure or unknown name and 0 on success or no work.
The separate `sys.rebuild` check covers foreign packages via `checkrebuild`.

## Configuration

DotDoctor supports YAML-based configuration for disabling checks.

- Example file: [dotdoctor.example.yml](../dotdoctor.example.yml)
- Configuration selection, in order: explicit `--config`, `DOTDOCTOR_CONFIG`,
  then the first existing file from `./dotdoctor.yml`, `./dotdoctor.yaml`,
  `$XDG_CONFIG_HOME/dotdoctor/config.yml`, and `config.yaml` in that directory.
  When `XDG_CONFIG_HOME` is unset, the directory is `~/.config/dotdoctor`.
- With no configuration file, built-in defaults apply. A selected nonexistent
  path also currently falls back to defaults.
- `DOTDOCTOR_DISABLE_CHECKS=sys.firmware,sys.shell-omz` adds to YAML exclusions;
  repeated `--disable-check` options add exclusions for the current invocation.
- YAML also configures maintenance intervals, expected timers, and an existing
  backup adapter.

Example configuration:

```yaml
disabled_checks:
  - sys.firmware
  - sys.shell-omz
```

### Regular maintenance configuration

[dotdoctor.example.yml](../dotdoctor.example.yml) documents the `maintenance`
section. Existing configurations with only `disabled_checks` continue to work.
The three CLI modes are unchanged.

The default audit includes `sys.keyring`, `sys.news`, `sys.timers`,
`sys.trim`, `sys.smart`, `sys.btrfs`, `sys.mounts`, `sys.security`,
`sys.package-db`, `sys.integrity`, and `sys.rebuild` checks when applicable.
Checks are registered according to available tools. For example, `sys.security`
is included only when pacman and arch-audit are installed; `sys.smart` requires
lsblk and smartctl. An omitted check provides no health or security coverage.
`sys.backup` is included only when an adapter is configured. WARN and FAIL identify
actionable findings or concrete checker errors. Missing job history for active
timers and incomplete advisory metadata use neutral SKIP instead of a warning or
an invented PASS. SKIP is counted separately, with details in `-v` and JSON.
`sys.news` lists unread Arch news published after the last full system upgrade
(the last `starting full system upgrade` in `/var/log/pacman.log` followed by a
completed transaction); notices from before it belonged to that upgrade. A declined
`pacman -Syu`, or one with nothing to do, logs no transaction and does not count.
archlinux.org refuses repeated feed requests (429 Too Many Requests), so a fetched
feed is reused for 30 minutes, and when a fetch fails, a copy from the last day
stands in; JSON and `-v` show it as `feed_fetched_at`. Without one, a refusal
reads "Arch news server is rate-limiting requests". Without a publication date or an upgrade
record, every unread notice is listed.
Disabling a maintenance check also removes it from pre/postflight checks; this is
an explicit coverage override. Separate upgrade guards for connectivity and
root/boot disk space still run. Disabling a package-manager audit does not omit
that package manager's update transaction.

`sys.trim` accepts continuous discard, or verifies the last successful periodic
TRIM using systemd service properties and trusted manager events in the journal.
An inactive `fstrim.service` is normal after a completed run; its missing exit
timestamp alone is not a warning. Missing/unreadable history, skipped jobs and
executions in progress produce neutral SKIP with no automatic repair offer.
Known job failures and inactive/failed timers produce WARN with the specific
reason. A verified success older than eight days is overdue: the weekly schedule
has one day of grace for randomized delay and scheduling accuracy. An older
success cannot hide a newer timer trigger with no verified completion.

`sys.security` reads installed-package advisories through
[arch-audit](https://man.archlinux.org/man/arch-audit.1.en). Packages reported below
an advisory's fixed version produce FAIL. Entries with no fixed-version data
produce neutral SKIP and remain unverified: the tracker can be incomplete or outdated,
and those entries alone cannot establish whether the installed version is still
affected. A mixed report remains FAIL when any package is below a fixed version.
Unresolved entries are retained in JSON and verbose reports rather than counted
as PASS. SKIP does not establish that a package is safe or affected.
Use `arch-audit -c` to inspect CVEs and compare with upstream advisories.
After upgrades, actionable findings show check IDs, package details, and review commands;
remaining check findings are displayed separately from completed action counts.
In the default audit's update-and-fix flow, the fresh post-update WARN/FAIL
findings are displayed before any fix offer. A clean or neutral report does not
trigger a fix offer; findings requiring manual review are shown without an offer
unless a supported automatic action is also available.

Connectivity is checked with parallel HTTPS HEAD requests to Arch Linux, AUR and
Flathub, using the system's TLS trust and proxy settings from the environment.
Any HTTPS response,
including a service error or rejected HEAD request, establishes reachability;
individual checks still report failures of their own services. A successful probe
returns immediately. All probes share a 1.5-second deadline, with a separate
process limit of 2.5 seconds including startup and blocked DNS resolution. Public
DNS servers on port 53 are not used as connectivity tests.

When none of the HTTPS probes establishes connectivity, `sys.network` reports
FAIL and network-dependent checks, including `sys.news` and `sys.security`, are
omitted until connectivity is restored. Network checks start alongside the probe;
offline, their commands are stopped and nothing they fetched enters the report.
If `sys.network` is disabled, `sys.news` and `sys.security` instead report FAIL
with the network cause, so an audit without internet never looks clean. Their JSON
results then include `verified: false` and `blocked_by: sys.network`; they
establish no news or security findings. Local checks continue to run.

Before orphan removal, DotDoctor queries the current orphan list and asks pacman
for a read-only recursive removal plan using `-Rs --print-format`. It shows every
package and version, marks additional dependencies and estimates the space to
free from installed package sizes. This estimate may differ from actual freed
filesystem space. An unreadable or invalid plan prevents removal.
After confirmation and sudo authentication, the plan is read again. Changes to
its targets, versions or sizes stop the action and require another review.
The approved package set is removed with `-Rn`, without recursively adding new
dependencies, and the orphan check runs again afterward.
The preview omits `--nosave`, which pacman does not allow with `--print-format`;
this flag affects configuration-file handling during deletion, not the package set.

Reboot detection (`sys.reboot`) compares the running kernel version with installed
module directories, inspects `pacman.log` since boot for critical system package upgrades
(e.g., mesa, vulkan, nvidia, glibc, systemd), checks running processes for unlinked/deleted
critical shared libraries, and checks explicit reboot markers. Pending official/AUR
updates are reported as OLD without claiming that a reboot is already required. After an update,
confirmed reboot findings remain visible and the default/sysup flow offers a reboot prompt.

The kernel comparison reads module directories without sudo. Kernel journal
scanning has been removed from audits and upgrade preflight checks.

Backups are **not configured automatically**. Monitoring is opt-in: without a
configured adapter, `sys.backup` is omitted from audits, fix mode and upgrade
preflight. Leave `maintenance.backup: null` to keep it disabled.
To monitor an existing job:

```yaml
maintenance:
  backup:
    service: backup.service
    scope: user
    max_age_days: 7
    required_before_upgrade: true
    status_command: [/home/you/bin/backup-status]
```

The read-only status command is an argument array, executed without a shell or stdin.
It must query the backup destination using your existing tool and emit JSON such as:

```json
{"completed_at": "2026-10-05T12:00:00+02:00", "verified": true}
```

`completed_at` is an ISO timestamp with a timezone or a Unix timestamp. `verified`
must be the boolean `true` for a completed, verified copy. A recent service execution
alone is insufficient. With `required_before_upgrade: true`, unavailable, unverified,
failed, or stale backups block upgrades. DotDoctor does not assume a backup service
name, choose a destination, or invent a successful copy.

Additional expected timers can be configured with `unit`, `scope`, and `max_age_days`.
The built-in `systemd-tmpfiles-clean.timer` has a seven-day freshness limit;
`archlinux-keyring-wkd-sync.timer` has a fifteen-day limit (weekly schedule plus
up to one week of randomized delay) and is expected when
pacman is available and archlinux-keyring is configured. For the default keyring
timer only, a verified success older than fifteen days is accepted while the active
timer has a run scheduled within seven days and no later than day 22 after that
success. A custom limit always takes precedence. Their triggered services
are checked too. Other timers are checked only when listed in the configuration.
Configured timers override built-in entries with the same `(unit, scope)`,
including their freshness limit, and are checked once. Entries with the same
unit name in different scopes remain separate checks.

Systemd can unload an inactive service and discard its last execution timestamps.
When that happens, DotDoctor checks the latest relevant manager event in the
journal for a successful service completion, using systemd's stable
[message identifiers](https://github.com/systemd/systemd/blob/main/src/systemd/sd-messages.h).
A later failure, skipped job, or unfinished start cannot be replaced by an older
success. Missing or unreadable completion history for an active timer uses neutral
SKIP; an enabled timer or a recorded trigger alone does not prove its service
succeeded. Confirmed failures, inactive expected timers and overdue verified jobs
remain WARN. A normal condition-based skip or a job still running does not produce
a warning. An expected unit that is not loaded remains a finding; when systemctl
itself fails, the timer is unverified (WARN with `verified: false`), not a finding.

Without systemd as the init system (no `/run/systemd/system`, as in distrobox, WSL
or a plain container), `sys.services`, `sys.timers` and `sys.trim` report neutral
SKIP "systemd is not running" instead of querying systemctl.

Orphan removal, cache cleanup, Flatpak runtime removal, journal cleanup, TRIM,
scrub, timer and backup fixes show the current action. The longer maintenance
checks also show their result-checking stage.
Interactive terminals animate a dot spinner while a command waits, even
when it produces no output. Pipes, dumb terminals, and animation opt-outs show
static stage messages. Sudo authentication happens outside the spinner; commands
inside it use noninteractive sudo and captured output so package-manager progress
cannot overwrite the spinner. Command failures are displayed after the spinner
stops; interactive `pacdiff` runs directly in the terminal.
A successful command is followed by a recheck
before the finding can become PASS. In particular, starting the existing TRIM
service waits for its work to finish and can take a minute or longer.

`--fix` asks separately before enabling expected timers, starting the existing TRIM
service, running a configured backup, scrubbing an overdue Btrfs filesystem, or
reinstalling selected official packages through a full upgrade. These new actions
default to **no** and are rechecked before receiving PASS. Failed services require
manual diagnosis; resetting the failure marker is not treated as a repair.
DotDoctor starts inactive static or enabled timers and enables disabled timers.
For an active timer with a failed or overdue job, it offers a one-time start of
the matching service when it is the only trigger and is inactive or failed.
It shows the commands before confirmation and rechecks the timers afterward.
Findings distinguish a failed job, a
condition-based skip, an assertion failure, and missing completion records.
An unverified or condition-skipped job uses SKIP; it is not counted as a successful
run and does not offer an automatic fix. Enabling a timer can complete as DONE
while its service history remains unverified.

Reboot is offered after other fixes and defaults to no. Sudo authentication runs
without a spinner, inherits the terminal, and has a 120-second timeout. The reboot
request is noninteractive and has a 15-second timeout. A successful request ends
the fix flow; `sys.reboot` stays WARN with `reboot_requested: true` until a later
audit verifies the running kernel. A timeout does not prove that the request was
rejected; inspect `systemctl list-jobs` before retrying. DotDoctor never forces a reboot.

### Frequency and limits

- TRIM is due after seven days; an applicable continuous discard configuration also
  satisfies the check. Encryption/discard policy is never changed automatically.
- Btrfs scrub is due after 30 days by default. Scans read saved scrub status and device
  counters; they never start scrub or SMART self-tests. Scrub targets are deduplicated
  by filesystem identity. Device error history requires review; uncorrectable scrub
  errors and current SMART failures block upgrades rather than trigger repair. Counters and
  scrub status need root (`sudo -n` in a user audit); when they cannot be read,
  sys.btrfs is an unverified WARN, never a finding.
- Package file checks use `pacman -Qk`, not a full-content hash scan. `pacman -Dk`
  checks local database consistency. Both have bounded execution times.
- Security coverage is limited to Arch Security Tracker, including issues without
  an available fix. It does not cover all AUR, Flatpak, or third-party software.
- Snapshot coverage and backup restorability still depend on their configuration.
  A clean report describes performed checks, not a guarantee against all failures.
- `sys.keyring` checks installed keyring files. NTP configuration is not checked; it does
  not independently verify all package signatures. Package transactions enforce
  signature verification.
- The initial connectivity probe uses TCP port 53 on external DNS servers;
  filtering those connections can prevent updates despite working HTTPS access.
- Cancellation of audit process groups is tested separately from cancellation of
  package transactions. Do not assume that interrupting an upgrade rolls it back.

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | All checks clean (`PASS` / `SKIP`); or update completed with zero errors. |
| `1` | One or more checks returned `WARN` or `OUTD`; or pre-flight network/disk check failed. |
| `2` | One or more checks returned `FAIL`; or pre-update snapshot or package transaction failed; or CLI arguments invalid. |
| `3` | Configuration file not found, YAML parsing/validation error, `sudo` authentication timed out / failed, or `pacman` not found (not an Arch-based system). |
| `130` | Interrupted with Ctrl+C. |

An update accepted from the default command preserves its failure code. Use JSON
findings to distinguish warnings from a clean report; a zero exit code does not
mean that every possible check was performed. Unexpected uncaught exceptions are
not converted into a uniform configuration/runtime-error code.

### Terminal behavior

On an interactive terminal, pending checks use a dot spinner. Completed checks
show their actual status and a single-line result without changing row order;
long text is truncated during progress and the final report supplies details.
`NO_ANIMATION=1`, `DOTDOCTOR_NO_ANIMATION=1`, or `NO_COLOR=1` disables live audit
progress. Piped output and dumb terminals also use the static final report.

## Updates and fixes

`--sysup` first audits update-related checks. If it finds no updates and no FAIL,
it prints any warnings and exits without running the upgrade sequence. Package
transactions currently use noninteractive confirmation flags; read the audit
findings before starting an upgrade.

After accepting the default audit's update offer, sudo authentication is the first
operation in the upgrade sequence. Connectivity, disk capacity and maintenance
preflight checks run after authentication and before snapshots, mirrors or package
transactions. Storage readers use the cached credentials in that single preflight
pass. Password entry inherits the terminal with no live progress display around it;
failed or timed-out authentication stops the sequence with exit code 3.
After authentication, transient progress identifies connectivity, disk and
maintenance checks. It closes before displaying findings or asking for news review.

DotDoctor selects commands for each package manager:

| Manager | Full upgrade | Confirmed rebuild |
| --- | --- | --- |
| pacman | `sudo pacman -Syu --noconfirm` | Not available |
| paru | `paru -Syu --noconfirm --sudoloop` | `paru -S --rebuild=yes -- <package>` |
| yay | `yay -Syu --noconfirm --sudoloop --answerclean None --answerdiff None` | `yay -S --rebuild -- <package>` |

AUR helpers run as the current user and invoke sudo for privileged operations.
Their `--sudoloop` keeps cached sudo credentials alive during long builds.
Yay's clean/diff answers are not passed to Paru or pacman. Paru's optional
rebuild value must be joined with `=`; a separate `yes` becomes a package target.
See the upstream [Paru parser](https://github.com/Morganamilo/paru/blob/master/src/command_line.rs)
and [Yay manual](https://github.com/Jguer/yay/blob/next/doc/yay.8).
Confirmed rebuilds inherit the terminal for package review and prompts.
Noninteractive upgrades can still fail on conflicts; DotDoctor reports the
failure without forcing conflict resolution or weakening signature checks.

Each scan builds one task plan for both progress and execution. Failed commands,
timeouts, inaccessible managers, and unsupported output produce a finding rather
than PASS. A detected failed service remains FAIL even if another manager
cannot be queried. Read-only command cancellation is scoped to the audit; upgrade
transactions and interactive fixes use their existing execution paths.

- Pre-update system snapshot creation when Snapper or Timeshift is available.
- Strict subprocess exit code handling (`pacman`, `yay`/`paru`, `flatpak`, `fwupdmgr`).
- On a failed AUR upgrade, DotDoctor counts distinct upgrades in completed pacman transactions logged during the step. It shows a total when the audit package list matches the confirmed upgrades and identified failures. A partial yay update with a recognized source integrity error shows WARN and stops with exit code 2. Retry a clean build for the affected package only. If validation still fails, check the AUR package and upstream source before retrying.
- Distinguishes AUR out-of-date flagged packages from installable updates.
- Mirror fallback is attempted when package sync fails with mirror/network symptoms.
- Connectivity and unrecovered mirror failures return `1`; other failed or blocked
  upgrade steps return `2`. See the [exit-code table](#exit-codes).
- A failed pre-update snapshot or blocking maintenance finding aborts the update.
- Unread Arch notices require explicit confirmation (default: no); acceptance is
  stored in `$XDG_STATE_HOME/dotdoctor/maintenance.json`, or
  `~/.local/state/dotdoctor/maintenance.json`. Scanning never acknowledges notices.
- Available keyring updates are installed before the full system upgrade. A known
  signature/trust failure gets one keyring recovery attempt. Signature verification
  is never disabled. A synchronized package database is followed immediately by
  `pacman -Su`; failures stop the remaining workflow.
- Read-only privileged checks use `sudo -n` and never prompt for a password. Upgrade
  preflight checks run with sudo credentials already cached, before any transaction.
- Missing package files, database consistency, vulnerabilities, and rebuild findings are
  checked again after updating. A confirmed rebuild is checked again afterward.

## Tools

- Python `>=3.11`
- Linux environment (primarily Arch Linux / CachyOS)
- System tools (used dynamically when available):
	- `checkupdates` and its `fakeroot` dependency
	- `paru` or `yay`
	- `pacman-contrib` (`paccache`, `pacdiff`)
	- `flatpak`
	- `fwupdmgr`
	- `cachyos-rate-mirrors` or `reflector`
	- `snapper` with a `root` config, or `timeshift`
	- `smartmontools` (`smartctl`) for physical disk health
	- `arch-audit` for Arch Security Tracker advisories
	- `rebuild-detector` (`checkrebuild`) for foreign package compatibility
	- `btrfs-progs` when Btrfs filesystems are mounted

## Development

Run tests:

```bash
.venv/bin/pytest -v
```

The [contributing guide](../CONTRIBUTING.md) lists all local checks and safe testing
rules. GitHub Actions currently runs Ruff, Black, mypy, and tests on Python 3.11,
with a coverage threshold of 75%. It also builds wheel and sdist artifacts and
installs each in a fresh environment to verify dependencies, imports, help and
version. Run `python scripts/verify_distributions.py dist/*.whl dist/*.tar.gz`
after `python -m build` to repeat the artifact checks locally.

### Source layout

- `src/dotdoctor/domain`: Models, context, configuration schema
- `src/dotdoctor/application`: System audit/update orchestrators, maintenance checks, interactive auto-fixer
- `src/dotdoctor/infrastructure`: Configuration loader, bounded command readers, audit process cancellation, maintenance state and isolated news fetching
- `src/dotdoctor/cli`: Typer application, theme design tokens, terminal renderer
- `tests/`: Unit and integration test suites
