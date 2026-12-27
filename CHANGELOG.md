# Changelog

All notable changes to this project will be documented in this file.

The format is based on Keep a Changelog and this project follows Semantic Versioning.

## [Unreleased]

### Fixed

- The default Arch keyring timer now accounts for the next scheduled run, with a bounded grace period for randomized scheduling.

### Added

- Interactive fixes can start static timers, retry failed or overdue maintenance jobs, record reviewed Arch notices and rebuild eligible AUR packages.

- Failed AUR upgrades show confirmed package updates. For yay source integrity errors, DotDoctor identifies the affected package and suggests a clean build.

## [0.2.0-beta.3] - 2026-12-19

### Changed

- Stop with one line and exit code 3 on a system without pacman: "DotDoctor
  supports Arch Linux and Arch-based systems; pacman was not found." The audit
  there showed `WARN sys.packages pacman not installed` and other unverified
  rows, which read as problems with a system that has none. `dotdoctor version`
  and `--help` still work.

### Fixed

- Show "Checking for signing-key updates" while `--sysup` looks for a pending
  keyring update, and look in the database the audit just synced. The check
  synced a database of its own with nothing on screen, downloading every
  repository database again: about 10 s of silence after "Mirror refresh" on a
  slow mirror.
- Keep the terminal's progress bar during long steps. Ghostty clears an OSC 9;4
  progress bar that is not updated for about 15 s, and DotDoctor updated it only
  between steps, so it vanished during a package update that took two minutes.
  The audit and `--sysup` now resend the current progress every 5 s.
- Install a pending signing-key update without pacman asking again. After "Update
  everything now?", the keyring step and the upgrade that completes it ran
  without `--noconfirm`, so pacman stopped twice mid-update with its own
  "Proceed with installation? [Y/n]". They now stream like the package step, and
  the summary counts what they upgrade instead of saying "Nothing to update".
- Stop losing Arch news to archlinux.org's rate limit. The audit fetched the feed
  on every run, and the server answers repeated requests with 429 Too Many
  Requests: after a few audits in a row, sys.news said "Arch news could not be
  retrieved". The feed is now reused for 30 minutes, a copy from the last day
  stands in when a fetch fails, and a refusal says "Arch news server is
  rate-limiting requests".
- Wrap the clean-audit summary between values, never inside one. In a narrow
  terminal, "journal 802.6 MiB" split into "journal 802.6" and "MiB" on the next
  line.

## [0.2.0-beta.2] - 2026-12-16

### Changed

- Exit with 1 when the audit or `--fix` leaves a WARN or OUTD finding and no
  FAIL; 0.2.0-beta.1 exited with 0. Scripts that treated any non-zero exit as a
  failure now see warnings and pending updates too; FAIL still exits with 2.

### Fixed

- Count only a completed full upgrade when deciding which Arch news is new. pacman
  logs "starting full system upgrade" before its own question, so declining
  `pacman -Syu` counted as an upgrade and hid older unread notices.
- Say in `docs/reference.md` that prompts default to no; it claimed the update
  and fix prompts default to yes.
- Call a pending reboot "required" after `--sysup` too. The audit and `--fix` said
  "reboot required" while `--sysup` said "System reboot recommended" for the same
  established cause, such as a running kernel whose modules were replaced.
- Stop reporting unreadable Btrfs counters as findings. Without cached sudo
  credentials, sys.btrfs showed `1 Btrfs findings: device statistics unavailable`;
  it is now an unverified WARN, "Btrfs errors and scrubs not verified (root
  privileges required)". Its remediation, "inspect Btrfs findings before starting
  maintenance", is now a command, such as `sudo btrfs scrub start /`.
- Check the invoking user's systemd units under `sudo dotdoctor`. Root has no user
  manager of its own, so every sudo run reported `WARN sys.services failed units not
  verified (user manager unavailable)` and never saw the user's failed units. Under
  sudo, sys.services and `--fix` now reach the invoking user's manager through
  `systemctl --user --machine=<user>@.host`; logged in as root, only system units
  are checked.
- Take a pre-update snapshot only when snapper has a `root` config. With snapper
  installed but not configured, `snapper list-configs` still prints a header and a
  separator row, which counted as a config: `snapper create` then failed and
  `--sysup` aborted the update. Such systems now show `SKIP Pre-update snapshot`
  and update normally.
- Report systemd checks as SKIP "systemd is not running" where systemd is not the
  init system (distrobox, WSL, containers). sys.timers counted each systemctl
  error as a scheduled maintenance finding and showed its raw two-line text, while
  sys.trim put the same text into its message. A failing systemctl call now leaves
  a timer unverified instead of reporting a finding, and its remediation is the
  command `systemctl list-timers --all`.
- Offer fixes only for findings a check established. When a check could not
  verify its result, `--fix` and the post-update fix prompt asked "System reboot
  is required. Reboot the system now?" for an unknown reboot state, offered to
  vacuum a journal that was only partially readable, and asked to reset "0 failed
  systemd units". Such findings now show `SKIP (manual review required)` with
  their commands; findings with concrete targets, such as failed system units
  found beside an unavailable user manager, can still be fixed.
- Ignore swap when deciding whether TRIM is covered. lsblk lists swap as
  `[SWAP]`, which fstrim never trims and no mount option can cover, so with
  Btrfs `discard=async` and zram swap (the CachyOS default) sys.trim still
  demanded an active `fstrim.timer`.
- List only Arch news published after the last full system upgrade. A first
  run reported every item in the feed, some a year old, as unread notices that
  needed review. Without a publication date or an upgrade record in
  `/var/log/pacman.log`, every unread notice is still listed.
- Stop reporting package files a normal user may not read as missing. With
  `/usr/share/polkit-1/rules.d` closed to other users (mode 750, as on Manjaro),
  `pacman -Qkq` lists its systemd rules like missing files, so sys.integrity
  failed and `--fix` offered to reinstall systemd. Such files now pass, with the
  number not readable without root in the message and in `unreadable_files`.
- Show a "Checking system after update" spinner while `--sysup` looks for
  `.pacnew` files and runs its post-update checks. These took about a second
  with nothing on screen, so the upgrade looked stalled just before its summary.
- Give up on the Arch news feed after 3 s instead of 10 s. A stalled connection
  (accepted, but the TLS handshake never completes) held the whole audit for
  about 11 s only to report the news as not retrieved; it now costs about 3 s.
- Stop overlapping audits (a timer run and a manual one) from reporting
  `checkupdates failed`. sys.packages syncs a private database in
  `$XDG_RUNTIME_DIR/dotdoctor` and waits for a concurrent audit within its
  existing 60 s budget.
- Report a failed package database sync as "could not sync package databases".
  checkupdates discards pacman's errors, so the former "database is locked" branch
  could never match, and its advice to remove `/var/lib/pacman/db.lck` named a
  file checkupdates does not use.
- Request sudo authentication immediately when an upgrade starts. Run connectivity,
  disk and maintenance guards afterward, before any system changes, and check
  privileged storage readers once with cached credentials. Authentication failures
  and timeouts stop before checks or transactions.
- Recover successful TRIM runs from trusted systemd journal events when the
  inactive service loses its exit timestamp. Missing history and running/skipped
  jobs stay neutral with no repair offer; real failures and inactive timers
  retain specific warnings. Allow one day of grace around the weekly schedule.
- Remove package-name-based "critical update" labels and premature reboot claims
  from official/AUR update checks and both CLI update flows. Reboot findings remain
  based on installed/running kernel state or an explicit reboot marker.
- Show post-update findings before offering fixes; omit the offer when the fresh
  report has no supported fixes. Correct orphan dry-run flags: pacman rejects
  combining `--nosave` with `--print-format`, so preview with `-Rs` and retain
  `-Rn` only for the approved removal transaction.
- Replace public DNS-port connectivity probes with parallel HTTPS checks and
  bounded DNS resolution; a single unavailable service does not mark the system offline.
- Report unavailable internet once: offline, `sys.network` FAIL replaces the
  separate news and security failures. With `sys.network` disabled, news and
  security still report FAIL as blocked, preserving the cause in JSON.

### Added

- Answer `?` at "Update everything now?" to see the --sysup plan before it starts:
  the snapshot, mirror, package and cleanup commands in order, how much the
  official packages download, the stages skipped, and the undo command when a
  snapshot is taken. Accepting runs exactly that plan.
- Answer `?` at a fix prompt (`[y/N/?]`) to see the exact commands the fix would
  run and one line on what they change, then decide at a plain `[y/N]`; nothing
  runs until you answer `y`. `?` at "Apply fixes for detected issues now?" lists the fixes that will be
  offered. The commands shown and the commands run come from the same plan.
- Filter out passed checks by default to keep diagnostic reports focused on actionable findings; dynamically hide passing items during live audits. Added `--all` (`-a`) option and `show_all` configuration to display all checks.
- Show the complete pacman orphan-removal plan, package versions, additional
  dependencies and estimated space to free before confirmation. Revalidate after
  sudo authentication and remove only the approved set.

### Removed

- The example systemd user timer (`packaging/systemd/`). DotDoctor runs only
  when you start it; it no longer ships a recipe for unattended background audits.

## [0.2.0-beta.1] - 2026-10-11

First GitHub pre-release of the system-maintenance CLI. Python packages and
`dotdoctor version` use the normalized version `0.2.0b1`.

### Migration from the 0.1.0 development MVP

- The `scan` command, `--env`, `--sys`, `--profile`, and development-environment
  profiles are removed. Use `dotdoctor`, `dotdoctor --sysup`, or `dotdoctor --fix`.
- Audit/fix exit code 0 includes WARN, OUTD and neutral SKIP; FAIL returns 2.
  Automation should inspect JSON results for findings and coverage.
- JSON uses `OUTD` for terminal `OLD` and adds `SKIP` for neutral, unverified results.
- Backup monitoring is opt-in through `maintenance.backup`; old configurations
  containing only `disabled_checks` continue to work.

### Added

- Versioned pre-release artifacts with checksums and clean wheel/sdist installation
  checks in CI. The version command reads the package's version constant.
- Arch `dotdoctor-git` packaging recipe with wheel installation, mocked build
  checks, optional system integrations, and submission instructions.
- Live audit results in fixed rows: completed checks show PASS/WARN/FAIL/OLD/SKIP and
  a short finding immediately, while other checks continue in parallel.
- Weekly maintenance checks for signing keys and Arch news, verified backup freshness,
  expected systemd jobs and TRIM, storage health and Btrfs scrub, known vulnerabilities,
  package database consistency, missing files and rebuild candidates.
- YAML configuration for existing backup adapters, expected timers and maintenance intervals.
- Upgrade preflight and postflight checks with explicit news review and keyring recovery.
- Confirmed maintenance actions with checks after completion; unavailable readers
  report findings and absent optional tools may omit checks.

### Fixed

- Authenticate before showing orphan-removal and cleanup progress. Capture command
  output and use noninteractive sudo so password prompts and pacman progress bars
  cannot be overwritten by the spinner; apply the same runner to other cleanups.
- Omit unconfigured backup monitoring and remove the NTP requirement from keyring
  checks. Use neutral SKIP for active timers without completion history and
  advisories without fixed-version data; retain details in verbose/JSON reports
  and keep confirmed failures actionable.
- Distinguish security advisories without fixed-version data from installed
  packages below published fixes; show post-update finding details and review
  commands instead of recommending repeated upgrades.
- Recover timer service completion from the systemd journal when inactive-service
  timestamps are discarded, and allow the keyring timer's weekly randomized delay.
- Show progress during silent TRIM, scrub, timer and backup actions and their
  verification; authenticate sudo outside live displays and reveal command failures.
- Allow Rich 15, used by current Arch packages, alongside Rich 14.
- Allow seven days between tmpfiles cleanup jobs and let configured timers
  override built-in entries by unit and scope without duplicate checks.
- Pass Paru's optional rebuild value as `--rebuild=yes` so `yes` cannot become
  an unintended package target; keep Yay's boolean `--rebuild` syntax.
- Keep sudo credentials alive during Paru upgrades with `--sudoloop`, as for Yay.
- Keep reboot authentication visible outside spinners, bound authentication and
  reboot command waits, and report timeouts without automatically retrying.
- Request reboot after other fixes; keep completion unverified until the next
  boot instead of immediately rescanning or marking the reboot check PASS.
- Explain checkupdates failures with the exit code and command output; report a
  missing fakeroot dependency with its installation command instead of suggesting
  an update workflow that may stop on the same failed check.
- Distinguish failed timer jobs, skipped conditions, failed assertions, and missing
  completion records without claiming unverified jobs succeeded.
- Isolate the configuration-file detection test from the host's `/etc`, so CI
  does not depend on access to protected system directories.
- Redesign the README around installation and everyday use; move detailed
  configuration, command behavior, and limitations into a linked reference.
- Keep the upgrade spinner's animation state across progress refreshes, including
  periods when the command emits no new output.
- Refresh project documentation for the three system-maintenance modes,
  configuration precedence, actual exit codes, live results, and testing limits.
- Remove the privileged kernel journal check from audits and upgrade preflight;
  retain reboot detection without sudo.
- Treat empty AUR queries with exit code 1, fresh firmware metadata with exit code 2,
  and paccache's no-candidates message as normal command outcomes.
- Report unavailable or failed AUR, systemd, Flatpak, journal, firmware, cache and
  Oh-My-Zsh checks honestly instead of returning a clean result.
- Execute the same prepared scan plan used by the CLI progress display.
- Cancel audit process groups on Ctrl+C, including readers blocked on HTTP/DNS;
  exit with code 130 without waiting for the checks' normal timeouts.
- Stop upgrades after snapshot or package transaction failures.
- Recheck findings after auto-fixes instead of treating command success as system health.
- Preserve failed services for diagnosis instead of clearing their failed state.

## [0.1.0] - 2026-07-09

This entry records the original development-environment MVP. Later source changes
replaced those profiles and the `scan` command with the three system-maintenance
modes. This historical entry does not describe the current CLI.
See [README.md](README.md) and the 0.2.0-beta.1 entry above for current behavior.

### Added

- Initial production-style DotDoctor CLI skeleton using Typer + Rich + Pydantic.
- Layered architecture: CLI, application use-case, domain models, infrastructure checks.
- `scan` command with human-readable terminal report and JSON export.
- Exit code strategy:
  - `0`: only PASS
  - `1`: WARN present, no FAIL
  - `2`: FAIL present
  - `3`: DotDoctor runtime/config error
- Built-in checks for:
  - required binaries + minimum versions,
  - PATH integrity,
  - shell config sanity,
  - dev directory permissions.
- YAML config support with `python-dev` and `cpp-dev` profiles.
- Environment overrides (`DOTDOCTOR_CONFIG`, `DOTDOCTOR_DISABLE_CHECKS`).
- Unit and integration tests with edge-case coverage.
- GitHub Actions CI: ruff, black --check, mypy, pytest with coverage gate.
