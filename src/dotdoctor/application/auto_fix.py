import functools
import os
import re
import shlex
import shutil
import subprocess
import sys
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass

import typer
from rich.console import Console
from rich.live import Live
from rich.markup import escape
from rich.spinner import Spinner
from rich.table import Table
from rich.text import Text

from dotdoctor.application.check_common import detect_aur_helper, rebuild_command
from dotdoctor.application.maintenance import PACKAGE_RE, MaintenanceChecks
from dotdoctor.cli.prompt import ask
from dotdoctor.cli.theme import GAP, INDENT, STATUS_WIDTH, format_status_line
from dotdoctor.domain.config import DotDoctorConfig
from dotdoctor.domain.context import ScanContext
from dotdoctor.domain.models import CheckResult, ScanReport, Severity
from dotdoctor.infrastructure.maintenance import MaintenanceState, user_manager_command


@dataclass
class FixOutcome:
    changed: bool
    note: str


@dataclass(frozen=True)
class RemovalPackage:
    name: str
    version: str
    size: int


@dataclass(frozen=True)
class OrphanRemovalPlan:
    targets: tuple[str, ...]
    packages: tuple[RemovalPackage, ...]


@dataclass(frozen=True)
class _FixSpec:
    handler_name: str
    label: str
    static_prompt: str | None = None
    actionable_key: str | None = None
    targets_key: str | None = None
    maintenance_managed: bool = False
    # One sentence for `?`: what the commands change, in plain words.
    effect: str | None = None


_FIX_SPECS: dict[str, _FixSpec] = {
    "sys.orphans": _FixSpec("_fix_sys_orphans", "Removing orphan packages"),
    "sys.cache": _FixSpec(
        "_fix_sys_cache",
        "Cleaning pacman package cache",
        static_prompt="Pacman cache can be reclaimed. Clean cache now?",
        effect="Deletes old cached package files; installed packages stay as they are.",
    ),
    "sys.flatpak-unused": _FixSpec(
        "_fix_sys_flatpak_unused",
        "Removing unused Flatpak runtimes",
        effect="Removes runtimes that no installed application uses.",
    ),
    "sys.pacnew": _FixSpec(
        "_fix_sys_pacnew",
        "Reviewing .pacnew files with pacdiff",
        effect="Opens pacdiff for each file; nothing changes until you choose.",
    ),
    "sys.journal": _FixSpec(
        "_fix_sys_journal",
        "Vacuuming systemd journal logs to 1G",
        static_prompt="Systemd journal size is large. Vacuum journal logs to 1G now?",
        effect="Deletes the oldest archived logs until 1G remains.",
    ),
    "sys.reboot": _FixSpec(
        "_fix_sys_reboot",
        "Initiating system reboot",
        static_prompt="System reboot is required. Reboot the system now?",
        effect="Restarts the computer now; save open work first.",
    ),
    "sys.services": _FixSpec(
        "_fix_sys_services",
        "Resetting failed systemd services",
        actionable_key="failed_units",
        targets_key="failed_units",
        effect="Clears the failed state; the units are not started again.",
    ),
    "sys.disk": _FixSpec(
        "_fix_sys_disk",
        "Cleaning package cache and journal logs",
        static_prompt="Disk space is low. Clean package cache and journal logs now?",
        effect="Deletes old cached packages and the oldest archived logs.",
    ),
    "sys.trim": _FixSpec(
        "_fix_maintenance",
        "Remediating sys.trim",
        static_prompt="Enable weekly TRIM and run the existing fstrim service now?",
        actionable_key="actionable",
        maintenance_managed=True,
        effect="Turns on weekly TRIM and trims supported filesystems once now.",
    ),
    "sys.btrfs": _FixSpec(
        "_fix_maintenance",
        "Remediating sys.btrfs",
        static_prompt="Start overdue Btrfs scrubs now? This may take a long time.",
        actionable_key="scrub_targets",
        targets_key="scrub_targets",
        maintenance_managed=True,
        effect="Reads and verifies all data; the filesystem stays usable meanwhile.",
    ),
    "sys.rebuild": _FixSpec(
        "_fix_rebuild",
        "Rebuilding foreign packages",
        static_prompt="Review and rebuild the listed AUR packages?",
        maintenance_managed=True,
        targets_key="rebuild_packages",
        effect="Opens the AUR helper for review, then checks library compatibility again.",
    ),
    "sys.news": _FixSpec(
        "_fix_news",
        "Recording reviewed Arch notices",
        static_prompt="Have you read these notices and completed any required steps?",
        actionable_key="notices",
        maintenance_managed=True,
        targets_key="notices",
        effect="Saves the displayed notices as reviewed on this machine.",
    ),
    "sys.timers": _FixSpec(
        "_fix_maintenance",
        "Remediating sys.timers",
        static_prompt="Apply the listed maintenance timer actions?",
        actionable_key="timers",
        targets_key="timers",
        maintenance_managed=True,
        effect="Starts inactive timers or runs failed and overdue jobs once, then checks again.",
    ),
    "sys.backup": _FixSpec(
        "_fix_maintenance",
        "Remediating sys.backup",
        static_prompt="Run the configured backup service now?",
        maintenance_managed=True,
        effect="Starts the configured backup service.",
    ),
    "sys.integrity": _FixSpec(
        "_fix_maintenance",
        "Remediating sys.integrity",
        static_prompt="Reinstall the listed official packages with a full system upgrade?",
        actionable_key="reinstall_packages",
        targets_key="reinstall_packages",
        maintenance_managed=True,
        effect="Runs the full --sysup flow, which also reinstalls the listed packages.",
    ),
}


_UNIT_NAME_RE = re.compile(r"^[a-zA-Z0-9_\.\@\-\:\\]+$")


class InteractiveAutoFixer:
    """Interactive auto-fix orchestrator for system hygiene WARN/FAIL findings."""

    def __init__(self, console: Console, config: DotDoctorConfig | None = None) -> None:
        self._console = console
        self.config = config or DotDoctorConfig()

    def apply(self, report: ScanReport, context: ScanContext) -> ScanReport:
        results = list(report.results)
        changed_any = False
        had_issues = False

        # Finish hygiene actions before requesting a reboot, while preserving
        # the original order of results in the report.
        action_order = sorted(
            range(len(results)), key=lambda index: results[index].check_id == "sys.reboot"
        )
        for index in action_order:
            result = results[index]
            if result.severity in {Severity.PASS, Severity.OUTD, Severity.SKIP}:
                continue

            had_issues = True

            fix_handler = self._resolve_fix_handler(result.check_id)
            if fix_handler is None or not self.can_fix(result):
                for line in format_status_line("SKIP", result.check_id, "(manual review required)"):
                    self._console.print(line)
                continue

            for target in self._action_targets(result):
                self._console.print(f"        {target}", markup=False)

            prompt = self._build_prompt_message(result)

            try:
                # Orphans require a fresh pacman transaction preview before
                # their own confirmation, which the handler presents.
                should_fix = result.check_id == "sys.orphans" or ask(
                    prompt, explain=functools.partial(self._explain, result)
                )
            except (typer.Abort, Exception):
                self._console.print("[dim]Skipped by user.[/dim]")
                continue

            if not should_fix:
                self._console.print("[dim]Skipped by user.[/dim]")
                continue

            try:
                # Handlers own progress: authentication and interactive tools
                # must never inherit a terminal being redrawn by a spinner.
                outcome = fix_handler(context, result)
            except (OSError, subprocess.SubprocessError) as exc:
                self._console.print(f"[red]Auto-fix failed:[/red] {escape(str(exc))}")
                continue

            if result.check_id == "sys.reboot":
                # An accepted reboot request is not evidence that the next
                # kernel has booted. Do not recheck or run more repairs here.
                if outcome.changed:
                    results[index] = CheckResult(
                        check_id=result.check_id,
                        severity=Severity.WARN,
                        message="reboot requested; completion must be verified after the next boot",
                        details={**result.details, "reboot_requested": True, "verified": False},
                    )
                for line in format_status_line(
                    "DONE" if outcome.changed else "WARN", result.check_id, outcome.note
                ):
                    self._console.print(line)
                return ScanReport(profile=report.profile, results=results)

            if outcome.changed:
                if result.check_id in {"sys.trim", "sys.btrfs", "sys.timers", "sys.backup"}:
                    with self._maintenance_progress(
                        f"Checking {result.check_id} after maintenance"
                    ):
                        verified = self._verify(result, context)
                else:
                    verified = self._verify(result, context)
                results[index] = verified
                if verified.severity == Severity.SKIP:
                    if result.check_id in {"sys.news", "sys.rebuild"}:
                        for line in format_status_line("SKIP", result.check_id, verified.message):
                            self._console.print(line)
                        continue
                    changed_any = True
                    for line in format_status_line(
                        "DONE", result.check_id, "(action completed; execution history unverified)"
                    ):
                        self._console.print(line)
                    continue
                if verified.severity != Severity.PASS:
                    for line in format_status_line(
                        "WARN", result.check_id, "(action completed; findings remain)"
                    ):
                        self._console.print(line)
                    continue
                changed_any = True
                for line in format_status_line("DONE", result.check_id, outcome.note):
                    self._console.print(line)
                results[index] = CheckResult(
                    check_id=result.check_id,
                    severity=Severity.PASS,
                    message=f"Auto-fixed: {outcome.note} {verified.message}",
                    remediation=None,
                    details={**verified.details, "auto_fixed": True},
                )
            else:
                note_str = escape(outcome.note)
                self._console.print(
                    f"[yellow]No changes applied[/yellow] for {result.check_id}: {note_str}"
                )

        if not had_issues:
            if any(r.severity is Severity.OUTD for r in results):
                self._console.print(
                    "[dim]No issues found. To update packages, run dotdoctor --sysup.[/dim]"
                )
            else:
                self._console.print("[dim]Nothing to fix.[/dim]")
        elif changed_any:
            self._console.print("[dim]Auto-fix phase completed.[/dim]")
        return ScanReport(profile=report.profile, results=results)

    def _verify(self, result: CheckResult, context: ScanContext) -> CheckResult:
        ids = frozenset({result.check_id})
        spec = _FIX_SPECS.get(result.check_id)
        if spec is not None and spec.maintenance_managed:
            checks = MaintenanceChecks(self.config).run(context, ids)
        else:
            from dotdoctor.application.system_update import SystemDryRunService

            checks = (
                SystemDryRunService(config=self.config).run(context, include_checks=ids).results
            )
        if checks:
            return checks[0]
        return CheckResult(
            check_id=result.check_id,
            severity=Severity.WARN,
            message="Action completed; unable to verify the result.",
            details={"verified": False},
        )

    def _resolve_fix_handler(
        self,
        check_id: str,
    ) -> Callable[[ScanContext, CheckResult], FixOutcome] | None:
        spec = _FIX_SPECS.get(check_id)
        if spec is None:
            return None
        handler: Callable[[ScanContext, CheckResult], FixOutcome] = getattr(self, spec.handler_name)
        return handler

    def _resolve_action_label(self, check_id: str) -> str:
        spec = _FIX_SPECS.get(check_id)
        return spec.label if spec is not None else f"Remediating {check_id}"

    def _build_prompt_message(self, result: CheckResult) -> str:
        spec = _FIX_SPECS.get(result.check_id)
        if result.check_id == "sys.cache":
            saved = result.details.get("saved")
            if result.details.get("keep_versions") == 1:
                suffix = f" ({saved} reclaimable)" if saved else ""
                return f"Pacman cache exceeds 5 GiB. Keep only 1 package version{suffix}?"
            if result.details.get("uninstalled_only"):
                suffix = f" ({saved} reclaimable)" if saved else ""
                return f"Pacman cache has uninstalled packages{suffix}. Clean them now?"
        if spec is not None and spec.static_prompt is not None:
            return spec.static_prompt

        if result.check_id == "sys.flatpak-unused":
            count = result.details.get("unused_count", 0)
            noun = "runtime" if count == 1 else "runtimes"
            return f"Unused Flatpak {noun} detected ({count}). Remove unused runtimes now?"

        if result.check_id == "sys.pacnew":
            files = result.details.get("files", [])
            count = len(files)
            noun = "file" if count == 1 else "files"
            return f"{count} .pacnew {noun} detected. Review and merge with pacdiff now?"

        if result.check_id == "sys.services":
            failed = result.details.get("failed_units", [])
            count = len(failed)
            noun = "unit" if count == 1 else "units"
            return f"{count} failed systemd {noun} detected. Reset failed services now?"

        return f"Issue found in {result.check_id}. Try automated remediation if available?"

    def _fix_rebuild(self, context: ScanContext, result: CheckResult) -> FixOutcome:
        commands = self._planned_commands(result)
        for command, label in commands:
            completed = subprocess.run(command, check=False)
            if completed.returncode:
                return FixOutcome(False, f"{label} failed (exit={completed.returncode}).")
        return FixOutcome(bool(commands), "Rebuild commands completed.")

    def _fix_news(self, context: ScanContext, result: CheckResult) -> FixOutcome:
        try:
            MaintenanceState().acknowledge_news([item["url"] for item in result.details["notices"]])
        except ValueError as exc:
            return FixOutcome(False, f"Could not save reviewed notices: {exc}")
        return FixOutcome(True, "Recorded reviewed Arch notices.")

    def _fix_sys_orphans(self, context: ScanContext, result: CheckResult) -> FixOutcome:
        if shutil.which("pacman") is None:
            return FixOutcome(changed=False, note="pacman is not installed.")

        try:
            plan = self._read_orphan_plan()
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            return FixOutcome(False, f"Unable to prepare removal plan: {exc}")
        if not plan.packages:
            return FixOutcome(changed=False, note="No orphan packages to remove.")

        from dotdoctor.application.system_update import _format_bytes

        count = len(plan.packages)
        noun = "package" if count == 1 else "packages"
        size = _format_bytes(sum(package.size for package in plan.packages))
        for line in format_status_line("", f"Removal plan: {count} {noun} · ~{size} to free"):
            self._console.print(line)
        for package in plan.packages:
            dependency = " (dependency)" if package.name not in plan.targets else ""
            for line in format_status_line("", f"{package.name} {package.version}{dependency}"):
                self._console.print(line)
        try:
            prompt = (
                "Remove this package now?" if count == 1 else f"Remove these {count} packages now?"
            )
            if not typer.confirm(prompt, default=False):
                return FixOutcome(False, "Removal declined.")
        except (typer.Abort, EOFError):
            return FixOutcome(False, "Removal declined.")

        def revalidate() -> FixOutcome | None:
            try:
                if self._read_orphan_plan() == plan:
                    return None
                return FixOutcome(
                    False, "Removal plan changed; run dotdoctor --fix to review again."
                )
            except (OSError, ValueError, subprocess.SubprocessError) as exc:
                return FixOutcome(False, f"Unable to verify removal plan: {exc}")

        # The preview resolves -s recursively. Execute the exact approved set
        # without -s, so pacman cannot silently add newly removable dependencies.
        cmd = ["sudo", "pacman", "-Rn", "--noconfirm", "--", *[p.name for p in plan.packages]]
        outcome = self._run_maintenance_commands(
            [(cmd, self._resolve_action_label(result.check_id))], preflight=revalidate
        )
        if outcome.changed:
            return FixOutcome(changed=True, note=f"Removed {count} {noun} from the approved plan.")
        return outcome

    @staticmethod
    def _read_orphan_plan() -> OrphanRemovalPlan:
        def read(command: list[str]) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                command,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
                timeout=15,
                env={**os.environ, "LC_ALL": "C"},
            )

        query = read(["pacman", "-Qtdq"])
        if query.returncode == 1 and not query.stdout.strip() and not query.stderr.strip():
            return OrphanRemovalPlan((), ())
        if query.returncode:
            raise ValueError(query.stderr.strip() or "pacman orphan query failed")
        targets = tuple(sorted(set(query.stdout.split())))
        if not targets:
            return OrphanRemovalPlan((), ())
        if any(not PACKAGE_RE.fullmatch(target) for target in targets):
            raise ValueError("invalid package name in orphan query")
        # --nosave changes config-file handling during deletion, not the package
        # set. Pacman rejects it in combination with --print/--print-format.
        preview = read(["pacman", "-Rs", "--print-format", "%n\t%v\t%s", "--", *targets])
        if preview.returncode:
            raise ValueError(preview.stderr.strip() or "pacman removal preview failed")
        packages: list[RemovalPackage] = []
        for line in preview.stdout.splitlines():
            fields = line.split("\t")
            if len(fields) != 3:
                raise ValueError("invalid pacman removal preview")
            name, version, size = fields
            if not PACKAGE_RE.fullmatch(name) or not version or not size.isdecimal():
                raise ValueError("invalid package in removal preview")
            packages.append(RemovalPackage(name, version, int(size)))
        names = {package.name for package in packages}
        if len(names) != len(packages) or not set(targets).issubset(names):
            raise ValueError("incomplete or duplicate removal preview")
        return OrphanRemovalPlan(targets, tuple(sorted(packages, key=lambda package: package.name)))

    def _fix_sys_cache(self, context: ScanContext, result: CheckResult) -> FixOutcome:
        commands = self._planned_commands(result)
        if not commands:
            return FixOutcome(changed=False, note="No pacman cache tools installed.")
        outcome = self._run_maintenance_commands(commands)
        if outcome.changed:
            return FixOutcome(changed=True, note="Cleaned pacman package cache.")
        return outcome

    def _fix_sys_flatpak_unused(self, context: ScanContext, result: CheckResult) -> FixOutcome:
        if shutil.which("flatpak") is None:
            return FixOutcome(changed=False, note="flatpak is not installed.")

        outcome = self._run_maintenance_commands(self._planned_commands(result))
        if outcome.changed:
            return FixOutcome(changed=True, note="Removed unused Flatpak runtimes.")
        return outcome

    def _fix_sys_pacnew(self, context: ScanContext, result: CheckResult) -> FixOutcome:
        if shutil.which("pacdiff") is None:
            return FixOutcome(
                changed=False,
                note="pacdiff is not installed (install pacman-contrib).",
            )
        if not sys.stdin.isatty():
            return FixOutcome(False, "Interactive TTY is required to run pacdiff.")

        ((planned, _),) = self._planned_commands(result)
        # pacdiff asks per file, so sudo may prompt for a password here.
        cmd = planned[1:] if os.geteuid() == 0 else planned
        res = subprocess.run(cmd, check=False)
        if res.returncode == 0:
            return FixOutcome(changed=True, note="Reviewed .pacnew files with pacdiff.")
        return FixOutcome(changed=False, note=f"pacdiff exited with code {res.returncode}.")

    def _fix_sys_journal(self, context: ScanContext, result: CheckResult) -> FixOutcome:
        if shutil.which("journalctl") is None:
            return FixOutcome(changed=False, note="journalctl is not installed.")

        outcome = self._run_maintenance_commands(self._planned_commands(result))
        if outcome.changed:
            return FixOutcome(changed=True, note="Vacuumed systemd journal logs to 1G.")
        return outcome

    def _fix_sys_reboot(self, context: ScanContext, result: CheckResult) -> FixOutcome:
        if os.geteuid() != 0:
            self._console.print("  [dim]Caching sudo credentials[/dim]")
            try:
                # Inherit the terminal outside any Live display so sudo's password
                # prompt remains visible. Only authentication may ask for input.
                credentials = subprocess.run(["sudo", "-v"], check=False, timeout=120)
            except subprocess.TimeoutExpired:
                return FixOutcome(False, "Sudo authentication timed out; no reboot requested.")
            except (OSError, subprocess.SubprocessError) as exc:
                return FixOutcome(False, f"Could not authenticate sudo: {exc}")
            if credentials.returncode:
                return FixOutcome(False, "Sudo authentication failed; no reboot requested.")

        ((planned, _),) = self._planned_commands(result)
        cmd = self._executable(planned)
        self._console.print("  [dim]Requesting system reboot[/dim]")
        try:
            res = subprocess.run(cmd, check=False, timeout=15)
        except subprocess.TimeoutExpired:
            return FixOutcome(
                False,
                "Reboot request timed out; state is unknown. Check systemctl list-jobs "
                "before retrying.",
            )
        if res.returncode == 0:
            return FixOutcome(changed=True, note="Reboot request accepted.")
        return FixOutcome(changed=False, note=f"Reboot command failed (exit={res.returncode}).")

    def _fix_sys_services(self, context: ScanContext, result: CheckResult) -> FixOutcome:
        if shutil.which("systemctl") is None:
            return FixOutcome(changed=False, note="systemctl is not installed.")

        system_units, user_units = self._failed_units(result)
        if not system_units and not user_units:
            return FixOutcome(changed=False, note="No valid failed units found to reset.")

        commands = self._planned_commands(result)
        if not commands:
            return FixOutcome(changed=False, note="No user manager is running for root.")
        outcome = self._run_maintenance_commands(commands)
        if outcome.changed:
            return FixOutcome(changed=True, note="Reset failed systemd units.")
        return outcome

    def _has_maintenance_action(self, result: CheckResult) -> bool:
        if result.check_id in {"sys.timers", "sys.rebuild"}:
            return bool(self._planned_commands(result))
        if result.check_id == "sys.backup":
            return self.config.maintenance.backup is not None
        spec = _FIX_SPECS.get(result.check_id)
        if spec is None or spec.actionable_key is None:
            return False
        return bool(result.details.get(spec.actionable_key))

    def offers(self, report: ScanReport) -> list[tuple[str, str]]:
        """Return (check id, question) for each fix apply() would offer."""
        return [
            (result.check_id, self._build_prompt_message(result))
            for result in report.results
            if self.can_fix(result)
        ]

    def can_fix(self, result: CheckResult) -> bool:
        if result.severity not in {Severity.WARN, Severity.FAIL}:
            return False
        spec = _FIX_SPECS.get(result.check_id)
        if spec is None:
            return False
        if result.check_id == "sys.cache" and result.details.get("candidates") == 0:
            return False
        if spec.maintenance_managed:
            return self._has_maintenance_action(result)
        if spec.actionable_key is not None:
            return bool(result.details.get(spec.actionable_key))
        # The check could not establish the finding, so a prompt such as "reboot is
        # required" would claim what nobody verified. Only concrete targets are actionable.
        return result.details.get("verified") is not False

    def _action_targets(self, result: CheckResult) -> list[str]:
        spec = _FIX_SPECS.get(result.check_id)
        if spec is None or spec.targets_key is None:
            return []
        if result.check_id == "sys.news":
            return [f"{item['title']} {item['url']}" for item in result.details["notices"]]
        if result.check_id in {"sys.timers", "sys.rebuild"}:
            return [shlex.join(command) for command, _ in self._planned_commands(result)]
        return list(result.details.get(spec.targets_key, []))

    def _fix_maintenance(self, context: ScanContext, result: CheckResult) -> FixOutcome:
        if result.check_id == "sys.integrity":
            packages = result.details.get("reinstall_packages", [])
            if packages and all(isinstance(p, str) and PACKAGE_RE.fullmatch(p) for p in packages):
                # Reinstall only after the same safety checks as --sysup.
                from dotdoctor.application.system_update import SystemUpgradeService

                upgrade = SystemUpgradeService(config=self.config)
                upgrade.reinstall_packages = packages
                code = upgrade.run(context, self._console)
                if code:
                    return FixOutcome(
                        False, "System upgrade did not complete; package repair cancelled."
                    )
                return FixOutcome(
                    True, "Selected packages reinstalled during a full system upgrade."
                )
        timeout = None if result.check_id in {"sys.btrfs", "sys.backup"} else 300.0
        commands = self._planned_commands(result)
        if result.check_id == "sys.timers" and any(
            cmd[-1].endswith(".service") for cmd, _ in commands
        ):
            timeout = 1800.0
        return self._run_maintenance_commands(commands, timeout=timeout)

    @staticmethod
    def _failed_units(result: CheckResult) -> tuple[list[str], list[str]]:
        system_units: list[str] = []
        user_units: list[str] = []
        for raw in result.details.get("failed_units", []):
            if not isinstance(raw, str):
                continue
            if raw.endswith(" (user)"):
                unit = raw[:-7].strip()
                if _UNIT_NAME_RE.fullmatch(unit):
                    user_units.append(unit)
            else:
                unit = raw.strip()
                if _UNIT_NAME_RE.fullmatch(unit):
                    system_units.append(unit)
        return system_units, user_units

    def _planned_commands(self, result: CheckResult) -> list[tuple[list[str], str]]:
        """Return the commands a fix runs, with labels, as a user would type them.

        Both `?` and the fix itself read this plan, so what is shown is what runs.
        """
        cid = result.check_id
        details = result.details
        commands: list[tuple[list[str], str]] = []
        if cid == "sys.rebuild":
            helper = detect_aur_helper()
            if helper and os.geteuid() != 0:
                commands = [
                    (rebuild_command(helper, package), f"Rebuild {package}")
                    for package in details.get("rebuild_packages", [])
                    if isinstance(package, str)
                    and PACKAGE_RE.fullmatch(package)
                    and not package.endswith("-bin")
                ]
        elif cid == "sys.cache":
            if shutil.which("paccache") is not None:
                uninstalled = (
                    ["sudo", "paccache", "-ruk0"],
                    "Cleaning cache of uninstalled packages",
                )
                if details.get("uninstalled_only"):
                    return [uninstalled]
                keep_flag = "-rk1" if details.get("keep_versions") == 1 else "-rk2"
                return [
                    (["sudo", "paccache", keep_flag], "Cleaning pacman package cache"),
                    uninstalled,
                ]
            if shutil.which("pacman") is not None:
                return [(["sudo", "pacman", "-Sc", "--noconfirm"], "Cleaning pacman package cache")]
        elif cid == "sys.flatpak-unused":
            return [
                (["flatpak", "uninstall", "--unused", "-y"], "Removing unused Flatpak runtimes")
            ]
        elif cid == "sys.pacnew":
            return [(["sudo", "pacdiff"], "Reviewing .pacnew files with pacdiff")]
        elif cid == "sys.journal":
            return [
                (["sudo", "journalctl", "--vacuum-size=1G"], "Vacuuming systemd journal logs to 1G")
            ]
        elif cid == "sys.reboot":
            reboot = ["systemctl", "reboot"] if shutil.which("systemctl") else ["reboot"]
            return [(["sudo", *reboot], "Requesting system reboot")]
        elif cid == "sys.disk":
            if shutil.which("paccache") is not None:
                commands.append((["sudo", "paccache", "-rk2"], "Cleaning pacman package cache"))
            if shutil.which("journalctl") is not None:
                commands.append(
                    (
                        ["sudo", "journalctl", "--vacuum-size=1G"],
                        "Vacuuming systemd journal logs to 1G",
                    )
                )
        elif cid == "sys.services":
            system_units, user_units = self._failed_units(result)
            if system_units:
                commands.append(
                    (
                        ["sudo", "systemctl", "reset-failed", *system_units],
                        f"Resetting failed system units ({', '.join(system_units[:2])})",
                    )
                )
            user_manager = user_manager_command()
            if user_units and user_manager is not None:
                commands.append(
                    (
                        [*user_manager, "reset-failed", *user_units],
                        f"Resetting failed user units ({', '.join(user_units[:2])})",
                    )
                )
        elif cid in {"sys.trim", "sys.btrfs", "sys.timers", "sys.backup"}:
            raw: list[list[str]] = []
            if cid == "sys.trim":
                raw = [
                    ["sudo", "systemctl", "enable", "--now", "fstrim.timer"],
                    ["sudo", "systemctl", "start", "fstrim.service"],
                ]
            elif cid == "sys.btrfs":
                raw = [
                    ["sudo", "btrfs", "scrub", "start", "-B", target]
                    for target in details.get("scrub_targets", [])
                    if isinstance(target, str) and target.startswith("/")
                ]
            elif cid == "sys.timers":
                expected = MaintenanceChecks(self.config).expected_timers()
                for timer in details.get("timers", []):
                    unit, scope = timer["unit"], timer["scope"]
                    if (unit, scope) not in expected:
                        continue
                    action = timer.get("action", "enable")
                    if action == "run":
                        raw.append(
                            MaintenanceChecks.service_command(
                                unit.removesuffix(".timer") + ".service", scope
                            )
                        )
                    elif action == "start":
                        raw.append(MaintenanceChecks.service_command(unit, scope))
                    elif action == "enable":
                        prefix = (
                            ["systemctl", "--user"] if scope == "user" else ["sudo", "systemctl"]
                        )
                        raw.append([*prefix, "enable", "--now", unit])
            else:
                backup = self.config.maintenance.backup
                if backup:
                    raw = [MaintenanceChecks.service_command(backup.service, backup.scope)]
            commands = [(c, self._maintenance_command_label(c, cid)) for c in raw]
        return commands

    @staticmethod
    def _executable(command: list[str]) -> list[str]:
        """Turn a planned command into the one that runs: sudo never stops to ask."""
        if command[0] == "sudo":
            command = command[1:] if os.geteuid() == 0 else ["sudo", "-n", *command[1:]]
        if "systemctl" in command:
            index = command.index("systemctl") + 1
            command = [*command[:index], "--no-ask-password", *command[index:]]
        return command

    def _explain(self, result: CheckResult) -> None:
        """Answer `?`: the exact commands, then what they change."""
        text_indent = INDENT + " " * STATUS_WIDTH + GAP
        self._console.print()
        for command, _ in self._planned_commands(result):
            shown = command[1:] if command[0] == "sudo" and os.geteuid() == 0 else command
            self._console.print(f"{text_indent}{shlex.join(shown)}", markup=False, highlight=False)
        spec = _FIX_SPECS.get(result.check_id)
        if spec is not None and spec.effect:
            self._console.print(
                f"{text_indent}{spec.effect}", style="dim", markup=False, highlight=False
            )
        self._console.print()

    def _run_maintenance_commands(
        self,
        commands: list[tuple[list[str], str]],
        preflight: Callable[[], FixOutcome | None] | None = None,
        timeout: float | None = 300.0,
    ) -> FixOutcome:
        """Authenticate with the terminal idle, then run captured, noninteractive steps."""
        if not commands:
            return FixOutcome(False, "No safe automated action is available.")
        if os.geteuid() != 0 and any(command[0] == "sudo" for command, _ in commands):
            try:
                cached = subprocess.run(
                    ["sudo", "-n", "-v"],
                    check=False,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=15,
                )
                if cached.returncode:
                    self._console.print("  [dim]Caching sudo credentials[/dim]")
                    credentials = subprocess.run(["sudo", "-v"], check=False, timeout=120)
                    if credentials.returncode:
                        return FixOutcome(
                            False, "Sudo authentication failed; maintenance not started."
                        )
            except subprocess.TimeoutExpired:
                return FixOutcome(False, "Sudo authentication timed out; maintenance not started.")

        if preflight is not None:
            blocked = preflight()
            if blocked is not None:
                return blocked

        for command, label in commands:
            command = self._executable(command)
            with self._maintenance_progress(label):
                try:
                    completed = subprocess.run(
                        command,
                        check=False,
                        stdin=subprocess.DEVNULL,
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        timeout=timeout,
                    )
                except subprocess.TimeoutExpired:
                    timeout_str = f" after {timeout} seconds" if timeout is not None else ""
                    return FixOutcome(False, f"{label} timed out{timeout_str}.")
            if completed.returncode:
                error = getattr(completed, "stderr", "") or getattr(completed, "stdout", "") or ""
                for message in error.strip().splitlines()[-3:]:
                    for line in format_status_line("", message):
                        self._console.print(line)
                return FixOutcome(False, f"{label} failed (exit={completed.returncode}).")
        return FixOutcome(True, "Maintenance action completed.")

    @staticmethod
    def _maintenance_command_label(command: list[str], check_id: str) -> str:
        if check_id == "sys.trim":
            return (
                "Enabling weekly TRIM"
                if command[-1] == "fstrim.timer"
                else "Waiting for TRIM service to finish"
            )
        if check_id == "sys.btrfs":
            return f"Scrubbing Btrfs filesystem {command[-1]}"
        if check_id == "sys.timers":
            if command[-1].endswith(".service"):
                return f"Running maintenance job {command[-1]}"
            verb = "Starting" if "start" in command else "Enabling"
            return f"{verb} maintenance timer {command[-1]}"
        return f"Starting backup service {command[-1]}"

    @contextmanager
    def _maintenance_progress(self, label: str) -> Iterator[None]:
        animated = (
            self._console.is_terminal
            and not self._console.is_dumb_terminal
            and not os.environ.get("NO_ANIMATION")
            and not os.environ.get("DOTDOCTOR_NO_ANIMATION")
            and not os.environ.get("NO_COLOR")
        )
        if not animated:
            for line in format_status_line("", label):
                line.stylize("dim")
                self._console.print(line)
            yield
            return
        grid = Table.grid(expand=False)
        grid.add_column()
        grid.add_column(width=STATUS_WIDTH)
        grid.add_column()
        grid.add_column()
        grid.add_row(INDENT, Spinner("dots"), GAP, Text(label, style="dim"))
        with Live(grid, console=self._console, transient=True, refresh_per_second=10):
            yield

    def _fix_sys_disk(self, context: ScanContext, result: CheckResult) -> FixOutcome:
        commands = self._planned_commands(result)
        actions = [
            "cleaned pacman cache" if command[1] == "paccache" else "vacuumed journal logs"
            for command, _ in commands
        ]
        if not commands:
            return FixOutcome(changed=False, note="No disk cleanup actions available.")

        outcome = self._run_maintenance_commands(commands)
        if outcome.changed:
            return FixOutcome(changed=True, note=" and ".join(actions) + ".")
        return outcome
