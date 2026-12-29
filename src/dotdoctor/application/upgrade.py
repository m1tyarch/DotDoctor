"""System upgrade runner and snapshot management."""

from __future__ import annotations

import logging
import os
import re
import shutil
import subprocess
import sys
import textwrap
import threading
import time
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import typer
from rich.console import Console
from rich.live import Live
from rich.markup import escape
from rich.spinner import Spinner
from rich.table import Table
from rich.text import Text

import dotdoctor.application.system_update as su
from dotdoctor.application import rebuild as local_builds
from dotdoctor.application.check_common import rebuild_command
from dotdoctor.application.checks import detect_aur_helper, detect_pacnew_files, is_online
from dotdoctor.application.disk import detect_disk_space_status
from dotdoctor.application.maintenance import (
    PACKAGE_RE,
    POSTFLIGHT_IDS,
    PREFLIGHT_IDS,
    MaintenanceChecks,
)
from dotdoctor.application.parsers import (
    _detect_step_updates,
    _is_mirror_failure,
    yay_integrity_failures,
)
from dotdoctor.application.reboot import detect_reboot_status
from dotdoctor.cli.theme import (
    GAP,
    INDENT,
    STATUS_DONE,
    STATUS_FAIL,
    STATUS_SKIP,
    STATUS_WARN,
    STATUS_WIDTH,
    emit_osc_progress,
    format_status_line,
    format_sysup_summary,
    keep_osc_progress,
)
from dotdoctor.domain.config import DotDoctorConfig
from dotdoctor.domain.context import ScanContext
from dotdoctor.domain.models import CheckResult, Severity
from dotdoctor.infrastructure.checkupdates_db import CheckupdatesBusy, checkupdates_database
from dotdoctor.infrastructure.maintenance import (
    MaintenanceState,
    capture,
    completed_upgrades_since,
    pacman_log_position,
)

_ORIGINAL_SUBPROCESS_RUN = subprocess.run
logger = logging.getLogger(__name__)


def detect_snapshot_tool() -> str | None:
    """Detect available and configured snapshot tool: 'snapper' or 'timeshift'."""
    which_fn = getattr(su, "shutil", shutil).which
    sub_run = getattr(su, "subprocess", subprocess).run
    if which_fn("snapper") is not None:
        try:
            res = sub_run(
                ["snapper", "--csvout", "list-configs"],
                check=False,
                capture_output=True,
                text=True,
                timeout=5,
            )
            # `snapper create` without -c snapshots the "root" config; with no such
            # config it fails and would abort the update, so snapper is not set up.
            configs = {line.split(",", 1)[0] for line in res.stdout.splitlines()[1:]}
            if res.returncode == 0 and "root" in configs:
                return "snapper"
        except (OSError, subprocess.SubprocessError):
            pass

    if which_fn("timeshift") is not None:
        return "timeshift"

    return None


@dataclass
class _UpgradeLedger:
    """Tracks step counters and overall upgrade outcome across sequential stages."""

    had_error: bool = False
    any_updates: bool = False
    done_count: int = 0
    fail_count: int = 0
    skip_count: int = 0

    def record_status(self, status: str, *, err: bool = False) -> None:
        self.had_error |= err
        if status == "done":
            self.done_count += 1
        elif status == "fail":
            self.fail_count += 1
        else:
            self.skip_count += 1

    def record_step(self, err: bool, updated: bool) -> None:
        self.had_error |= err
        if err:
            self.fail_count += 1
        else:
            self.done_count += 1
            if updated:
                self.any_updates = True


@dataclass(frozen=True)
class PlannedStep:
    """One --sysup stage: the commands it runs (with titles), or why it is skipped."""

    title: str
    commands: tuple[tuple[tuple[str, ...], str], ...] = ()
    skip_detail: str | None = None
    # A skipped stage that shows no SKIP line (paccache: cleanup is incidental).
    record_skip: bool = True
    note: str | None = None


@dataclass(frozen=True)
class UpgradePlan:
    """What --sysup will do, decided before it starts.

    `?` prints this plan and the update executes it, so what is shown is what runs.
    Recovery after a failure (mirror refresh, signing keys, retry) is not planned.
    """

    snapshot: PlannedStep
    snapshot_tool: str | None
    mirrors: PlannedStep
    keyring_checked: bool
    packages: PlannedStep
    optional: tuple[PlannedStep, ...]
    local_recipes: tuple[Path, ...] = ()


def _commands(*pairs: tuple[list[str], str]) -> tuple[tuple[tuple[str, ...], str], ...]:
    return tuple((tuple(command), title) for command, title in pairs)


class SystemUpgradeService:
    """Runs sequential interactive system update commands."""

    def __init__(
        self,
        is_online_fn: Callable[[], bool] = is_online,
        aur_helper_fn: Callable[[], str | None] = detect_aur_helper,
        snapshot_tool_fn: Callable[[], str | None] = detect_snapshot_tool,
        config: DotDoctorConfig | None = None,
        reboot_fn: Callable[[], bool] | None = None,
        interactive: bool | None = None,
        confirm_fn: Callable[[str], bool] | None = None,
    ) -> None:
        self._is_online_fn = is_online_fn
        self._aur_helper_fn = aur_helper_fn
        self._snapshot_tool_fn = snapshot_tool_fn
        self.config = config or DotDoctorConfig()
        self._reboot_fn = reboot_fn
        self._interactive = interactive
        self._confirm_fn = confirm_fn
        self.expected_packages: set[str] = set()
        self.reinstall_packages: list[str] = []
        self._last_step_output = ""
        self._keyring_steps = 0
        self._keyring_updated = False

    @contextmanager
    def _sudo_keepalive(self) -> Iterator[None]:
        """Keep sudo credentials alive during upgrade in a daemon thread."""
        if os.geteuid() == 0:
            yield
            return

        stop_event = threading.Event()

        def _keepalive_loop() -> None:
            sub_run = getattr(su, "_ORIGINAL_SUBPROCESS_RUN", subprocess.run)
            while not stop_event.wait(60.0):
                with suppress(Exception):
                    sub_run(["sudo", "-v", "-n"], check=False, timeout=10)

        t = threading.Thread(target=_keepalive_loop, daemon=True, name="dotdoctor-sudo-keepalive")
        t.start()
        try:
            yield
        finally:
            stop_event.set()

    def run(self, context: ScanContext, console: Console, plan: UpgradePlan | None = None) -> int:
        """Run the update; with `plan`, exactly the plan a `?` showed."""
        with self._sudo_keepalive():
            try:
                return self._run_impl(context, console, plan)
            finally:
                emit_osc_progress(console, None, state=0)

    def plan(self, context: ScanContext) -> UpgradePlan:
        """Decide every stage up front; nothing here changes the system."""
        tool = (
            getattr(su, "detect_snapshot_tool", self._snapshot_tool_fn)()
            if self._snapshot_tool_fn is detect_snapshot_tool
            else self._snapshot_tool_fn()
        )
        disabled = {
            *self.config.disabled_checks,
            *os.environ.get("DOTDOCTOR_DISABLE_CHECKS", "").split(","),
        }
        enabled = local_builds.CHECK_ID not in {s.strip().replace(":", ".") for s in disabled}
        return UpgradePlan(
            local_recipes=tuple(local_builds.recipes()) if enabled else (),
            snapshot=self._plan_snapshot(tool),
            snapshot_tool=tool if tool in {"snapper", "timeshift"} else None,
            mirrors=self._plan_mirrors(),
            keyring_checked=self._keyring_applicable(),
            packages=self._plan_packages(),
            optional=self._plan_optional(context),
        )

    @staticmethod
    def _plan_snapshot(tool: str | None) -> PlannedStep:
        if tool == "snapper":
            return PlannedStep(
                "Pre-update snapshot (snapper)",
                _commands(
                    (
                        [
                            "sudo",
                            "snapper",
                            "create",
                            "-d",
                            "dotdoctor pre-sysup",
                            "-t",
                            "single",
                            "-p",
                        ],
                        "Pre-update snapshot (snapper)",
                    )
                ),
            )
        if tool == "timeshift":
            command = [
                "sudo",
                "timeshift",
                "--create",
                "--comments",
                "dotdoctor pre-sysup",
                "--tags",
                "D",
            ]
            return PlannedStep(
                "Pre-update snapshot (timeshift)",
                _commands((command, "Pre-update snapshot (timeshift)")),
            )
        return PlannedStep("Pre-update snapshot", skip_detail="(no snapshot tool configured)")

    @staticmethod
    def _plan_mirrors() -> PlannedStep:
        which_fn = getattr(su, "shutil", shutil).which
        if which_fn("cachyos-rate-mirrors") is not None:
            return PlannedStep(
                "Mirror refresh", _commands((["sudo", "cachyos-rate-mirrors"], "Mirror refresh"))
            )
        if which_fn("reflector") is not None:
            command = [
                "sudo",
                "reflector",
                "--latest",
                "5",
                "--protocol",
                "https",
                "--sort",
                "rate",
                "--save",
                "/etc/pacman.d/mirrorlist",
            ]
            return PlannedStep("Mirror refresh", _commands((command, "Mirror refresh")))
        return PlannedStep("Mirror refresh", skip_detail="(no supported mirror tool installed)")

    def _plan_packages(self) -> PlannedStep:
        aur_helper = (
            getattr(su, "detect_aur_helper", self._aur_helper_fn)()
            if self._aur_helper_fn is detect_aur_helper
            else self._aur_helper_fn()
        )
        note = None
        if aur_helper in {"paru", "yay"} and os.geteuid() == 0:
            note = (
                f"Running as root; skipping {aur_helper} "
                "(AUR helpers cannot build packages as root)."
            )
            aur_helper = None
        if aur_helper == "paru":
            command = ["paru", "-Syu", "--noconfirm", "--sudoloop"]
            title = "System and AUR update (paru)"
        elif aur_helper == "yay":
            command = [
                "yay",
                "-Syu",
                "--noconfirm",
                "--sudoloop",
                "--answerclean",
                "None",
                "--answerdiff",
                "None",
            ]
            title = "System and AUR update (yay)"
        elif getattr(su, "shutil", shutil).which("pacman") is not None:
            command = ["sudo", "pacman", "-Syu", "--noconfirm"]
            title = "System update (pacman)"
        else:
            return PlannedStep(
                "Package update", skip_detail="(no supported package manager installed)", note=note
            )
        if self.reinstall_packages:
            command += ["--", *self.reinstall_packages]
        return PlannedStep(title, _commands((command, title)), note=note)

    @staticmethod
    def _plan_optional(context: ScanContext) -> tuple[PlannedStep, ...]:
        which_fn = getattr(su, "shutil", shutil).which

        def stage(
            title: str, available: bool, *pairs: tuple[list[str], str], **kw: Any
        ) -> PlannedStep:
            if available:
                return PlannedStep(title, _commands(*pairs))
            return PlannedStep(
                title,
                skip_detail=kw.get("skip_detail", "(not installed)"),
                record_skip=kw.get("record_skip", True),
            )

        omz_upgrade = context.home / ".oh-my-zsh" / "tools" / "upgrade.sh"
        omz_exists = omz_upgrade.exists()
        omz_as_root = omz_exists and os.geteuid() == 0
        return (
            stage(
                "Flatpak update",
                which_fn("flatpak") is not None,
                (["flatpak", "update", "-y"], "Flatpak update"),
                (["flatpak", "uninstall", "--unused", "-y"], "Flatpak cleanup (unused runtimes)"),
            ),
            stage(
                "Pacman cache cleanup",
                which_fn("paccache") is not None,
                (["sudo", "paccache", "-rk2"], "Pacman cache cleanup (keep 2 versions)"),
                (["sudo", "paccache", "-ruk0"], "Pacman cache cleanup (uninstalled packages)"),
                record_skip=False,
            ),
            stage(
                "Oh-My-Zsh update",
                omz_exists and not omz_as_root,
                (["sh", str(omz_upgrade)], "Oh-My-Zsh update"),
                skip_detail=(
                    "(skipped: cannot run shell script as root)"
                    if omz_as_root
                    else "(not installed)"
                ),
            ),
            stage(
                "Firmware update",
                which_fn("fwupdmgr") is not None,
                (["fwupdmgr", "update", "-y"], "Firmware update"),
            ),
        )

    def _keyring_applicable(self) -> bool:
        """Whether --sysup looks for a pending signing-key update before the upgrade."""
        if "sys.keyring" in {cid.replace(":", ".") for cid in self.config.disabled_checks}:
            return False
        which_fn = getattr(su, "shutil", shutil).which
        return bool(which_fn("pacman") and which_fn("checkupdates"))

    def _run_impl(
        self, context: ScanContext, console: Console, plan: UpgradePlan | None = None
    ) -> int:
        # Authentication is the first operation after upgrade confirmation.
        # All guards still run before snapshots or package/system mutations.
        if os.geteuid() != 0:
            console.print("  [dim]Caching sudo credentials[/dim]")
            try:
                sub_run = getattr(su, "subprocess", subprocess).run
                sudo_cache = sub_run(["sudo", "-v"], check=False, timeout=120)
            except subprocess.TimeoutExpired:
                console.print("[red]Sudo authentication timed out. Aborting update phase.[/red]")
                return 3
            except (OSError, subprocess.SubprocessError) as exc:
                console.print(f"[red]Could not authenticate sudo: {escape(str(exc))}[/red]")
                return 3
            if sudo_cache.returncode != 0:
                console.print("[red]Failed to cache sudo credentials. Aborting update phase.[/red]")
                return 3

        with self._preflight_progress(console, "Checking internet connection"):
            online = (
                getattr(su, "is_online", self._is_online_fn)()
                if self._is_online_fn is is_online
                else self._is_online_fn()
            )
        if not online:
            console.print(
                "[red]FAIL: HTTPS connectivity checks failed. "
                "Check connection, DNS and proxy settings. "
                "Aborting system upgrade.[/red]"
            )
            return 1

        try:
            with self._preflight_progress(console, "Checking disk space"):
                disk_fn = getattr(su, "detect_disk_space_status", detect_disk_space_status)
            disk_status = disk_fn()
        except OSError as exc:
            for line in format_status_line(STATUS_FAIL, f"Update aborted: {exc}"):
                console.print(line)
            return 2
        if disk_status.severity == Severity.FAIL:
            console.print(
                f"[red]FAIL: {disk_status.message} "
                "Aborting update to prevent system corruption.[/red]"
            )
            return 1
        if disk_status.severity == Severity.WARN:
            console.print(
                f"[yellow]Warning: {disk_status.message} Proceeding with caution[/yellow]"
            )

        ledger = _UpgradeLedger()
        console_width = getattr(console, "width", 80) or 80
        total_stages = 10

        emit_osc_progress(console, int(100 * 1 / total_stages), state=1)
        if not self._maintenance_preflight(context, console):
            return 2
        if plan is None:  # direct --sysup: decide the stages once the guards passed
            plan = self.plan(context)

        emit_osc_progress(console, int(100 * 2 / total_stages), state=1)
        snap_err, snap_status, created_snap = self._create_pre_update_snapshot(console, plan)
        ledger.record_status(snap_status, err=snap_err)

        if snap_err:
            console.print(
                format_sysup_summary(
                    done=ledger.done_count, failed=ledger.fail_count, skipped=ledger.skip_count
                )
            )
            for line in format_status_line(
                STATUS_FAIL, "Update aborted: pre-update snapshot failed"
            ):
                console.print(line)
            return 2

        emit_osc_progress(console, int(100 * 3 / total_stages), state=1)
        mirror_err, mirror_status = self._refresh_mirrors(console, plan.mirrors)
        ledger.record_status(mirror_status, err=mirror_err)

        # Prepare a newly available keyring before the full upgrade. Never leave a
        # synchronized database behind and proceed with unrelated package installs.
        emit_osc_progress(console, int(100 * 4 / total_stages), state=1)
        if not self._prepare_keyring(console):
            return 2
        ledger.done_count += self._keyring_steps
        ledger.any_updates |= self._keyring_updated

        emit_osc_progress(console, int(100 * 5 / total_stages), state=1)
        pkg_exit = self._run_package_upgrade_stage(
            console, console_width, ledger, created_snap, plan.packages
        )
        if pkg_exit is not None:
            return pkg_exit

        self._run_post_package_stages(plan, console, console_width, ledger, total_stages)

        emit_osc_progress(console, int(100 * 10 / total_stages), state=1)
        if plan.local_recipes:
            for status in local_builds.run_builds(console, planned=plan.local_recipes):
                ledger.record_status(status, err=status == "fail")
                ledger.any_updates |= status == "done"
        pacnew_error = False
        maint_cls = getattr(su, "MaintenanceChecks", MaintenanceChecks)
        with self._preflight_progress(console, "Checking system after update"):
            try:
                pacnew_fn = getattr(su, "detect_pacnew_files", detect_pacnew_files)
                pacnew_files = pacnew_fn()
            except OSError:
                pacnew_files = []
                pacnew_error = True
            postflight = maint_cls(self.config).run(context, POSTFLIGHT_IDS)
        if pacnew_error:
            for line in format_status_line("WARN", "configuration files could not be verified"):
                console.print(line)
        if pacnew_files:
            console.print(
                f"\n[bold yellow]Note: {len(pacnew_files)} .pacnew "
                "configuration files found:[/bold yellow]"
            )
            for f in pacnew_files[:5]:
                console.print(f"  [yellow]{escape(str(f))}[/yellow]")
            console.print(
                "[yellow]Run 'pacdiff' to review and merge configuration updates.[/yellow]"
            )

        self._render_postflight(postflight, context, console, console_width, ledger)
        if any(r.severity == Severity.FAIL for r in postflight):
            ledger.had_error = True
        console.print()
        console.print(
            format_sysup_summary(
                done=ledger.done_count, failed=ledger.fail_count, skipped=ledger.skip_count
            )
        )
        if any(r.severity not in {Severity.PASS, Severity.SKIP} for r in postflight):
            console.print(
                "[dim]Post-update checks require attention; review the findings above.[/dim]"
            )
        elif not ledger.had_error:
            if not ledger.any_updates:
                console.print(
                    "[dim]Nothing to update. All packages and components are up to date.[/dim]"
                )
            else:
                console.print("[dim]All updates completed successfully.[/dim]")
        if ledger.had_error and created_snap:
            if created_snap == "snapper":
                console.print(
                    "\n[dim]Rollback available: sudo snapper rollback "
                    "or select snapshot in bootloader[/dim]"
                )
            elif created_snap == "timeshift":
                console.print("\n[dim]Rollback available: sudo timeshift --restore[/dim]")

        extra_pkgs = getattr(self.config.maintenance, "extra_reboot_packages", [])
        reboot_fn = getattr(su, "detect_reboot_status", detect_reboot_status)
        try:
            reboot_status = (
                reboot_fn(extra_critical_packages=extra_pkgs) if extra_pkgs else reboot_fn()
            )
        except TypeError:
            reboot_status = reboot_fn()
        if reboot_status.required:
            console.print(
                f"\n[bold yellow]System reboot required:[/bold yellow] "
                f"[yellow]{reboot_status.reason}[/yellow]"
            )
            if self._confirm("System reboot is required. Reboot the system now?"):
                self._trigger_reboot(console)
        if not ledger.had_error:
            state_cls = getattr(su, "MaintenanceState", MaintenanceState)
            try:
                state_cls().record_sysup()
            except (OSError, ValueError) as exc:
                logger.debug("Failed to record last sysup timestamp: %s", exc)
        return 2 if ledger.had_error else 0

    def _run_package_upgrade_stage(
        self,
        console: Console,
        console_width: int,
        ledger: _UpgradeLedger,
        created_snap: str | None,
        step: PlannedStep,
    ) -> int | None:
        if step.note:
            console.print(f"  [yellow]Warning: {escape(step.note)}[/yellow]")
        if not step.commands:
            self._print_skip(console, step.title, step.skip_detail or "", console_width)
            ledger.skip_count += 1
            return None
        ((planned, update_title),) = step.commands
        update_cmd = list(planned)
        aur_error, is_net_failure, aur_updated = self._run_step(update_cmd, console, update_title)
        if aur_error and re.search(
            r"marginal trust|unknown trust|unknown public key|"
            r"invalid or corrupted package.*signature",
            self._last_step_output,
            re.I,
        ):
            if not self._prepare_keyring(console, force=True):
                return 2
            ledger.done_count += self._keyring_steps
            ledger.any_updates |= self._keyring_updated
            aur_error, is_net_failure, aur_updated = self._run_step(
                update_cmd, console, f"{update_title} (retry after keyring update)"
            )
        if aur_error and is_net_failure:
            console.print(
                "[yellow]Mirror or network failure detected. Attempting mirror recovery[/yellow]"
            )
            mirror_failed, _ = self._refresh_mirrors(console)
            if mirror_failed:
                console.print("[red]FAIL: Mirror recovery failed. Package upgrade aborted.[/red]")
                return 1
            retry_error, _, retry_updated = self._run_step(
                update_cmd,
                console,
                f"{update_title} (retry after mirror recovery)",
            )
            if retry_error:
                ledger.had_error = True
                ledger.fail_count += 1
                console.print(
                    "[red]FAIL: Package upgrade aborted — persistent network failure.[/red]"
                )
                return 1
            ledger.record_step(False, retry_updated)
            return None

        if aur_error:
            ledger.had_error = True
            if not aur_updated:
                ledger.fail_count += 1
            if created_snap:
                command = (
                    "sudo snapper rollback or select snapshot in bootloader"
                    if created_snap == "snapper"
                    else "sudo timeshift --restore"
                )
                console.print(f"  [dim]Rollback available: {command}[/dim]")
            console.print(
                format_sysup_summary(
                    done=ledger.done_count,
                    failed=ledger.fail_count,
                    skipped=ledger.skip_count,
                    partial=aur_updated,
                )
            )
            return 2

        ledger.record_step(False, aur_updated)
        return None

    @staticmethod
    def _print_skip(console: Console, title: str, detail: str, console_width: int) -> None:
        for line_text in format_status_line(STATUS_SKIP, title, detail=detail, width=console_width):
            console.print(line_text)

    def _run_optional_stage(
        self,
        console: Console,
        console_width: int,
        ledger: _UpgradeLedger,
        steps: Sequence[tuple[list[str], str]],
        skip_title: str,
        *,
        available: bool,
        skip_detail: str = "(not installed)",
        record_skip: bool = True,
    ) -> None:
        if not available:
            if record_skip:
                self._print_skip(console, skip_title, skip_detail, console_width)
                ledger.skip_count += 1
            return
        for command, title in steps:
            err, _, updated = self._run_step(command, console, title)
            ledger.record_step(err, updated)

    def _run_post_package_stages(
        self,
        plan: UpgradePlan,
        console: Console,
        console_width: int,
        ledger: _UpgradeLedger,
        total_stages: int,
    ) -> None:
        for number, step in enumerate(plan.optional, start=6):
            emit_osc_progress(console, int(100 * number / total_stages), state=1)
            self._run_optional_stage(
                console,
                console_width,
                ledger,
                tuple((list(command), title) for command, title in step.commands),
                step.title,
                available=bool(step.commands),
                skip_detail=step.skip_detail or "(not installed)",
                record_skip=step.record_skip,
            )

    def _render_postflight(
        self,
        postflight: list[CheckResult],
        context: ScanContext,
        console: Console,
        console_width: int,
        ledger: _UpgradeLedger,
    ) -> None:
        for result in postflight:
            if result.severity not in {Severity.PASS, Severity.SKIP}:
                for line in format_status_line(
                    result.severity.value if result.severity != Severity.OUTD else "OLD",
                    f"{result.check_id}  {result.message}",
                    width=console_width,
                ):
                    console.print(line)
                items = result.details.get("items") or result.details.get("packages")
                if isinstance(items, list):
                    for item in items:
                        for line in format_status_line("", f"• {item}", width=console_width):
                            line.stylize("dim")
                            console.print(line)
                if result.remediation:
                    for line in format_status_line(
                        "", f"fix: {result.remediation}", width=console_width
                    ):
                        line.stylize("dim")
                        console.print(line)
            if (
                result.check_id == "sys.rebuild"
                and result.details.get("rebuild_packages")
                and not self._offer_rebuilds(result, context, console)
            ):
                ledger.had_error = True
                ledger.fail_count += 1

    @staticmethod
    @contextmanager
    def _preflight_progress(console: Console, label: str) -> Iterator[None]:
        animated = (
            bool(getattr(console, "is_terminal", False))
            and not getattr(console, "is_dumb_terminal", False)
            and not any(
                os.environ.get(flag)
                for flag in ("NO_ANIMATION", "DOTDOCTOR_NO_ANIMATION", "NO_COLOR")
            )
        )
        if not animated:
            for line in format_status_line("", label):
                line.stylize("dim")
                console.print(line)
            yield
            return
        table_cls = getattr(su, "Table", Table)
        spinner_cls = getattr(su, "Spinner", Spinner)
        text_cls = getattr(su, "Text", Text)
        live_cls = getattr(su, "Live", Live)
        grid = table_cls.grid(expand=False)
        grid.add_column()
        grid.add_column(width=STATUS_WIDTH)
        grid.add_column()
        grid.add_column()
        grid.add_row(INDENT, spinner_cls("dots"), GAP, text_cls(label, style="dim"))
        with live_cls(
            keep_osc_progress(grid), console=console, transient=True, refresh_per_second=10
        ):
            yield

    def _maintenance_preflight(
        self, context: ScanContext, console: Console, ids: frozenset[str] = PREFLIGHT_IDS
    ) -> bool:
        with self._preflight_progress(console, "Checking update prerequisites"):
            maint_cls = getattr(su, "MaintenanceChecks", MaintenanceChecks)
            checks = maint_cls(self.config).run(context, ids)
        has_blocking = any(r.details.get("blocks_upgrade") for r in checks)
        for result in checks:
            if result.severity in {Severity.PASS, Severity.SKIP}:
                continue
            for line in format_status_line(result.severity.value, result.message):
                console.print(line)
            if result.check_id == "sys.news":
                notices = result.details.get("notices", [])
                for item in notices:
                    console.print(f"        {item['title']}\n        {item['url']}", markup=False)
                if not has_blocking:
                    prompt = (
                        "Have you read these notices and completed any required steps?"
                        if notices
                        else "Arch notices could not be verified. Continue without reviewing them?"
                    )
                    if not self._confirm(prompt):
                        return False
                    if notices:
                        try:
                            state_cls = getattr(su, "MaintenanceState", MaintenanceState)
                            urls = [n["url"] for n in notices]
                            state_cls().acknowledge_news(urls)
                        except (OSError, ValueError) as exc:
                            for line in format_status_line(
                                "FAIL", f"Could not save reviewed notices: {exc}"
                            ):
                                console.print(line)
                            return False
            else:
                items = result.details.get("items") or result.details.get("packages")
                if items and isinstance(items, list):
                    for item in items:
                        console.print(f"        [dim]• {escape(str(item))}[/dim]")
            if result.check_id != "sys.news" and result.remediation:
                console.print(f"        [dim]fix: {escape(str(result.remediation))}[/dim]")

        if has_blocking:
            blocking_ids = [r.check_id for r in checks if r.details.get("blocks_upgrade")]
            noun = "check" if len(blocking_ids) == 1 else "checks"
            blocked_str = ", ".join(f"'{cid}'" for cid in blocking_ids)
            console.print(
                f"\n  [bold red]FAIL: Upgrade aborted — "
                f"critical preflight {noun} {blocked_str} failed.[/bold red]\n"
            )
            return False
        return True

    def _confirm(self, prompt: str) -> bool:
        if self._confirm_fn is not None:
            return self._confirm_fn(prompt)
        interactive = (
            self._interactive
            if self._interactive is not None
            else (
                (sys.stdin.isatty() and sys.stdout.isatty())
                or getattr(sys.stdin, "__module__", "").startswith(
                    ("click.testing", "typer.testing", "typer._click.testing", "_pytest.capture")
                )
            )
        )
        if not interactive:
            return False
        try:
            typer_mod = getattr(su, "typer", typer)
            return bool(typer_mod.confirm(prompt, default=False))
        except (typer.Abort, EOFError, Exception):
            return False

    def _trigger_reboot(self, console: Console) -> bool:
        if self._reboot_fn is not None:
            return self._reboot_fn()

        base_reboot = (
            ["systemctl", "--no-ask-password", "reboot"]
            if getattr(su, "shutil", shutil).which("systemctl")
            else ["reboot"]
        )
        cmd = base_reboot if os.geteuid() == 0 else ["sudo", "-n", *base_reboot]
        console.print("  [dim]Requesting system reboot[/dim]")
        try:
            sub_run = getattr(su, "subprocess", subprocess).run
            res = sub_run(cmd, capture_output=True, text=True, timeout=10)
        except subprocess.TimeoutExpired:
            console.print(
                "[yellow]Reboot request timed out. "
                "Please reboot manually: sudo systemctl reboot[/yellow]"
            )
            return False
        except (OSError, subprocess.SubprocessError) as exc:
            console.print(f"[red]Reboot command failed:[/red] {escape(str(exc))}")
            return False

        if res.returncode == 0:
            console.print("[green]Reboot request accepted. System will reboot now.[/green]")
            return True

        if os.geteuid() != 0 and getattr(su, "shutil", shutil).which("sudo"):
            with suppress(Exception):
                res_interactive = subprocess.run(["sudo", *base_reboot], timeout=30)
                if res_interactive.returncode == 0:
                    console.print("[green]Reboot request accepted. System will reboot now.[/green]")
                    return True

        console.print(
            f"[red]Reboot command failed (exit={res.returncode}). "
            f"Please reboot manually: sudo systemctl reboot[/red]"
        )
        return False

    def _pending_updates(self, console: Console) -> Any:
        """Run checkupdates in the database the audit just synced, with a spinner.

        Its own database meant downloading every repository database again, with
        nothing on screen: about 10 s on a slow mirror. None when another audit holds
        the database for the whole budget; the upgrade then goes on unverified.
        """
        cap_fn = getattr(su, "capture", capture)
        deadline = time.monotonic() + 60
        with self._preflight_progress(console, "Checking for signing-key updates"):
            try:
                with checkupdates_database(deadline) as database:
                    remaining = max(1, int(deadline - time.monotonic()))
                    if database is None:
                        return cap_fn(["checkupdates"], remaining)
                    return cap_fn(["checkupdates"], remaining, {"CHECKUPDATES_DB": str(database)})
            except CheckupdatesBusy:
                return None

    def _prepare_keyring(self, console: Console, force: bool = False) -> bool:
        self._keyring_steps = 0
        self._keyring_updated = False
        if "sys.keyring" in {cid.replace(":", ".") for cid in self.config.disabled_checks}:
            return True
        if not getattr(su, "shutil", shutil).which("pacman"):
            return True
        if not force and not self._keyring_applicable():
            return True
        try:
            keyrings = self.config.maintenance.keyring_packages
            if not force:
                result = self._pending_updates(console)
                if result is None or result.returncode not in {0, 2}:
                    return True  # The full upgrade will report repository failures.
                available = {line.split()[0] for line in result.stdout.splitlines() if line.split()}
                keyrings = [p for p in keyrings if p in available]
            if not keyrings:
                return True
            if any(not PACKAGE_RE.fullmatch(p) for p in keyrings):
                return False
            err, _, updated = self._run_step(
                # The update was already accepted: stream like the package step
                # instead of handing pacman the terminal for its own question.
                ["sudo", "pacman", "-Sy", "--needed", "--noconfirm", *keyrings],
                console,
                "Package signing key update",
            )
            if err:
                return False
            self._keyring_steps += 1
            self._keyring_updated |= updated
            err, _, updated = self._run_step(
                ["sudo", "pacman", "-Su", "--noconfirm"],
                console,
                "Complete system upgrade after key update",
            )
            if not err:
                self._keyring_steps += 1
                self._keyring_updated |= updated
            return not err
        except (OSError, subprocess.SubprocessError):
            return False

    def _offer_rebuilds(self, result: CheckResult, context: ScanContext, console: Console) -> bool:
        helper = self._aur_helper_fn()
        if helper not in {"paru", "yay"}:
            return True
        successful = True
        for package in result.details["rebuild_packages"]:
            if not PACKAGE_RE.fullmatch(package) or package.endswith("-bin"):
                continue
            if self._confirm(f"Review and rebuild {package} to check library compatibility?"):
                error, _, _ = self._run_step(
                    rebuild_command(helper, package), console, f"Rebuild {package}"
                )
                if not error:
                    maint_cls = getattr(su, "MaintenanceChecks", MaintenanceChecks)
                    refreshed = maint_cls(self.config).run(context, frozenset({"sys.rebuild"}))
                    if (
                        not refreshed
                        or refreshed[0].details.get("verified") is False
                        or refreshed[0].severity == Severity.FAIL
                        or package in refreshed[0].details.get("rebuild_packages", [])
                    ):
                        for line in format_status_line(
                            "WARN", f"{package} still has compatibility findings"
                        ):
                            console.print(line)
                        successful = False
                else:
                    successful = False
        return successful

    def _create_pre_update_snapshot(
        self, console: Console, plan: UpgradePlan
    ) -> tuple[bool, str, str | None]:
        console_width = getattr(console, "width", 80) or 80
        step = plan.snapshot
        if step.commands:
            ((command, title),) = step.commands
            err, _, _ = self._run_step(list(command), console, title)
            if err:
                return True, "fail", None
            return False, "done", plan.snapshot_tool
        for line_text in format_status_line(
            STATUS_SKIP, step.title, detail=step.skip_detail, width=console_width
        ):
            console.print(line_text)
        return False, "skip", None

    def _refresh_mirrors(
        self, console: Console, step: PlannedStep | None = None
    ) -> tuple[bool, str]:
        # Recovery after a mirror failure plans afresh; the first refresh runs the plan.
        step = step or self._plan_mirrors()
        console_width = getattr(console, "width", 80) or 80
        if step.commands:
            ((command, title),) = step.commands
            had_error, _, _ = self._run_step(list(command), console, title)
            return had_error, "fail" if had_error else "done"
        for line_text in format_status_line(
            STATUS_SKIP, step.title, detail=step.skip_detail, width=console_width
        ):
            console.print(line_text)
        return False, "skip"

    def _run_streaming_step(
        self,
        command: list[str],
        console: Console,
        title: str,
        console_width: int,
        timeout: float = 300.0,
    ) -> SimpleNamespace:
        proc = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors="replace",
            bufsize=1,
        )

        table_cls = getattr(su, "Table", Table)
        spinner_cls = getattr(su, "Spinner", Spinner)
        live_cls = getattr(su, "Live", Live)
        time_mod = getattr(su, "time", time)

        stdout_lines: list[str] = []
        stderr_lines: list[str] = []
        current_subline: list[str] = [""]
        spinner = spinner_cls("dots")
        ansi_re = re.compile(r"\x1b\[[0-9;]*[a-zA-Z]")

        def _read_stream(stream: Any, lines_buf: list[str], is_stdout: bool) -> None:
            try:
                with suppress(Exception):
                    for raw_line in iter(stream.readline, ""):
                        lines_buf.append(raw_line)
                        if is_stdout:
                            cleaned = ansi_re.sub("", raw_line).strip()
                            if cleaned:
                                current_subline[0] = cleaned
            finally:
                with suppress(Exception):
                    stream.close()

        t_out = threading.Thread(
            target=_read_stream, args=(proc.stdout, stdout_lines, True), daemon=True
        )
        t_err = threading.Thread(
            target=_read_stream, args=(proc.stderr, stderr_lines, False), daemon=True
        )
        t_out.start()
        t_err.start()

        def _build_grid(sub: str = "") -> Table:
            grid = table_cls.grid(expand=False)
            grid.add_column()
            grid.add_column(width=STATUS_WIDTH)
            grid.add_column()
            grid.add_column()
            grid.add_row(INDENT, spinner, GAP, title)
            if sub:
                prefix_len = 2 + STATUS_WIDTH + 2 + 2
                max_sub_len = max(10, console_width - prefix_len)
                truncated = sub if len(sub) <= max_sub_len else sub[: max_sub_len - 1] + "…"
                grid.add_row(INDENT, "", GAP, f"[dim]↳ {escape(truncated)}[/dim]")
            return grid

        deadline = time.monotonic() + timeout
        try:
            with live_cls(
                keep_osc_progress(_build_grid()),
                console=console,
                transient=True,
                refresh_per_second=10,
            ) as live:
                while proc.poll() is None:
                    if time.monotonic() > deadline:
                        proc.terminate()
                        try:
                            proc.wait(timeout=2)
                        except subprocess.TimeoutExpired:
                            proc.kill()
                        raise subprocess.TimeoutExpired(command, timeout)
                    sub = current_subline[0]
                    live.update(keep_osc_progress(_build_grid(sub)))
                    getattr(time_mod, "sleep", time.sleep)(0.08)
        except KeyboardInterrupt:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
            raise

        t_out.join(timeout=1.0)
        t_err.join(timeout=1.0)
        return SimpleNamespace(
            returncode=proc.returncode if proc.returncode is not None else 1,
            stdout="".join(stdout_lines),
            stderr="".join(stderr_lines),
        )

    def _run_step(
        self, command: list[str], console: Console, title: str
    ) -> tuple[bool, bool, bool]:
        if os.geteuid() == 0 and command and command[0] == "sudo":
            command = command[1:]
        console_width = getattr(console, "width", 80) or 80
        is_interactive = (
            bool(getattr(console, "is_terminal", False))
            and not os.environ.get("NO_COLOR")
            and not os.environ.get("NO_ANIMATION")
            and not os.environ.get("DOTDOCTOR_NO_ANIMATION")
        )
        needs_input = (
            any(name in command for name in {"pacman", "yay", "paru"})
            and any(flag in command for flag in {"-Sy", "-Su", "-S"})
            and "--noconfirm" not in command
        )
        sub_run = getattr(su, "subprocess", subprocess).run
        orig_run = getattr(su, "_ORIGINAL_SUBPROCESS_RUN", _ORIGINAL_SUBPROCESS_RUN)
        helper_update = command[:2] in (["yay", "-Syu"], ["paru", "-Syu"])
        position = pacman_log_position() if helper_update else None
        completed: Any
        try:
            if needs_input:
                # Pacman/AUR review prompts must remain visible and retain stdin.
                # A pipe reader can hide a prompt without a newline and deadlock.
                completed = sub_run(command, check=False, env={**os.environ, "LC_ALL": "C"})
            elif is_interactive and hasattr(console, "status") and sub_run is orig_run:
                completed = self._run_streaming_step(
                    command, console, title, console_width, timeout=300.0
                )
            else:
                completed = sub_run(
                    command,
                    check=False,
                    capture_output=True,
                    text=True,
                    timeout=300,
                )
        except subprocess.TimeoutExpired:
            for line_text in format_status_line(
                STATUS_FAIL, title, detail="(timed out)", width=console_width
            ):
                console.print(line_text)
            return True, True, False
        except (OSError, subprocess.SubprocessError) as exc:
            for line_text in format_status_line(
                STATUS_FAIL, title, detail=f"(failed to start: {exc})", width=console_width
            ):
                console.print(line_text)
            return True, False, False

        stderr_output = (getattr(completed, "stderr", "") or "").strip()
        stdout_output = (getattr(completed, "stdout", "") or "").strip()
        combined_output = f"{stdout_output}\n{stderr_output}".strip()
        self._last_step_output = combined_output
        is_mirror_fn = getattr(su, "_is_mirror_failure", _is_mirror_failure)
        is_net_failure = is_mirror_fn(combined_output)

        if completed.returncode != 0:
            upgraded = completed_upgrades_since(position)
            failures = (
                yay_integrity_failures(combined_output) if command[:2] == ["yay", "-Syu"] else []
            )
            partial = bool(
                upgraded
                and failures
                and upgraded.isdisjoint(failures)
                and not is_net_failure
                and combined_output.count("error making:") == len(failures)
            )
            for line_text in format_status_line(
                STATUS_WARN if partial else STATUS_FAIL,
                title,
                detail=f"(exit={completed.returncode})",
                width=console_width,
            ):
                console.print(line_text)
            if upgraded:
                expected = self.expected_packages
                if (
                    expected
                    and expected == upgraded.union(failures)
                    and upgraded.isdisjoint(failures)
                ):
                    console.print(f"        {len(upgraded)} of {len(expected)} packages updated")
                else:
                    noun = "package" if len(upgraded) == 1 else "packages"
                    console.print(f"        {len(upgraded)} {noun} updated")
            for package in failures:
                console.print(f"        Failed: {package} (source integrity check failed)")
                console.print(f"        fix: yay -S -- {package}")
                console.print("        Choose a clean build for this package only.")
            error_text = stderr_output if stderr_output else stdout_output
            if error_text:
                error_lines = [line.rstrip() for line in error_text.splitlines() if line.strip()]
                prefix = "        │ "
                avail_width = max(15, console_width - len(prefix))
                if len(error_lines) > 10:
                    omitted = len(error_lines) - 10
                    console.print(f"        [dim]│ ({omitted} lines omitted)[/dim]")
                    error_lines = error_lines[-10:]
                for err_line in error_lines:
                    wrapped_err = textwrap.wrap(err_line, width=avail_width) or [err_line]
                    for i, w in enumerate(wrapped_err):
                        p = prefix if i == 0 else "          "
                        console.print(f"[dim]{p}{escape(w)}[/dim]")
            return True, is_net_failure, partial

        detect_step_fn = getattr(su, "_detect_step_updates", _detect_step_updates)
        had_updates = needs_input or detect_step_fn(command, stdout_output, stderr_output)
        for line_text in format_status_line(STATUS_DONE, title, width=console_width):
            console.print(line_text)
        return False, False, had_updates


__all__ = [
    "SystemUpgradeService",
    "detect_snapshot_tool",
]
