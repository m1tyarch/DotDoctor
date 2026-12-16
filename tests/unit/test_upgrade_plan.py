"""--sysup runs exactly the plan decided before it starts, as `?` shows it."""

import io
from types import SimpleNamespace

import pytest
from rich.console import Console

from dotdoctor.application import system_update as updates
from dotdoctor.domain.context import ScanContext
from dotdoctor.domain.models import Severity


@pytest.fixture
def run_sysup(monkeypatch, tmp_path):
    context = ScanContext("system", tmp_path, tmp_path, "/bin", "/bin/bash")

    def start(tools, aur_helper=None, snapshot_tool=None, euid=1000):
        monkeypatch.setattr(updates.os, "geteuid", lambda: euid)
        monkeypatch.setattr(
            updates.shutil, "which", lambda name: f"/usr/bin/{name}" if name in tools else None
        )
        monkeypatch.setattr(
            updates.subprocess, "run", lambda *a, **k: SimpleNamespace(returncode=0)
        )
        monkeypatch.setattr(
            updates,
            "detect_disk_space_status",
            lambda: updates.DiskSpaceStatus(100 * 1024**3, 1024**3, Severity.PASS, "ok", None),
        )
        monkeypatch.setattr(updates.MaintenanceChecks, "run", lambda self, ctx, ids: [])
        monkeypatch.setattr(updates, "detect_pacnew_files", list)
        monkeypatch.setattr(
            updates, "detect_reboot_status", lambda: updates.RebootStatus(False, None, "t", ["t"])
        )
        monkeypatch.setattr(
            updates,
            "capture",
            lambda cmd, timeout: SimpleNamespace(returncode=2, stdout="", stderr=""),
        )
        monkeypatch.setattr(
            updates.MaintenanceState, "record_sysup", lambda self: None, raising=False
        )
        service = updates.SystemUpgradeService(
            is_online_fn=lambda: True,
            aur_helper_fn=lambda: aur_helper,
            snapshot_tool_fn=lambda: snapshot_tool,
        )
        ran = []
        monkeypatch.setattr(
            service,
            "_run_step",
            lambda command, console, title: ran.append((command, title)) or (False, False, True),
        )
        plan = service.plan(context)
        code = service.run(context, Console(file=io.StringIO()), plan=plan)
        return plan, ran, code

    return start


def planned(plan):
    steps = [plan.snapshot, plan.mirrors, plan.packages, *plan.optional]
    return [(list(command), title) for step in steps for command, title in step.commands]


@pytest.mark.parametrize(
    ("tools", "aur_helper", "snapshot_tool", "euid"),
    [
        ({"pacman"}, None, None, 1000),
        ({"pacman", "paccache", "flatpak", "fwupdmgr", "reflector"}, "paru", "snapper", 1000),
        ({"pacman", "cachyos-rate-mirrors", "paccache"}, "yay", "timeshift", 1000),
        ({"pacman", "paccache"}, "paru", "snapper", 0),
    ],
)
def test_sysup_runs_exactly_the_planned_commands(run_sysup, tools, aur_helper, snapshot_tool, euid):
    plan, ran, code = run_sysup(tools, aur_helper, snapshot_tool, euid)
    assert code == 0
    assert ran == planned(plan)


def test_plan_names_every_stage_it_skips(run_sysup):
    plan, _, _ = run_sysup({"pacman"})
    assert plan.snapshot.skip_detail == "(no snapshot tool configured)"
    assert plan.mirrors.skip_detail == "(no supported mirror tool installed)"
    assert plan.packages.commands == (
        (("sudo", "pacman", "-Syu", "--noconfirm"), "System update (pacman)"),
    )
    skipped = [step.title for step in plan.optional if not step.commands and step.record_skip]
    assert skipped == ["Flatpak update", "Oh-My-Zsh update", "Firmware update"]


def test_root_plan_skips_the_aur_helper_and_says_why(run_sysup):
    plan, _, _ = run_sysup({"pacman"}, aur_helper="paru", euid=0)
    assert plan.packages.title == "System update (pacman)"
    assert plan.packages.note is not None and "paru" in plan.packages.note


def _plan(snapshot_tool="snapper", note=None):
    from dotdoctor.application.upgrade import PlannedStep, UpgradePlan, _commands

    snapshot = (
        PlannedStep(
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
        if snapshot_tool
        else PlannedStep("Pre-update snapshot", skip_detail="(no snapshot tool configured)")
    )
    return UpgradePlan(
        snapshot=snapshot,
        snapshot_tool=snapshot_tool,
        mirrors=PlannedStep("Mirror refresh", skip_detail="(no supported mirror tool installed)"),
        keyring_checked=True,
        packages=PlannedStep(
            "System update (pacman)",
            _commands((["sudo", "pacman", "-Syu", "--noconfirm"], "System update (pacman)")),
            note=note,
        ),
        optional=(
            PlannedStep("Flatpak update", skip_detail="(not installed)"),
            PlannedStep(
                "Pacman cache cleanup",
                _commands(
                    (["sudo", "paccache", "-rk2"], "keep 2"),
                    (["sudo", "paccache", "-ruk0"], "uninstalled"),
                ),
            ),
        ),
    )


def test_question_mark_prints_the_commands_in_order_and_the_undo(monkeypatch):
    from dotdoctor.cli.render import print_upgrade_plan

    monkeypatch.setattr("dotdoctor.cli.render.os.geteuid", lambda: 1000)
    out = io.StringIO()
    print_upgrade_plan(Console(file=out, width=100), _plan())
    lines = [line for line in out.getvalue().splitlines() if line.strip()]
    assert lines == [
        "        First checks network, disk space and Arch news; each can stop the update",
        "        before anything changes.",
        "        sudo snapper create -d 'dotdoctor pre-sysup' -t single -p",
        "        If a signing-key update is pending, it is installed first.",
        "        sudo pacman -Syu --noconfirm",
        "        sudo paccache -rk2",
        "        sudo paccache -ruk0",
        "        Skipped: Mirror refresh, Flatpak update",
        "        Undo: sudo snapper rollback",
    ]


def test_question_mark_shows_root_commands_without_sudo_and_no_undo(monkeypatch):
    from dotdoctor.cli.render import print_upgrade_plan

    monkeypatch.setattr("dotdoctor.cli.render.os.geteuid", lambda: 0)
    out = io.StringIO()
    print_upgrade_plan(Console(file=out, width=100), _plan(snapshot_tool=None, note="Root note."))
    text = out.getvalue()
    assert "        pacman -Syu --noconfirm\n" in text
    assert "sudo" not in text
    assert "Root note." in text
    assert "Undo" not in text
    assert "Skipped: Pre-update snapshot, Mirror refresh, Flatpak update" in text


def test_long_prose_wraps_at_the_text_column(monkeypatch):
    from dataclasses import replace

    from dotdoctor.application.upgrade import PlannedStep
    from dotdoctor.cli.render import print_upgrade_plan

    plan = _plan()
    skipped = tuple(PlannedStep(f"Optional stage {n}", skip_detail="(x)") for n in range(9))
    out = io.StringIO()
    print_upgrade_plan(Console(file=out, width=100), replace(plan, optional=skipped))
    rows = [row for row in out.getvalue().splitlines() if row.strip()]
    assert all(row.startswith("        ") and len(row) <= 80 for row in rows)


def test_update_after_question_mark_runs_the_plan_it_showed(monkeypatch):
    from typer.testing import CliRunner

    from dotdoctor.cli.app import app
    from dotdoctor.domain.config import DotDoctorConfig
    from dotdoctor.domain.models import CheckResult, ScanReport

    shown = _plan()
    received = []

    class Upgrade:
        def __init__(self, **kwargs):
            pass

        def plan(self, context):
            return shown

        def run(self, context, console, plan=None):
            received.append(plan)
            return 0

    replies = iter(["?", "y"])
    monkeypatch.setattr("dotdoctor.cli.prompt.typer.prompt", lambda text, **k: next(replies))
    monkeypatch.setattr("dotdoctor.cli.app.SystemUpgradeService", Upgrade)
    monkeypatch.setattr("dotdoctor.cli.app.pending_download_bytes", lambda: 48 * 1024**2)
    monkeypatch.setattr("dotdoctor.cli.app.load_config", lambda *a: DotDoctorConfig())
    monkeypatch.setattr(updates.SystemDryRunService, "build_tasks", lambda *a, **kw: [])
    outdated = ScanReport(
        profile="system",
        results=[
            CheckResult(
                check_id="sys.packages", severity=Severity.OUTD, message="1 update available"
            )
        ],
    )
    monkeypatch.setattr(updates.SystemDryRunService, "run_with_progress", lambda *a, **k: outdated)
    monkeypatch.setattr(
        updates.SystemDryRunService,
        "run",
        lambda *a, **kw: ScanReport(profile="system", results=[]),
    )
    result = CliRunner().invoke(app, [])
    assert result.exit_code == 0, result.output
    assert received == [shown]
    assert "sudo pacman -Syu --noconfirm" in result.output
    assert "Downloads 48.0 MiB of official packages." in result.output


@pytest.mark.parametrize(
    ("download", "aur", "expected"),
    [
        (411435, False, "Downloads 401.8 KiB of official packages."),
        (0, False, "Official packages are already downloaded."),
        (
            3 * 1024**2,
            True,
            "Downloads 3.0 MiB of official packages; AUR builds not counted.",
        ),
    ],
)
def test_question_mark_shows_the_download_after_the_package_command(
    monkeypatch, download, aur, expected
):
    from dataclasses import replace

    from dotdoctor.application.upgrade import PlannedStep, _commands
    from dotdoctor.cli.render import print_upgrade_plan

    monkeypatch.setattr("dotdoctor.cli.render.os.geteuid", lambda: 1000)
    plan = _plan()
    if aur:
        title = "System and AUR update (paru)"
        command = ["paru", "-Syu", "--noconfirm", "--sudoloop"]
        plan = replace(plan, packages=PlannedStep(title, _commands((command, title))))
    out = io.StringIO()
    print_upgrade_plan(Console(file=out, width=100), plan, download)
    rows = [row.strip() for row in out.getvalue().splitlines() if row.strip()]
    package_row = next(i for i, row in enumerate(rows) if "-Syu" in row)
    assert rows[package_row + 1] == expected


def test_unknown_download_is_left_out(monkeypatch):
    from dotdoctor.cli.render import print_upgrade_plan

    out = io.StringIO()
    print_upgrade_plan(Console(file=out, width=100), _plan(), None)
    assert "Download" not in out.getvalue() and "downloaded" not in out.getvalue()
