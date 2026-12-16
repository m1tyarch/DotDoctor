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
