import io
import shlex
import subprocess
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest
import typer
from rich.console import Console
from typer.testing import CliRunner

from dotdoctor.application.auto_fix import FixOutcome, InteractiveAutoFixer
from dotdoctor.domain.context import ScanContext
from dotdoctor.domain.models import CheckResult, ScanReport, Severity


def _context(tmp_path: Path) -> ScanContext:
    return ScanContext(
        profile="system",
        cwd=tmp_path,
        home=tmp_path,
        path_value="/usr/bin",
        shell="/bin/bash",
    )


def test_fix_sys_orphans_removes_packages(monkeypatch, tmp_path: Path) -> None:
    context = _context(tmp_path)
    fixer = InteractiveAutoFixer(Console())

    commands = []

    def fake_run(cmd, *args, **kwargs):
        commands.append(cmd)
        if cmd == ["pacman", "-Qtdq"]:
            return SimpleNamespace(returncode=0, stdout="libfoo\nlibbar\n", stderr="")
        if cmd[:2] == ["pacman", "-Rs"]:
            return SimpleNamespace(
                returncode=0, stdout="libfoo\t1.0\t1024\nlibbar\t2.0\t2048\n", stderr=""
            )
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(
        "dotdoctor.application.auto_fix.shutil.which", lambda name: f"/usr/bin/{name}"
    )
    monkeypatch.setattr("dotdoctor.application.auto_fix.subprocess.run", fake_run)
    monkeypatch.setattr("dotdoctor.application.auto_fix.typer.confirm", lambda *a, **k: True)

    result = CheckResult(
        check_id="sys.orphans",
        severity=Severity.WARN,
        message="2 orphan packages found",
        details={"orphans": ["libfoo", "libbar"]},
    )
    outcome = fixer._fix_sys_orphans(context, result)

    assert outcome.changed is True
    assert "Removed 2 packages" in outcome.note
    assert commands == [
        ["pacman", "-Qtdq"],
        ["pacman", "-Rs", "--print-format", "%n\t%v\t%s", "--", "libbar", "libfoo"],
        ["sudo", "-n", "-v"],
        ["pacman", "-Qtdq"],
        ["pacman", "-Rs", "--print-format", "%n\t%v\t%s", "--", "libbar", "libfoo"],
        ["sudo", "-n", "pacman", "-Rn", "--noconfirm", "--", "libbar", "libfoo"],
    ]


def test_fix_sys_orphans_queries_when_details_empty(monkeypatch, tmp_path: Path) -> None:
    context = _context(tmp_path)
    fixer = InteractiveAutoFixer(Console())

    commands = []

    def fake_run(cmd, *args, **kwargs):
        commands.append(cmd)
        if cmd == ["pacman", "-Qtdq"]:
            return SimpleNamespace(returncode=0, stdout="orphan1\norphan2\n", stderr="")
        if cmd[:2] == ["pacman", "-Rs"]:
            return SimpleNamespace(
                returncode=0, stdout="orphan1\t1.0\t1024\norphan2\t2.0\t2048\n", stderr=""
            )
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(
        "dotdoctor.application.auto_fix.shutil.which", lambda name: f"/usr/bin/{name}"
    )
    monkeypatch.setattr("dotdoctor.application.auto_fix.subprocess.run", fake_run)
    monkeypatch.setattr("dotdoctor.application.auto_fix.typer.confirm", lambda *a, **k: True)

    result = CheckResult(
        check_id="sys.orphans",
        severity=Severity.WARN,
        message="orphan packages found",
        details={},
    )
    outcome = fixer._fix_sys_orphans(context, result)

    assert outcome.changed is True
    assert "Removed 2 packages" in outcome.note
    assert ["sudo", "-n", "pacman", "-Rn", "--noconfirm", "--", "orphan1", "orphan2"] in commands


def test_fix_sys_cache_runs_paccache(monkeypatch, tmp_path: Path) -> None:
    context = _context(tmp_path)
    fixer = InteractiveAutoFixer(Console())

    commands = []

    def fake_run(cmd, *args, **kwargs):
        commands.append(cmd)
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(
        "dotdoctor.application.auto_fix.shutil.which", lambda name: f"/usr/bin/{name}"
    )
    monkeypatch.setattr("dotdoctor.application.auto_fix.subprocess.run", fake_run)

    result = CheckResult(
        check_id="sys.cache",
        severity=Severity.WARN,
        message="5.0 GiB in pacman cache",
    )
    outcome = fixer._fix_sys_cache(context, result)

    assert outcome.changed is True
    assert outcome.note == "Cleaned pacman package cache."
    assert commands == [
        ["sudo", "-n", "-v"],
        ["sudo", "-n", "paccache", "-rk2"],
        ["sudo", "-n", "paccache", "-ruk0"],
    ]


def test_fix_sys_cache_k1_uninstalled_and_zero_candidates(monkeypatch, tmp_path: Path) -> None:
    context = _context(tmp_path)
    fixer = InteractiveAutoFixer(Console())
    commands: list[list[str]] = []

    def fake_run(cmd, *args, **kwargs):
        commands.append(cmd)
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(
        "dotdoctor.application.auto_fix.shutil.which", lambda name: f"/usr/bin/{name}"
    )
    monkeypatch.setattr("dotdoctor.application.auto_fix.subprocess.run", fake_run)

    k1_result = CheckResult(
        check_id="sys.cache",
        severity=Severity.WARN,
        message="5.0 GiB in pacman cache (2.4 GiB reclaimable by keeping 1 version)",
        details={
            "total_bytes": 5 * 1024**3 + 1,
            "candidates": 8,
            "saved": "2.4 GiB",
            "keep_versions": 1,
        },
    )
    assert "Keep only 1 package version (2.4 GiB reclaimable)" in fixer._build_prompt_message(
        k1_result
    )
    assert fixer.can_fix(k1_result) is True
    assert fixer._fix_sys_cache(context, k1_result).changed is True
    assert commands == [
        ["sudo", "-n", "-v"],
        ["sudo", "-n", "paccache", "-rk1"],
        ["sudo", "-n", "paccache", "-ruk0"],
    ]

    commands.clear()
    uninst_result = CheckResult(
        check_id="sys.cache",
        severity=Severity.WARN,
        message="5.0 GiB in pacman cache (1.1 GiB from uninstalled packages)",
        details={
            "total_bytes": 5 * 1024**3 + 1,
            "candidates": 3,
            "saved": "1.1 GiB",
            "uninstalled_only": True,
        },
    )
    assert "uninstalled packages (1.1 GiB reclaimable)" in fixer._build_prompt_message(
        uninst_result
    )
    assert fixer._fix_sys_cache(context, uninst_result).changed is True
    assert commands == [
        ["sudo", "-n", "-v"],
        ["sudo", "-n", "paccache", "-ruk0"],
    ]

    zero_result = CheckResult(
        check_id="sys.cache",
        severity=Severity.WARN,
        message="5.0 GiB in pacman cache",
        details={"total_bytes": 5 * 1024**3 + 1, "candidates": 0},
    )
    assert fixer.can_fix(zero_result) is False


def test_fix_sys_flatpak_unused(monkeypatch, tmp_path: Path) -> None:
    context = _context(tmp_path)
    fixer = InteractiveAutoFixer(Console())

    commands = []

    def fake_run(cmd, *args, **kwargs):
        commands.append(cmd)
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(
        "dotdoctor.application.auto_fix.shutil.which", lambda name: f"/usr/bin/{name}"
    )
    monkeypatch.setattr("dotdoctor.application.auto_fix.subprocess.run", fake_run)

    result = CheckResult(
        check_id="sys.flatpak-unused",
        severity=Severity.WARN,
        message="3 unused runtimes",
    )
    outcome = fixer._fix_sys_flatpak_unused(context, result)

    assert outcome.changed is True
    assert outcome.note == "Removed unused Flatpak runtimes."
    assert commands == [["flatpak", "uninstall", "--unused", "-y"]]


def test_fix_sys_pacnew(monkeypatch, tmp_path: Path) -> None:
    context = _context(tmp_path)
    fixer = InteractiveAutoFixer(Console())

    commands = []

    def fake_run(cmd, *args, **kwargs):
        commands.append(cmd)
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(
        "dotdoctor.application.auto_fix.shutil.which", lambda name: f"/usr/bin/{name}"
    )
    monkeypatch.setattr("dotdoctor.application.auto_fix.subprocess.run", fake_run)
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)

    result = CheckResult(
        check_id="sys.pacnew",
        severity=Severity.WARN,
        message="1 .pacnew file found",
    )
    outcome = fixer._fix_sys_pacnew(context, result)

    assert outcome.changed is True
    assert outcome.note == "Reviewed .pacnew files with pacdiff."
    assert commands == [["sudo", "pacdiff"]]


def test_fix_sys_pacnew_requires_tty(monkeypatch, tmp_path: Path) -> None:
    context = _context(tmp_path)
    fixer = InteractiveAutoFixer(Console())
    monkeypatch.setattr(
        "dotdoctor.application.auto_fix.shutil.which", lambda name: f"/usr/bin/{name}"
    )
    monkeypatch.setattr("sys.stdin.isatty", lambda: False)
    result = CheckResult(
        check_id="sys.pacnew",
        severity=Severity.WARN,
        message="1 .pacnew file found",
    )
    outcome = fixer._fix_sys_pacnew(context, result)
    assert outcome.changed is False
    assert "Interactive TTY is required" in outcome.note


def test_fix_sys_pacnew_root_runs_without_sudo(monkeypatch, tmp_path: Path) -> None:
    context = _context(tmp_path)
    fixer = InteractiveAutoFixer(Console())
    commands = []
    monkeypatch.setattr(
        "dotdoctor.application.auto_fix.shutil.which", lambda name: f"/usr/bin/{name}"
    )
    monkeypatch.setattr(
        "dotdoctor.application.auto_fix.subprocess.run",
        lambda cmd, **kw: commands.append(cmd) or SimpleNamespace(returncode=0),
    )
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    monkeypatch.setattr("dotdoctor.application.auto_fix.os.geteuid", lambda: 0)
    result = CheckResult(
        check_id="sys.pacnew",
        severity=Severity.WARN,
        message="1 .pacnew file found",
    )
    outcome = fixer._fix_sys_pacnew(context, result)
    assert outcome.changed is True
    assert commands == [["pacdiff"]]


def test_fix_sys_journal(monkeypatch, tmp_path: Path) -> None:
    context = _context(tmp_path)
    fixer = InteractiveAutoFixer(Console())

    commands = []

    def fake_run(cmd, *args, **kwargs):
        commands.append(cmd)
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(
        "dotdoctor.application.auto_fix.shutil.which", lambda name: f"/usr/bin/{name}"
    )
    monkeypatch.setattr("dotdoctor.application.auto_fix.subprocess.run", fake_run)

    result = CheckResult(
        check_id="sys.journal",
        severity=Severity.WARN,
        message="4.5 GiB in journal logs",
    )
    outcome = fixer._fix_sys_journal(context, result)

    assert outcome.changed is True
    assert outcome.note == "Vacuumed systemd journal logs to 1G."
    assert commands == [
        ["sudo", "-n", "-v"],
        ["sudo", "-n", "journalctl", "--vacuum-size=1G"],
    ]


@pytest.mark.parametrize("request_code", [0, 1])
def test_fix_sys_reboot(monkeypatch, tmp_path: Path, request_code: int) -> None:
    context = _context(tmp_path)
    fixer = InteractiveAutoFixer(Console())

    commands = []

    def fake_run(cmd, *args, **kwargs):
        commands.append((cmd, kwargs))
        return SimpleNamespace(returncode=0 if cmd == ["sudo", "-v"] else request_code)

    monkeypatch.setattr(
        "dotdoctor.application.auto_fix.shutil.which", lambda name: f"/usr/bin/{name}"
    )
    monkeypatch.setattr("dotdoctor.application.auto_fix.subprocess.run", fake_run)

    result = CheckResult(
        check_id="sys.reboot",
        severity=Severity.WARN,
        message="reboot required",
    )
    outcome = fixer._fix_sys_reboot(context, result)

    assert outcome.changed is (request_code == 0)
    assert outcome.note == (
        "Reboot request accepted." if request_code == 0 else "Reboot command failed (exit=1)."
    )
    assert commands == [
        (["sudo", "-v"], {"check": False, "timeout": 120}),
        (
            ["sudo", "-n", "systemctl", "--no-ask-password", "reboot"],
            {"check": False, "timeout": 15},
        ),
    ]


def test_reboot_fallback_is_bounded_and_noninteractive(monkeypatch, tmp_path):
    commands = []

    def fake_run(command, **kwargs):
        commands.append((command, kwargs))
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr("dotdoctor.application.auto_fix.subprocess.run", fake_run)
    monkeypatch.setattr("dotdoctor.application.auto_fix.shutil.which", lambda name: None)
    result = CheckResult(check_id="sys.reboot", severity=Severity.WARN, message="reboot required")
    outcome = InteractiveAutoFixer(Console(file=io.StringIO()))._fix_sys_reboot(
        _context(tmp_path), result
    )
    assert outcome.changed is True
    assert commands[-1] == (["sudo", "-n", "reboot"], {"check": False, "timeout": 15})


def test_reboot_confirmation_defaults_to_no_with_real_prompt(monkeypatch, tmp_path):
    app = typer.Typer()
    fixer = InteractiveAutoFixer(Console())

    def forbidden(*args):
        raise AssertionError("Pressing Enter must not authenticate or request a reboot")

    monkeypatch.setattr(fixer, "_fix_sys_reboot", forbidden)
    report = ScanReport(
        profile="system",
        results=[
            CheckResult(check_id="sys.reboot", severity=Severity.WARN, message="reboot required")
        ],
    )

    @app.command()
    def run():
        fixer.apply(report, _context(tmp_path))

    result = CliRunner().invoke(app, [], input="\n")

    assert result.exit_code == 0
    assert "[y/N]" in result.output
    assert "Skipped by user" in result.output


@pytest.mark.parametrize("phase", ["authentication", "request"])
def test_reboot_timeouts_do_not_retry_or_claim_success(monkeypatch, tmp_path, phase):
    commands = []

    def fake_run(command, **kwargs):
        commands.append(command)
        if phase == "authentication" or command[:2] != ["sudo", "-v"]:
            raise subprocess.TimeoutExpired(command, kwargs["timeout"])
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr("dotdoctor.application.auto_fix.subprocess.run", fake_run)
    monkeypatch.setattr(
        "dotdoctor.application.auto_fix.shutil.which", lambda name: f"/usr/bin/{name}"
    )
    result = CheckResult(check_id="sys.reboot", severity=Severity.WARN, message="reboot required")
    outcome = InteractiveAutoFixer(Console(file=io.StringIO()))._fix_sys_reboot(
        _context(tmp_path), result
    )
    assert outcome.changed is False
    assert "timed out" in outcome.note
    if phase == "authentication":
        assert commands == [["sudo", "-v"]]
        assert "no reboot requested" in outcome.note
    else:
        assert len(commands) == 2
        assert "state is unknown" in outcome.note
        assert "systemctl list-jobs" in outcome.note


def test_denied_reboot_authentication_never_sends_request(monkeypatch, tmp_path):
    commands = []

    def fake_run(command, **kwargs):
        commands.append(command)
        return SimpleNamespace(returncode=1)

    monkeypatch.setattr("dotdoctor.application.auto_fix.subprocess.run", fake_run)
    result = CheckResult(check_id="sys.reboot", severity=Severity.WARN, message="reboot required")
    outcome = InteractiveAutoFixer(Console(file=io.StringIO()))._fix_sys_reboot(
        _context(tmp_path), result
    )
    assert commands == [["sudo", "-v"]]
    assert outcome.changed is False
    assert "no reboot requested" in outcome.note


@pytest.mark.parametrize("accepted", [True, False])
def test_reboot_is_last_has_no_spinner_and_is_not_verified_before_boot(
    monkeypatch, tmp_path, accepted
):
    output = io.StringIO()
    console = Console(file=output, force_terminal=True)
    fixer = InteractiveAutoFixer(console)
    actions = []
    prompts = []
    spinner_active = [False]

    @contextmanager
    def status(*args, **kwargs):
        spinner_active[0] = True
        try:
            yield
        finally:
            spinner_active[0] = False

    def confirm(prompt, default):
        prompts.append((prompt, default))
        return True

    def clean(context, result):
        actions.append("cache")
        return FixOutcome(True, "Cache cleaned.")

    def reboot(context, result):
        assert spinner_active[0] is False
        actions.append("reboot")
        return FixOutcome(
            accepted, "Reboot request accepted." if accepted else "Reboot request timed out."
        )

    def verify(result, context):
        assert result.check_id == "sys.cache", "Reboot completion needs a new boot"
        return CheckResult(check_id="sys.cache", severity=Severity.PASS, message="cache clean")

    monkeypatch.setattr(console, "status", status)
    monkeypatch.setattr("dotdoctor.application.auto_fix.typer.confirm", confirm)
    monkeypatch.setattr(fixer, "_fix_sys_cache", clean)
    monkeypatch.setattr(fixer, "_fix_sys_reboot", reboot)
    monkeypatch.setattr(fixer, "_verify", verify)
    report = ScanReport(
        profile="system",
        results=[
            CheckResult(check_id="sys.reboot", severity=Severity.WARN, message="reboot required"),
            CheckResult(check_id="sys.cache", severity=Severity.WARN, message="cache too large"),
        ],
    )

    updated = fixer.apply(report, _context(tmp_path))

    assert actions == ["cache", "reboot"]
    assert [result.check_id for result in updated.results] == ["sys.reboot", "sys.cache"]
    assert prompts[-1][1] is False
    assert updated.get_result("sys.cache").severity == Severity.PASS
    reboot_result = updated.get_result("sys.reboot")
    assert reboot_result.severity == Severity.WARN
    assert reboot_result.details.get("reboot_requested", False) is accepted
    if accepted:
        assert reboot_result.details["verified"] is False
        assert "next boot" in reboot_result.message
    else:
        assert "timed out" in output.getvalue()
        assert "No changes applied" not in output.getvalue()


def test_fix_sys_services(monkeypatch, tmp_path: Path) -> None:
    context = _context(tmp_path)
    fixer = InteractiveAutoFixer(Console())

    commands = []

    def fake_run(cmd, *args, **kwargs):
        commands.append(cmd)
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(
        "dotdoctor.application.auto_fix.shutil.which", lambda name: f"/usr/bin/{name}"
    )
    monkeypatch.setattr("dotdoctor.application.auto_fix.subprocess.run", fake_run)

    result = CheckResult(
        check_id="sys.services",
        severity=Severity.FAIL,
        message="2 failed units",
        details={"failed_units": ["httpd.service", "backup.timer (user)"]},
    )
    outcome = fixer._fix_sys_services(context, result)

    assert outcome.changed is True
    assert "Reset failed systemd units." in outcome.note
    assert commands == [
        ["sudo", "-n", "-v"],
        ["sudo", "-n", "systemctl", "--no-ask-password", "reset-failed", "httpd.service"],
        ["systemctl", "--no-ask-password", "--user", "reset-failed", "backup.timer"],
    ]


def test_fix_sys_services_under_sudo_resets_the_invoking_users_units(
    monkeypatch, tmp_path: Path
) -> None:
    commands = []
    monkeypatch.setattr(
        "dotdoctor.application.auto_fix.shutil.which", lambda name: f"/usr/bin/{name}"
    )
    monkeypatch.setattr(
        "dotdoctor.application.auto_fix.subprocess.run",
        lambda cmd, *a, **kw: commands.append(cmd) or SimpleNamespace(returncode=0),
    )
    monkeypatch.setattr(
        "dotdoctor.application.auto_fix.user_manager_command",
        lambda: ["systemctl", "--user", "--machine=admin@.host"],
    )
    result = CheckResult(
        check_id="sys.services",
        severity=Severity.FAIL,
        message="1 failed unit",
        details={"failed_units": ["broken.service (user)"]},
    )
    outcome = InteractiveAutoFixer(Console())._fix_sys_services(_context(tmp_path), result)
    assert outcome.changed is True
    assert commands[-1] == [
        "systemctl",
        "--no-ask-password",
        "--user",
        "--machine=admin@.host",
        "reset-failed",
        "broken.service",
    ]


def test_fix_sys_services_empty_or_invalid(monkeypatch, tmp_path: Path) -> None:
    context = _context(tmp_path)
    fixer = InteractiveAutoFixer(Console())

    commands = []

    def fake_run(cmd, *args, **kwargs):
        commands.append(cmd)
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(
        "dotdoctor.application.auto_fix.shutil.which", lambda name: f"/usr/bin/{name}"
    )
    monkeypatch.setattr("dotdoctor.application.auto_fix.subprocess.run", fake_run)

    # Empty details
    result = CheckResult(
        check_id="sys.services",
        severity=Severity.FAIL,
        message="failed units",
        details={},
    )
    outcome = fixer._fix_sys_services(context, result)
    assert outcome.changed is False
    assert "No valid failed units" in outcome.note
    assert commands == []

    # Invalid unit names (command injection prevention)
    result_invalid = CheckResult(
        check_id="sys.services",
        severity=Severity.FAIL,
        message="failed units",
        details={"failed_units": ["bad;rm -rf /", "invalid unit name"]},
    )
    outcome_invalid = fixer._fix_sys_services(context, result_invalid)
    assert outcome_invalid.changed is False
    assert "No valid failed units" in outcome_invalid.note
    assert commands == []


def test_can_fix_and_action_targets_sys_services() -> None:
    fixer = InteractiveAutoFixer(Console())
    with_units = CheckResult(
        check_id="sys.services",
        severity=Severity.FAIL,
        message="failed units",
        details={"failed_units": ["service1.service", "service2.timer (user)"]},
    )
    without_units = CheckResult(
        check_id="sys.services",
        severity=Severity.FAIL,
        message="failed units",
        details={"failed_units": []},
    )
    no_details = CheckResult(
        check_id="sys.services",
        severity=Severity.FAIL,
        message="failed units",
    )

    assert fixer.can_fix(with_units) is True
    assert fixer.can_fix(without_units) is False
    assert fixer.can_fix(no_details) is False
    assert fixer._action_targets(with_units) == ["service1.service", "service2.timer (user)"]
    assert fixer._action_targets(no_details) == []


# Findings a checker could not establish, as seen in a Docker sysup run.
UNVERIFIED = [
    CheckResult(
        check_id="sys.reboot",
        severity=Severity.WARN,
        message="installed kernels unavailable; reboot state not verified",
        details={"verified": False},
    ),
    CheckResult(
        check_id="sys.journal",
        severity=Severity.WARN,
        message="journal is only partially accessible",
        details={"verified": False},
    ),
    CheckResult(
        check_id="sys.cache",
        severity=Severity.WARN,
        message="pacman cache could not be inspected",
        details={"verified": False},
    ),
    CheckResult(
        check_id="sys.services",
        severity=Severity.WARN,
        message="failed units not verified (user manager unavailable)",
        details={"verified": False},
    ),
]


@pytest.mark.parametrize("result", UNVERIFIED, ids=lambda r: r.check_id)
def test_unverified_finding_offers_no_fix(result: CheckResult) -> None:
    # Its prompt would assert what the check could not establish ("reboot is required").
    assert InteractiveAutoFixer(Console()).can_fix(result) is False


def test_unverified_finding_with_concrete_targets_stays_fixable() -> None:
    # System units failed; only the user scope was unavailable.
    result = CheckResult(
        check_id="sys.services",
        severity=Severity.FAIL,
        message="1 failed unit (broken.service)",
        details={"failed_units": ["broken.service"], "verified": False},
    )
    assert InteractiveAutoFixer(Console()).can_fix(result) is True


def test_apply_asks_only_about_fixable_findings(monkeypatch, tmp_path: Path) -> None:
    fixable = CheckResult(
        check_id="sys.services",
        severity=Severity.FAIL,
        message="1 failed unit (broken.service)",
        details={"failed_units": ["broken.service"]},
    )
    prompts: list[str] = []

    def confirm(prompt, default=False):
        prompts.append(prompt)
        return False

    monkeypatch.setattr("dotdoctor.application.auto_fix.typer.confirm", confirm)
    output = io.StringIO()
    fixer = InteractiveAutoFixer(Console(file=output, width=120))
    fixer.apply(ScanReport(profile="system", results=[*UNVERIFIED, fixable]), _context(tmp_path))
    assert len(prompts) == 1
    assert "reboot" not in prompts[0].lower()
    assert output.getvalue().count("manual review required") == len(UNVERIFIED)


def test_fix_sys_disk(monkeypatch, tmp_path: Path) -> None:
    context = _context(tmp_path)
    fixer = InteractiveAutoFixer(Console())

    commands = []

    def fake_run(cmd, *args, **kwargs):
        commands.append(cmd)
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(
        "dotdoctor.application.auto_fix.shutil.which", lambda name: f"/usr/bin/{name}"
    )
    monkeypatch.setattr("dotdoctor.application.auto_fix.subprocess.run", fake_run)

    result = CheckResult(
        check_id="sys.disk",
        severity=Severity.WARN,
        message="low disk space",
    )
    outcome = fixer._fix_sys_disk(context, result)

    assert outcome.changed is True
    assert "cleaned pacman cache" in outcome.note
    assert "vacuumed journal logs" in outcome.note


def test_interactive_auto_fixer_apply_skips_outd_and_prompts_warn(
    monkeypatch, tmp_path: Path
) -> None:
    context = _context(tmp_path)
    fixer = InteractiveAutoFixer(Console())
    monkeypatch.setattr(
        fixer,
        "_verify",
        lambda result, ctx: CheckResult(
            check_id=result.check_id, severity=Severity.PASS, message="No orphan packages."
        ),
    )

    prompts = []

    def fake_confirm(prompt, default=True):
        prompts.append((prompt, default))
        return True

    monkeypatch.setattr("dotdoctor.application.auto_fix.typer.confirm", fake_confirm)
    monkeypatch.setattr(
        "dotdoctor.application.auto_fix.InteractiveAutoFixer._fix_sys_orphans",
        lambda self, ctx, res: FixOutcome(
            changed=typer.confirm("Remove these 1 package now?", default=True),
            note="Removed 1 orphan package.",
        ),
    )

    report = ScanReport(
        profile="system",
        results=[
            CheckResult(
                check_id="sys.packages",
                severity=Severity.OUTD,
                message="2 updates available",
            ),
            CheckResult(
                check_id="sys.orphans",
                severity=Severity.WARN,
                message="1 orphan package found",
                details={"orphans": ["orphan1"]},
            ),
            CheckResult(
                check_id="sys.reboot",
                severity=Severity.WARN,
                message="reboot required",
            ),
        ],
    )

    # Let sys.reboot confirm be False
    def fake_confirm_conditional(prompt, default=True):
        prompts.append((prompt, default))
        return "reboot" not in prompt.lower()

    monkeypatch.setattr("dotdoctor.application.auto_fix.typer.confirm", fake_confirm_conditional)

    new_report = fixer.apply(report, context)

    orphans_result = new_report.get_result("sys.orphans")
    assert orphans_result is not None
    assert orphans_result.severity is Severity.PASS
    assert "Auto-fixed" in orphans_result.message

    reboot_result = new_report.get_result("sys.reboot")
    assert reboot_result is not None
    assert reboot_result.severity is Severity.WARN

    # Check defaults: orphans default was True, reboot default was False
    assert prompts[0][1] is True
    assert prompts[1][1] is False


def test_resolve_action_label() -> None:
    fixer = InteractiveAutoFixer(Console())
    assert "orphan" in fixer._resolve_action_label("sys.orphans").lower()
    assert "cache" in fixer._resolve_action_label("sys.cache").lower()
    assert "flatpak" in fixer._resolve_action_label("sys.flatpak-unused").lower()
    assert "pacdiff" in fixer._resolve_action_label("sys.pacnew").lower()
    assert "journal" in fixer._resolve_action_label("sys.journal").lower()
    assert "reboot" in fixer._resolve_action_label("sys.reboot").lower()
    assert "services" in fixer._resolve_action_label("sys.services").lower()
    assert "cache" in fixer._resolve_action_label("sys.disk").lower()
    assert "unknown" in fixer._resolve_action_label("unknown")


def test_apply_leaves_terminal_control_to_the_fix_handler(monkeypatch, tmp_path: Path) -> None:
    context = _context(tmp_path)
    console = Console()
    monkeypatch.setattr(Console, "is_terminal", property(lambda self: True))
    fixer = InteractiveAutoFixer(console)
    monkeypatch.setattr(
        fixer,
        "_verify",
        lambda result, ctx: CheckResult(
            check_id=result.check_id, severity=Severity.PASS, message="No orphan packages."
        ),
    )

    status_called = []

    class DummyStatus:
        def __init__(self, message: str) -> None:
            self.message = message

        def __enter__(self):
            status_called.append(self.message)
            return self

        def __exit__(self, exc_type, exc_val, exc_tb):
            pass

    monkeypatch.setattr(console, "status", lambda msg, spinner="dots": DummyStatus(msg))
    monkeypatch.setattr(
        "dotdoctor.application.auto_fix.typer.confirm",
        lambda prompt, default=True: True,
    )
    monkeypatch.setattr(
        fixer,
        "_fix_sys_orphans",
        lambda ctx, res: FixOutcome(changed=True, note="Removed 1 package."),
    )

    report = ScanReport(
        profile="system",
        results=[
            CheckResult(
                check_id="sys.orphans",
                severity=Severity.WARN,
                message="orphan found",
            )
        ],
    )

    new_report = fixer.apply(report, context)
    assert not status_called, "An outer spinner would hide handler authentication or prompts"
    res = new_report.get_result("sys.orphans")
    assert res is not None
    assert res.severity is Severity.PASS


# What `?` shows must be exactly what yes runs: one plan feeds both.
PLANNED_FIXES = [
    CheckResult(check_id="sys.journal", severity=Severity.WARN, message="4.2 GiB in journal"),
    CheckResult(check_id="sys.cache", severity=Severity.WARN, message="cache"),
    CheckResult(
        check_id="sys.cache",
        severity=Severity.WARN,
        message="cache",
        details={"keep_versions": 1, "saved": "6 GiB"},
    ),
    CheckResult(
        check_id="sys.cache",
        severity=Severity.WARN,
        message="c",
        details={"uninstalled_only": True},
    ),
    CheckResult(check_id="sys.disk", severity=Severity.WARN, message="low disk space"),
    CheckResult(
        check_id="sys.services",
        severity=Severity.FAIL,
        message="2 failed units",
        details={"failed_units": ["httpd.service", "backup.timer (user)"]},
    ),
    CheckResult(
        check_id="sys.trim",
        severity=Severity.WARN,
        message="periodic TRIM timer is inactive",
        details={"actionable": True},
    ),
    CheckResult(
        check_id="sys.btrfs",
        severity=Severity.WARN,
        message="1 Btrfs findings",
        details={"scrub_targets": ["/"]},
    ),
    CheckResult(
        check_id="sys.timers",
        severity=Severity.WARN,
        message="1 scheduled maintenance findings",
        details={"timers": [{"unit": "systemd-tmpfiles-clean.timer", "scope": "system"}]},
    ),
    CheckResult(
        check_id="sys.flatpak-unused",
        severity=Severity.WARN,
        message="unused",
        details={"unused_count": 2},
    ),
]


def _as_run(command: list[str]) -> list[str]:
    """The planned command as _run_maintenance_commands executes it for a user."""
    if command[0] == "sudo":
        command = ["sudo", "-n", *command[1:]]
    if "systemctl" in command:
        index = command.index("systemctl") + 1
        command = [*command[:index], "--no-ask-password", *command[index:]]
    return command


@pytest.mark.parametrize("result", PLANNED_FIXES, ids=lambda r: r.check_id)
def test_question_mark_shows_exactly_the_commands_yes_runs(monkeypatch, tmp_path, result):
    monkeypatch.setattr("dotdoctor.application.auto_fix.os.geteuid", lambda: 1000)
    monkeypatch.setattr(
        "dotdoctor.application.auto_fix.shutil.which", lambda name: f"/usr/bin/{name}"
    )
    ran: list[list[str]] = []
    monkeypatch.setattr(
        "dotdoctor.application.auto_fix.subprocess.run",
        lambda cmd, *a, **k: ran.append(cmd) or SimpleNamespace(returncode=0),
    )
    replies = iter(["?", "y"])
    monkeypatch.setattr("dotdoctor.cli.prompt.typer.prompt", lambda text, **k: next(replies))
    output = io.StringIO()
    fixer = InteractiveAutoFixer(Console(file=output, width=200))
    monkeypatch.setattr(fixer, "_verify", lambda r, ctx: r)
    planned = [command for command, _ in fixer._planned_commands(result)]
    assert planned

    fixer.apply(ScanReport(profile="system", results=[result]), _context(tmp_path))

    shown = output.getvalue()
    for command in planned:
        assert f"        {shlex.join(command)}\n" in shown
    assert [cmd for cmd in ran if cmd != ["sudo", "-n", "-v"]] == [_as_run(c) for c in planned]


def test_question_mark_explains_what_a_fix_changes(monkeypatch, tmp_path):
    replies = iter(["?", "n"])
    monkeypatch.setattr("dotdoctor.cli.prompt.typer.prompt", lambda text, **k: next(replies))
    monkeypatch.setattr(
        "dotdoctor.application.auto_fix.shutil.which", lambda name: f"/usr/bin/{name}"
    )

    def forbidden(*args, **kwargs):
        raise AssertionError("declining must run nothing")

    monkeypatch.setattr("dotdoctor.application.auto_fix.subprocess.run", forbidden)
    output = io.StringIO()
    InteractiveAutoFixer(Console(file=output, width=200)).apply(
        ScanReport(profile="system", results=[PLANNED_FIXES[0]]), _context(tmp_path)
    )
    shown = output.getvalue()
    assert "        sudo journalctl --vacuum-size=1G\n" in shown
    assert "Deletes the oldest archived logs until 1G remains." in shown
    assert "Skipped by user." in shown


def test_question_mark_drops_sudo_for_root(monkeypatch, tmp_path):
    monkeypatch.setattr("dotdoctor.application.auto_fix.os.geteuid", lambda: 0)
    monkeypatch.setattr(
        "dotdoctor.application.auto_fix.shutil.which", lambda name: f"/usr/bin/{name}"
    )
    output = io.StringIO()
    InteractiveAutoFixer(Console(file=output, width=200))._explain(PLANNED_FIXES[0])
    assert "        journalctl --vacuum-size=1G\n" in output.getvalue()
    assert "sudo" not in output.getvalue()


def test_offers_list_each_question_apply_will_ask():
    fixer = InteractiveAutoFixer(Console())
    report = ScanReport(profile="system", results=[*UNVERIFIED, PLANNED_FIXES[0]])
    assert fixer.offers(report) == [
        ("sys.journal", "Systemd journal size is large. Vacuum journal logs to 1G now?")
    ]


@pytest.mark.parametrize("confirmed", [True, False])
@pytest.mark.parametrize("cid", ["sys.news", "sys.timers", "sys.rebuild"])
def test_confirmed_maintenance_actions_recheck(monkeypatch, tmp_path, confirmed, cid):
    from dotdoctor.application import auto_fix as fixes

    actions = []
    checks = []
    url = "https://archlinux.org/news/test/"
    details, expected = {
        "sys.news": ({"notices": [{"title": "Notice", "url": url}]}, [url]),
        "sys.timers": (
            {
                "timers": [
                    {"unit": "systemd-tmpfiles-clean.timer", "scope": "system", "action": "run"}
                ]
            },
            [
                "sudo",
                "-n",
                "systemctl",
                "--no-ask-password",
                "start",
                "systemd-tmpfiles-clean.service",
            ],
        ),
        "sys.rebuild": (
            {"rebuild_packages": ["pkg", "other-bin", "--bad"]},
            ["yay", "-S", "--rebuild", "--", "pkg"],
        ),
    }[cid]

    def fake_run(command, **kwargs):
        if command != ["sudo", "-n", "-v"]:
            actions.append(command)
        return SimpleNamespace(returncode=0)

    def verify(result, context):
        checks.append(result.check_id)
        return CheckResult(check_id=cid, severity=Severity.PASS, message="verified")

    monkeypatch.setattr(fixes, "ask", lambda *a, **kw: confirmed)
    monkeypatch.setattr(fixes.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(fixes, "detect_aur_helper", lambda: "yay")
    monkeypatch.setattr(fixes.subprocess, "run", fake_run)
    monkeypatch.setattr(
        fixes.MaintenanceState, "acknowledge_news", lambda self, urls: actions.append(urls)
    )
    fixer = InteractiveAutoFixer(Console(file=io.StringIO()))
    monkeypatch.setattr(fixer, "_verify", verify)
    result = CheckResult(check_id=cid, severity=Severity.WARN, message="issue", details=details)
    report = fixer.apply(ScanReport(profile="system", results=[result]), _context(tmp_path))
    assert actions == ([expected] if confirmed else [])
    assert checks == ([cid] if confirmed else [])
    assert report.results[0].severity == (Severity.PASS if confirmed else Severity.WARN)
