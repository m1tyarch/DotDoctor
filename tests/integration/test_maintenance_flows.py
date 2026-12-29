import io
import json
import os
from types import SimpleNamespace

import pytest
from rich.console import Console
from typer.testing import CliRunner

from dotdoctor.application import maintenance as m
from dotdoctor.application import system_update as s
from dotdoctor.application.auto_fix import FixOutcome, InteractiveAutoFixer
from dotdoctor.cli.app import app
from dotdoctor.domain.config import BackupConfig, DotDoctorConfig, MaintenanceConfig
from dotdoctor.domain.context import ScanContext
from dotdoctor.domain.models import CheckResult, ScanReport, Severity
from dotdoctor.infrastructure import maintenance as readers


def finding(cid, severity=Severity.WARN, **details):
    return CheckResult(check_id=cid, severity=severity, message=f"finding: {cid}", details=details)


@pytest.fixture
def context(tmp_path):
    return ScanContext("system", tmp_path, tmp_path, "/bin", "/bin/bash")


@pytest.fixture
def environment(monkeypatch, tmp_path):
    commands = []

    def run(command, **kwargs):
        commands.append(command)
        return SimpleNamespace(returncode=0, stdout="there is nothing to do", stderr="")

    monkeypatch.setattr(s.subprocess, "run", run)
    monkeypatch.setattr(
        s, "capture_command", lambda *a, **kw: SimpleNamespace(returncode=0, stdout="true")
    )
    monkeypatch.setattr(s.shutil, "which", lambda name: "/bin/pacman" if name == "pacman" else None)
    monkeypatch.setattr(
        s,
        "detect_disk_space_status",
        lambda: s.DiskSpaceStatus(100 * 1024**3, 1024**3, Severity.PASS, "healthy", None),
    )
    monkeypatch.setattr(
        s, "detect_reboot_status", lambda: s.RebootStatus(False, None, "test", ["test"])
    )
    monkeypatch.setattr(s, "detect_pacnew_files", lambda: [])
    monkeypatch.setattr(m.MaintenanceChecks, "run", lambda self, context, ids: [])
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    return commands


def upgrade():
    return s.SystemUpgradeService(
        is_online_fn=lambda: True, aur_helper_fn=lambda: None, snapshot_tool_fn=lambda: None
    )


@pytest.mark.parametrize(
    "helper,command",
    [
        (None, ["sudo", "pacman", "-Syu", "--noconfirm"]),
        ("paru", ["paru", "-Syu", "--noconfirm", "--sudoloop"]),
        (
            "yay",
            [
                "yay",
                "-Syu",
                "--noconfirm",
                "--sudoloop",
                "--answerclean",
                "None",
                "--answerdiff",
                "None",
            ],
        ),
    ],
)
@pytest.mark.parametrize("reinstall", [False, True])
def test_upgrade_uses_manager_specific_flags_and_targets(
    environment, context, helper, command, reinstall
):
    service = upgrade()
    service._aur_helper_fn = lambda: helper
    service.reinstall_packages = ["bash"] if reinstall else []
    assert service.run(context, Console(file=io.StringIO())) == 0
    transactions = [cmd for cmd in environment if "-Syu" in cmd]
    assert transactions == [command + (["--", "bash"] if reinstall else [])]


@pytest.mark.parametrize("cid", ["sys.smart", "sys.btrfs", "sys.package-db", "sys.backup"])
def test_blocking_preflight_never_starts_a_transaction(monkeypatch, environment, context, cid):
    monkeypatch.setattr(
        m.MaintenanceChecks, "run", lambda self, context, ids: [finding(cid, blocks_upgrade=True)]
    )
    assert upgrade().run(context, Console(file=io.StringIO())) == 2
    assert environment == [["sudo", "-v"]]


def test_blocking_preflight_prints_items_fix_and_abort_message(monkeypatch, environment, context):
    output = io.StringIO()
    console = Console(file=output)
    finding_result = CheckResult(
        check_id="sys.mounts",
        severity=Severity.FAIL,
        message="1 filesystem capacity findings",
        remediation="df -h; df -i",
        details={
            "items": ["/boot/efi: critically low available space (2 MB free, minimum 9 MB)"],
            "blocks_upgrade": True,
        },
    )
    monkeypatch.setattr(m.MaintenanceChecks, "run", lambda self, ctx, ids: [finding_result])
    code = upgrade().run(context, console)
    assert code == 2
    out = output.getvalue()
    assert "1 filesystem capacity findings" in out
    assert "/boot/efi: critically low available space" in out
    assert "fix: df -h; df -i" in out
    assert "Upgrade aborted — critical preflight check 'sys.mounts' failed." in out


def test_smart_checked_after_sudo_before_snapshot(monkeypatch, environment, context):
    calls = []

    def checks(self, context, ids):
        calls.append(ids)
        assert environment == [["sudo", "-v"]]
        return [finding("sys.smart", Severity.FAIL, blocks_upgrade=True)]

    monkeypatch.setattr(m.MaintenanceChecks, "run", checks)
    assert upgrade().run(context, Console(file=io.StringIO())) == 2
    assert environment == [["sudo", "-v"]]
    assert calls == [m.PREFLIGHT_IDS]


def test_news_decline_does_not_save_ack_or_start_upgrade(monkeypatch, environment, context):
    notices = [{"title": "Required change", "url": "https://archlinux.org/news/change/"}]
    monkeypatch.setattr(
        m.MaintenanceChecks,
        "run",
        lambda self, context, ids: [finding("sys.news", notices=notices)],
    )
    monkeypatch.setattr(s.typer, "confirm", lambda *args, **kwargs: False)
    assert upgrade().run(context, Console(file=io.StringIO())) == 2
    assert not readers.MaintenanceState().path.exists()
    assert environment == [["sudo", "-v"]]


def test_news_accepted_saved_once_and_upgrade_continues(monkeypatch, environment, context):
    notices = [{"title": "Required change", "url": "https://archlinux.org/news/change/"}]
    monkeypatch.setattr(
        m.MaintenanceChecks,
        "run",
        lambda self, context, ids: (
            [finding("sys.news", notices=notices)] if "sys.news" in ids else []
        ),
    )
    prompts = []

    def confirm(prompt, default):
        prompts.append((prompt, default))
        return True

    monkeypatch.setattr(s.typer, "confirm", confirm)
    assert upgrade().run(context, Console(file=io.StringIO())) == 0
    assert readers.MaintenanceState().read()["news"] == [notices[0]["url"]]
    assert len(prompts) == 1
    assert prompts[0][1] is False
    assert any("-Syu" in command for command in environment)


@pytest.mark.parametrize("mode", [[], ["--fix"]])
@pytest.mark.parametrize("recorded_success", [True, False])
def test_trim_completed_or_unknown_history_does_not_prompt_for_repairs(
    monkeypatch, environment, tmp_path, mode, recorded_success
):
    now = 1_800_000_000
    original_build = s.SystemDryRunService.build_tasks

    def build(self, context, disabled_checks=None, include_checks=None):
        return original_build(
            self, context, disabled_checks=disabled_checks, include_checks=frozenset({"sys.trim"})
        )

    def forbidden(*args, **kwargs):
        raise AssertionError("A successful or unverified TRIM must not prompt or run repairs")

    monkeypatch.setattr(s.SystemDryRunService, "build_tasks", build)
    monkeypatch.setattr(
        s.shutil, "which", lambda name: f"/bin/{name}" if name in {"lsblk", "systemctl"} else None
    )
    monkeypatch.setattr(
        m, "read_json", lambda *a: {"blockdevices": [{"disc-max": 100, "mountpoints": ["/"]}]}
    )
    monkeypatch.setattr(m, "mounted_filesystems", lambda: [{"target": "/", "options": "rw"}])
    monkeypatch.setattr(
        m,
        "properties",
        lambda unit, scope="system", timer=False: (
            {"ActiveState": "active"}
            if timer
            else {
                "ActiveState": "inactive",
                "Result": "success",
                "ExecMainStatus": "0",
                "ExecMainExitTimestamp": "",
            }
        ),
    )
    monkeypatch.setattr(m.time, "time", lambda: now)
    monkeypatch.setattr(
        m, "service_completion_timestamp", lambda *a: now - 3600 if recorded_success else None
    )
    monkeypatch.setattr(s.typer, "confirm", forbidden)
    monkeypatch.setattr(InteractiveAutoFixer, "apply", forbidden)
    monkeypatch.setattr("dotdoctor.cli.app.load_config", lambda *a: DotDoctorConfig())
    report_path = tmp_path / "trim.json"
    result = CliRunner().invoke(app, [*mode, "--json-output", str(report_path)])
    assert result.exit_code == 0, result.output
    assert "WARN" not in result.output and "FAIL" not in result.output
    assert "Apply fixes" not in result.output
    assert "fstrim.service" not in result.output
    report = ScanReport.model_validate(json.loads(report_path.read_text()))
    trim = report.get_result("sys.trim")
    assert trim.severity == (Severity.PASS if recorded_success else Severity.SKIP)
    assert trim.details["verified"] is recorded_success
    assert environment == []


def test_unavailable_news_requires_explicit_override(monkeypatch, environment, context):
    monkeypatch.setattr(
        m.MaintenanceChecks, "run", lambda self, context, ids: [finding("sys.news", verified=False)]
    )
    monkeypatch.setattr(s.typer, "confirm", lambda *args, **kwargs: False)
    assert upgrade().run(context, Console(file=io.StringIO())) == 2
    assert environment == [["sudo", "-v"]]


def test_failed_snapshot_stops_before_mirrors_and_packages(monkeypatch, environment, context):
    service = upgrade()
    service._snapshot_tool_fn = lambda: "snapper"
    steps = []

    def step(cmd, console, title):
        steps.append(cmd)
        return True, False, False

    monkeypatch.setattr(service, "_run_step", step)
    assert service.run(context, Console(file=io.StringIO())) == 2
    assert len(steps) == 1
    assert steps[0][:3] == ["sudo", "snapper", "create"]
    assert environment == [["sudo", "-v"]]


@pytest.mark.parametrize("fail_second", [False, True])
def test_keyring_preparation_always_completes_full_upgrade(monkeypatch, environment, fail_second):
    monkeypatch.setattr(s.shutil, "which", lambda name: f"/bin/{name}")
    monkeypatch.setattr(
        s,
        "capture",
        lambda *args: SimpleNamespace(returncode=0, stdout="archlinux-keyring 1 -> 2\n"),
    )
    commands = []
    service = upgrade()

    def step(cmd, console, title):
        commands.append(cmd)
        return bool(fail_second and "-Su" in cmd), False, False

    monkeypatch.setattr(service, "_run_step", step)
    assert service._prepare_keyring(Console(file=io.StringIO())) is not fail_second
    assert commands == [
        ["sudo", "pacman", "-Sy", "--needed", "--noconfirm", "archlinux-keyring"],
        ["sudo", "pacman", "-Su", "--noconfirm"],
    ]


def test_keyring_check_shows_progress_and_reuses_the_audit_database(monkeypatch, environment):
    # The check used its own database and synced it with nothing on screen: about
    # 10 s on a slow mirror between "Mirror refresh" and the package step.
    monkeypatch.setattr(s.shutil, "which", lambda name: f"/bin/{name}")
    seen = []

    def capture(command, timeout, extra_env=None):
        seen.append((command, extra_env))
        return SimpleNamespace(returncode=2, stdout="")

    monkeypatch.setattr(s, "capture", capture)
    out = io.StringIO()
    assert upgrade()._prepare_keyring(Console(file=out, width=100)) is True
    assert "Checking for signing-key updates" in out.getvalue()
    database = os.path.join(os.environ["XDG_RUNTIME_DIR"], "dotdoctor", "checkup-db")
    assert seen == [(["checkupdates"], {"CHECKUPDATES_DB": database})]


def test_keyring_check_proceeds_when_another_audit_holds_the_database(monkeypatch, environment):
    from dotdoctor.application import upgrade as upgrade_module
    from dotdoctor.infrastructure.checkupdates_db import CheckupdatesBusy

    monkeypatch.setattr(s.shutil, "which", lambda name: f"/bin/{name}")

    def busy(deadline):
        raise CheckupdatesBusy()

    monkeypatch.setattr(upgrade_module, "checkupdates_database", busy)
    steps = []
    service = upgrade()
    monkeypatch.setattr(service, "_run_step", lambda *a: steps.append(a) or (False, False, False))
    # Unverified, so the upgrade goes on; a signature failure there still retries
    # after a keyring update.
    assert service._prepare_keyring(Console(file=io.StringIO())) is True
    assert steps == []


def test_signature_failure_retries_after_keyring_without_disabling_trust(
    monkeypatch, environment, context
):
    commands = []
    attempts = 0

    def run(command, **kwargs):
        nonlocal attempts
        commands.append(command)
        if "-Syu" in command:
            attempts += 1
            if attempts == 1:
                return SimpleNamespace(
                    returncode=1, stdout="", stderr="signature is marginal trust"
                )
        return SimpleNamespace(returncode=0, stdout="nothing to do", stderr="")

    monkeypatch.setattr(s.subprocess, "run", run)
    assert upgrade().run(context, Console(file=io.StringIO())) == 0
    assert attempts == 2
    key = commands.index(["sudo", "pacman", "-Sy", "--needed", "--noconfirm", "archlinux-keyring"])
    assert commands[key + 1] == ["sudo", "pacman", "-Su", "--noconfirm"]
    assert all(
        "--nodeps" not in cmd and "rm" not in cmd and "--overwrite" not in cmd for cmd in commands
    )


def test_residual_vulnerability_is_reported_after_upgrade(monkeypatch, environment, context):
    security = CheckResult(
        check_id="sys.security",
        severity=Severity.FAIL,
        message="1 package below advisory fixed versions",
        remediation="arch-audit -c",
        details={"items": ["openssl: High CVE-2026-0001; fixed version: 3.6.5-1"]},
    )
    monkeypatch.setattr(
        m.MaintenanceChecks,
        "run",
        lambda self, context, ids: [security] if ids == m.POSTFLIGHT_IDS else [],
    )
    output = io.StringIO()
    assert upgrade().run(context, Console(file=output)) == 2
    assert "FAIL" in output.getvalue()
    assert "sys.security" in output.getvalue()
    assert "openssl: High CVE-2026-0001; fixed version: 3.6.5-1" in output.getvalue()
    assert "fix: arch-audit -c" in output.getvalue()
    assert "Post-update checks require attention" in output.getvalue()
    assert "All updates completed successfully" not in output.getvalue()


@pytest.mark.parametrize("width", [48, 120])
def test_incomplete_security_metadata_does_not_warn_after_upgrade(
    monkeypatch, environment, context, width
):
    security = CheckResult(
        check_id="sys.security",
        severity=Severity.SKIP,
        message="1 package with unresolved security advisories",
        remediation="arch-audit -c",
        details={
            "items": [
                "pam: High CVE-2025-6020; fixed version: not specified by tracker; needs review"
            ]
        },
    )
    monkeypatch.setattr(
        m.MaintenanceChecks,
        "run",
        lambda self, context, ids: [security] if ids == m.POSTFLIGHT_IDS else [],
    )
    output = io.StringIO()
    assert upgrade().run(context, Console(file=output, width=width, no_color=True)) == 0
    rendered = output.getvalue()
    normalized = " ".join(rendered.split())
    assert "WARN" not in normalized
    assert "Post-update checks require attention" not in normalized
    assert "Nothing to update." in normalized
    assert "FAIL" not in rendered and "failed" not in rendered
    assert "\x1b[" not in rendered
    assert all(len(line) <= width for line in rendered.splitlines())


def test_declined_rebuild_does_not_build_anything(monkeypatch, environment, context):
    service = s.SystemUpgradeService(aur_helper_fn=lambda: "paru")
    monkeypatch.setattr(s.typer, "confirm", lambda *args, **kwargs: False)
    assert service._offer_rebuilds(
        finding("sys.rebuild", rebuild_packages=["custom"]), context, Console(file=io.StringIO())
    )
    assert environment == []


def test_rebuild_is_confirmed_and_rechecked(monkeypatch, environment, context):
    service = s.SystemUpgradeService(aur_helper_fn=lambda: "paru")
    monkeypatch.setattr(s.typer, "confirm", lambda *args, **kwargs: True)
    monkeypatch.setattr(
        m.MaintenanceChecks,
        "run",
        lambda self, context, ids: [finding("sys.rebuild", Severity.PASS)],
    )
    assert service._offer_rebuilds(
        finding("sys.rebuild", rebuild_packages=["custom", "custom-bin"]),
        context,
        Console(file=io.StringIO()),
    )
    assert environment == [["paru", "-S", "--rebuild=yes", "--", "custom"]]


def test_rebuild_command_failure_propagates(monkeypatch, environment, context):
    service = s.SystemUpgradeService(aur_helper_fn=lambda: "paru")
    monkeypatch.setattr(s.typer, "confirm", lambda *args, **kwargs: True)
    monkeypatch.setattr(service, "_run_step", lambda *args: (True, False, False))
    assert not service._offer_rebuilds(
        finding("sys.rebuild", rebuild_packages=["custom"]), context, Console(file=io.StringIO())
    )


@pytest.mark.parametrize(
    "cid,details",
    [
        ("sys.trim", {"actionable": True}),
        ("sys.btrfs", {"scrub_targets": ["/"]}),
        ("sys.timers", {"timers": [{"unit": "systemd-tmpfiles-clean.timer", "scope": "system"}]}),
        ("sys.integrity", {"reinstall_packages": ["bash"]}),
        ("sys.backup", {}),
    ],
)
def test_successful_action_with_residual_findings_never_becomes_pass(
    monkeypatch, environment, context, cid, details
):
    config = DotDoctorConfig(
        maintenance=MaintenanceConfig(
            backup=BackupConfig(service="backup.service", status_command=["backup-status"])
        )
    )
    fixer = InteractiveAutoFixer(Console(file=io.StringIO()), config=config)
    prompts = []

    def confirm(prompt, default):
        prompts.append(default)
        return True

    monkeypatch.setattr(s.typer, "confirm", confirm)
    monkeypatch.setattr(
        fixer, "_resolve_fix_handler", lambda cid: lambda ctx, r: FixOutcome(True, "executed")
    )
    monkeypatch.setattr(
        m.MaintenanceChecks, "run", lambda self, context, ids: [finding(cid, verified=False)]
    )
    report = fixer.apply(ScanReport(profile="system", results=[finding(cid, **details)]), context)
    assert report.results[0].severity == Severity.WARN
    assert not report.results[0].details.get("auto_fixed")
    assert prompts == [False]


def test_integrity_reinstall_occurs_in_a_full_upgrade(monkeypatch, environment, context):
    fixer = InteractiveAutoFixer(Console(file=io.StringIO()))
    outcome = fixer._fix_maintenance(context, finding("sys.integrity", reinstall_packages=["bash"]))
    assert outcome.changed
    assert ["sudo", "pacman", "-Syu", "--noconfirm", "--", "bash"] in environment
    assert all("-S" not in cmd for cmd in environment)


@pytest.mark.parametrize("mode", [[], ["--fix"], ["--sysup"]])
def test_normal_vm_with_missing_history_has_no_warnings_or_fix_prompts(
    monkeypatch, environment, tmp_path, mode
):
    ids = frozenset({"sys.keyring", "sys.security", "sys.backup", "sys.timers"})
    original_build = s.SystemDryRunService.build_tasks

    def build(self, context, disabled_checks=None, include_checks=None):
        return original_build(
            self,
            context,
            disabled_checks=disabled_checks,
            include_checks=ids if include_checks is None else ids & include_checks,
        )

    monkeypatch.setattr(s.SystemDryRunService, "build_tasks", build)
    monkeypatch.setattr(
        s.shutil,
        "which",
        lambda name: f"/bin/{name}" if name in {"pacman", "systemctl", "arch-audit"} else None,
    )
    commands = []

    def capture(command, *args):
        commands.append(command)
        assert command[0] in {"pacman", "arch-audit"}
        return SimpleNamespace(
            returncode=0,
            stdout="pam\tHigh\t\tCVE-2025-6020\n" if command[0] == "arch-audit" else "",
            stderr="",
        )

    monkeypatch.setattr(m, "capture", capture)
    monkeypatch.setattr(
        m,
        "properties",
        lambda unit, scope="system", timer=False: (
            {"ActiveState": "active", "Triggers": unit.replace(".timer", ".service")}
            if timer
            else {
                "ActiveState": "inactive",
                "Result": "success",
                "ExecMainStatus": "0",
                "ExecMainExitTimestamp": "",
                "ConditionResult": "no",
                "AssertResult": "no",
            }
        ),
    )
    monkeypatch.setattr(m, "service_completion_timestamp", lambda *args: None)

    def forbidden(*args, **kwargs):
        raise AssertionError("A neutral result must not offer a repair or update")

    monkeypatch.setattr(s.typer, "confirm", forbidden)
    monkeypatch.setattr(s.SystemUpgradeService, "run", forbidden)
    monkeypatch.setattr("dotdoctor.cli.app.load_config", lambda *args: DotDoctorConfig())
    report_path = tmp_path / "report.json"
    args = mode if mode == ["--sysup"] else [*mode, "--json-output", str(report_path)]
    result = CliRunner().invoke(app, args)
    assert result.exit_code == 0, result.output
    assert "WARN" not in result.output and "FAIL" not in result.output
    assert "sys.backup" not in result.output
    assert "Apply fixes" not in result.output and "fix:" not in result.output
    assert not environment
    if mode != ["--sysup"]:
        report = ScanReport.model_validate(json.loads(report_path.read_text()))
        assert report.summary["SKIP"] >= 1
        assert report.summary["WARN"] == report.summary["FAIL"] == 0
        assert all(item.check_id != "sys.backup" for item in report.results)
        assert report.get_result("sys.timers").severity == Severity.SKIP
        assert "All" not in result.output
        if not mode:
            assert report.get_result("sys.security").details["unresolved_packages"] == ["pam"]


def test_enabling_a_timer_without_history_does_not_invent_a_successful_job(
    monkeypatch, environment, context
):
    output = io.StringIO()
    fixer = InteractiveAutoFixer(Console(file=output))
    initial = finding(
        "sys.timers", timers=[{"unit": "systemd-tmpfiles-clean.timer", "scope": "system"}]
    )
    neutral = finding("sys.timers", Severity.SKIP, verified=False, timers=[])
    monkeypatch.setattr(s.typer, "confirm", lambda *args, **kwargs: True)
    monkeypatch.setattr(
        fixer, "_resolve_fix_handler", lambda cid: lambda ctx, result: FixOutcome(True, "enabled")
    )
    monkeypatch.setattr(m.MaintenanceChecks, "run", lambda *args: [neutral])
    result = fixer.apply(ScanReport(profile="system", results=[initial]), context)
    assert result.results == [neutral]
    assert "DONE" in output.getvalue()
    assert "WARN" not in output.getvalue() and "PASS" not in output.getvalue()
    assert not fixer.can_fix(neutral)


@pytest.mark.parametrize("code", [1, 2, 3])
def test_default_cli_propagates_failed_update(monkeypatch, environment, code):
    monkeypatch.setattr(s.SystemDryRunService, "build_tasks", lambda *args, **kwargs: [])
    monkeypatch.setattr(
        s.SystemDryRunService,
        "run_with_progress",
        lambda *args, **kwargs: ScanReport(
            profile="system", results=[finding("sys.packages", Severity.OUTD)]
        ),
    )
    monkeypatch.setattr(s.SystemUpgradeService, "run", lambda *args: code)
    result = CliRunner().invoke(app, [], input="y\n")
    assert result.exit_code == code


def test_old_package_checker_empty_error_is_not_pass(monkeypatch, environment, context):
    monkeypatch.setattr(s.shutil, "which", lambda name: f"/bin/{name}")
    monkeypatch.setattr(
        s,
        "_run_capture",
        lambda *args, **kwargs: s._ExecResult(
            SimpleNamespace(returncode=1, stdout="", stderr="network error")
        ),
    )
    assert s.SystemDryRunService()._check_arch_packages(context).severity == Severity.FAIL


def test_feed_reader_validates_items_without_writing_state(monkeypatch, environment):
    payload = b"<rss><channel><item><title>Change</title><link>https://archlinux.org/news/change/</link></item></channel></rss>"
    monkeypatch.setattr(readers.urllib.request, "urlopen", lambda *a, **kw: io.BytesIO(payload))
    assert readers.fetch_news() == [
        {"title": "Change", "url": "https://archlinux.org/news/change/"}
    ]
    assert not readers.MaintenanceState().path.exists()


def test_feed_reader_keeps_each_publication_date(monkeypatch, environment):
    payload = (
        b"<rss><channel>"
        b"<item><title>Dated</title><link>https://archlinux.org/news/dated/</link>"
        b"<pubDate>Thu, 10 Dec 2026 13:05:00 +0100</pubDate></item>"
        b"<item><title>Odd</title><link>https://archlinux.org/news/odd/</link>"
        b"<pubDate>sometime</pubDate></item>"
        b"</channel></rss>"
    )
    monkeypatch.setattr(readers.urllib.request, "urlopen", lambda *a, **kw: io.BytesIO(payload))
    assert readers.fetch_news() == [
        {
            "title": "Dated",
            "url": "https://archlinux.org/news/dated/",
            "published": "2026-12-10T12:05:00+00:00",
        },
        {"title": "Odd", "url": "https://archlinux.org/news/odd/"},
    ]


def test_feed_reader_bounds_each_network_wait(monkeypatch, environment):
    payload = b"<rss><channel><item><title>Change</title><link>https://archlinux.org/news/change/</link></item></channel></rss>"
    timeouts = []

    def urlopen(request, timeout):
        timeouts.append(timeout)
        return io.BytesIO(payload)

    monkeypatch.setattr(readers.urllib.request, "urlopen", urlopen)
    readers.fetch_news()
    assert timeouts == [3]


@pytest.mark.parametrize("payload", [b"broken", b"<rss><channel/></rss>", b"<html/>"])
def test_invalid_feed_cannot_become_clean_news(monkeypatch, environment, payload):
    monkeypatch.setattr(readers.urllib.request, "urlopen", lambda *a, **kw: io.BytesIO(payload))
    with pytest.raises((ValueError, readers.ElementTree.ParseError)):
        readers.fetch_news()


def test_cache_cleanup_cannot_hide_remaining_disk_pressure(monkeypatch, environment, context):
    fixer = InteractiveAutoFixer(Console(file=io.StringIO()))
    monkeypatch.setattr(s.typer, "confirm", lambda *args, **kwargs: True)
    monkeypatch.setattr(fixer, "_fix_sys_disk", lambda ctx, result: FixOutcome(True, "cleaned"))
    monkeypatch.setattr(
        s.SystemDryRunService,
        "run",
        lambda *args, **kwargs: ScanReport(
            profile="system", results=[finding("sys.disk", Severity.FAIL)]
        ),
    )
    report = fixer.apply(ScanReport(profile="system", results=[finding("sys.disk")]), context)
    assert report.results[0].severity == Severity.FAIL
    assert "auto_fixed" not in report.results[0].details


@pytest.mark.parametrize("recheck", [[], [finding("sys.rebuild", verified=False)]])
def test_unknown_rebuild_recheck_is_not_success(monkeypatch, environment, context, recheck):
    service = upgrade()
    service._aur_helper_fn = lambda: "paru"
    monkeypatch.setattr(s.typer, "confirm", lambda *args, **kwargs: True)
    monkeypatch.setattr(service, "_run_step", lambda *args: (False, False, True))
    monkeypatch.setattr(m.MaintenanceChecks, "run", lambda *args: recheck)
    assert not service._offer_rebuilds(
        finding("sys.rebuild", rebuild_packages=["custom"]), context, Console(file=io.StringIO())
    )


@pytest.mark.parametrize(
    "cmd",
    [
        ["sudo", "pacman", "-Sy", "--needed", "archlinux-keyring"],
        ["sudo", "pacman", "-Su"],
        ["paru", "-S", "--rebuild=yes", "--", "custom"],
        ["yay", "-S", "--rebuild", "--", "custom"],
    ],
)
def test_package_review_prompts_inherit_the_terminal(monkeypatch, environment, cmd):
    options = []

    def run(command, **kwargs):
        options.append(kwargs)
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(s.subprocess, "run", run)
    error, _, changed = upgrade()._run_step(cmd, Console(file=io.StringIO()), "Review transaction")
    assert not error
    assert changed
    assert options == [{"check": False, "env": {**os.environ, "LC_ALL": "C"}}]


@pytest.mark.parametrize("helper,flags", [("paru", ["--rebuild=yes"]), ("yay", ["--rebuild"])])
def test_rebuild_uses_helper_specific_flags(monkeypatch, environment, context, helper, flags):
    service = upgrade()
    service._aur_helper_fn = lambda: helper
    commands = []
    monkeypatch.setattr(s.typer, "confirm", lambda *args, **kwargs: True)

    def step(cmd, *args):
        commands.append(cmd)
        return False, False, True

    monkeypatch.setattr(service, "_run_step", step)
    monkeypatch.setattr(
        m.MaintenanceChecks, "run", lambda *args: [finding("sys.rebuild", Severity.PASS)]
    )
    assert service._offer_rebuilds(
        finding("sys.rebuild", rebuild_packages=["custom"]), context, Console(file=io.StringIO())
    )
    assert commands == [[helper, "-S", *flags, "--", "custom"]]


def test_keyring_steps_stream_without_asking_pacman_questions(monkeypatch, environment):
    # Without --noconfirm, _run_step hands pacman the terminal and pacman asks its
    # own "Proceed with installation? [Y/n]" in the middle of an accepted update.
    monkeypatch.setattr(s.shutil, "which", lambda name: f"/bin/{name}")
    monkeypatch.setattr(
        s, "capture", lambda *a: SimpleNamespace(returncode=0, stdout="archlinux-keyring 1 -> 2\n")
    )
    streamed = []
    service = upgrade()
    monkeypatch.setattr(
        service,
        "_run_streaming_step",
        lambda command, *a, **kw: (
            streamed.append(command) or SimpleNamespace(returncode=0, stdout="", stderr="")
        ),
    )
    monkeypatch.setenv("TERM", "xterm")
    for flag in ("NO_COLOR", "NO_ANIMATION", "DOTDOCTOR_NO_ANIMATION"):
        monkeypatch.delenv(flag, raising=False)
    # Streaming is chosen only when subprocess.run is the original; make the fake
    # from `environment` count as original, so no real command can ever run here.
    monkeypatch.setattr(s, "_ORIGINAL_SUBPROCESS_RUN", s.subprocess.run)
    assert service._prepare_keyring(Console(file=io.StringIO(), force_terminal=True)) is True
    assert streamed == [
        ["sudo", "pacman", "-Sy", "--needed", "--noconfirm", "archlinux-keyring"],
        ["sudo", "pacman", "-Su", "--noconfirm"],
    ]
    assert environment == []  # nothing went to the terminal-handing path


@pytest.mark.parametrize("disabled", [True, False])
def test_local_build_after_packages(monkeypatch, environment, context, disabled):
    from dotdoctor.application import rebuild

    calls = []

    def rebuild_local(console, *, planned):
        assert planned == ("demo.toml",)
        assert any("-Syu" in cmd for cmd in environment)
        calls.append(True)
        return ["fail"]

    monkeypatch.setattr(rebuild, "recipes", lambda: ["demo.toml"])
    monkeypatch.setattr(rebuild, "run_builds", rebuild_local)
    service = upgrade()
    if disabled:
        service.config.disabled_checks.append(rebuild.CHECK_ID)
    assert service.run(context, Console(file=io.StringIO())) == (0 if disabled else 2)
    assert bool(calls) != disabled
