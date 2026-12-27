import json
import os
import subprocess
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any

import pytest
from rich.console import Console

from dotdoctor.application import maintenance as m
from dotdoctor.domain.config import BackupConfig, DotDoctorConfig, MaintenanceConfig, TimerConfig
from dotdoctor.domain.context import ScanContext
from dotdoctor.domain.models import CheckResult, Severity
from dotdoctor.infrastructure import maintenance as readers

NOW = datetime(2026, 10, 5, tzinfo=UTC).timestamp()
RECENT = "2026-10-04T00:00:00+00:00"
OLD = "2026-08-01T00:00:00+00:00"


def response(stdout="", returncode=0, stderr=""):
    return SimpleNamespace(stdout=stdout, stderr=stderr, returncode=returncode)


def healthy_service():
    return {
        "LoadState": "loaded",
        "ActiveState": "inactive",
        "Result": "success",
        "ExecMainStatus": "0",
        "ExecMainExitTimestamp": RECENT,
    }


@pytest.fixture(autouse=True)
def isolated(monkeypatch, tmp_path):
    def forbidden(*args, **kwargs):
        raise AssertionError(f"Unmocked I/O: {args}")

    monkeypatch.setattr(m, "capture", forbidden)
    monkeypatch.setattr(m, "read_json", forbidden)
    monkeypatch.setattr(m, "properties", forbidden)
    monkeypatch.setattr(m, "service_completion_timestamp", lambda *args: None)
    monkeypatch.setattr(m, "mounted_filesystems", forbidden)
    monkeypatch.setattr(m.time, "time", lambda: NOW)
    monkeypatch.setattr(m.shutil, "which", lambda name: None)
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path))
    monkeypatch.setattr(readers.urllib.request, "urlopen", forbidden)


def checked(checks, cid, fn):
    return checks._checked(cid, fn)()


def test_unconfigured_backup_is_not_a_pass():
    result = m.MaintenanceChecks().backup()
    assert result.severity == Severity.SKIP
    assert result.details["verified"] is False


@pytest.mark.parametrize("configured", [False, True])
def test_backup_monitoring_is_registered_only_when_configured(configured, tmp_path):
    config = DotDoctorConfig(
        maintenance=MaintenanceConfig(
            backup=(
                BackupConfig(service="backup.service", status_command=["backup-status"])
                if configured
                else None
            )
        )
    )
    context = ScanContext("system", tmp_path, tmp_path, "/bin", "/bin/bash")
    ids = [registration[0] for registration in m.MaintenanceChecks(config).registrations(context)]
    assert ("sys.backup" in ids) is configured


@pytest.mark.parametrize(
    "verified,completed,status,expected",
    [
        (True, RECENT, "success", Severity.PASS),
        (True, OLD, "success", Severity.WARN),
        (False, RECENT, "success", Severity.WARN),
        (True, RECENT, "exit-code", Severity.WARN),
    ],
)
def test_backup_requires_verified_recent_copy(monkeypatch, verified, completed, status, expected):
    config = DotDoctorConfig(
        maintenance=MaintenanceConfig(
            backup=BackupConfig(
                service="backup.service",
                status_command=["backup-status"],
                required_before_upgrade=True,
            )
        )
    )
    checks = m.MaintenanceChecks(config)
    monkeypatch.setattr(m, "properties", lambda *args: {**healthy_service(), "Result": status})
    monkeypatch.setattr(
        m, "read_json", lambda *args: {"completed_at": completed, "verified": verified}
    )
    result = checks.backup()
    assert result.severity == expected
    assert result.details["blocks_upgrade"] == (expected != Severity.PASS)


def test_required_backup_unavailable_blocks_upgrade(monkeypatch):
    config = DotDoctorConfig(
        maintenance=MaintenanceConfig(
            backup=BackupConfig(
                service="backup.service",
                status_command=["backup-status"],
                required_before_upgrade=True,
            )
        )
    )

    def unavailable(*args):
        raise ValueError("permission denied")

    monkeypatch.setattr(m, "properties", unavailable)
    checks = m.MaintenanceChecks(config)
    result = checked(checks, "sys.backup", checks.backup)
    assert result.details["blocks_upgrade"] is True
    assert result.severity == Severity.WARN


def test_future_backup_not_accepted(monkeypatch):
    checks = m.MaintenanceChecks(
        DotDoctorConfig(
            maintenance=MaintenanceConfig(
                backup=BackupConfig(service="backup.service", status_command=["status"])
            )
        )
    )
    monkeypatch.setattr(m, "properties", lambda *args: healthy_service())
    monkeypatch.setattr(
        m, "read_json", lambda *args: {"completed_at": NOW + 3600, "verified": True}
    )
    assert checked(checks, "sys.backup", checks.backup).severity == Severity.WARN


def test_backup_status_command_invalid():
    cfg = BackupConfig.model_construct(
        service="backup.service",
        scope="system",
        status_command=["   "],
        max_age_days=7,
        required_before_upgrade=True,
    )
    checks = m.MaintenanceChecks(DotDoctorConfig(maintenance=MaintenanceConfig(backup=cfg)))
    result = checks.backup()
    assert result.severity == Severity.WARN
    assert "status_command must be a non-empty list of non-empty strings" in result.message


def test_backup_skipped_when_running_as_root(monkeypatch):
    config = DotDoctorConfig(
        maintenance=MaintenanceConfig(
            backup=BackupConfig(
                service="backup.service",
                status_command=["backup-status"],
                required_before_upgrade=True,
            )
        )
    )
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    checks = m.MaintenanceChecks(config)
    result = checks.backup()
    assert result.severity == Severity.WARN
    assert "skipped when running with root privileges" in result.message
    assert result.details["blocks_upgrade"] is True


def test_backup_command_runs_without_shell(monkeypatch):
    from dotdoctor.infrastructure.audit_processes import capture

    captured_kwargs: list[dict[str, Any]] = []

    def mock_run(*args: Any, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        captured_kwargs.append(kwargs)
        return subprocess.CompletedProcess(args[0], 0, "{}", "")

    monkeypatch.setattr(subprocess, "run", mock_run)
    capture(["backup-status"], 5)
    assert len(captured_kwargs) == 1
    assert captured_kwargs[0].get("shell") is not True


def test_active_timer_with_failed_service_is_not_healthy(monkeypatch):
    def props(unit, scope="system", timer=False):
        if timer:
            return {"ActiveState": "active", "Triggers": unit.replace(".timer", ".service")}
        return {**healthy_service(), "Result": "exit-code", "ExecMainStatus": "1"}

    monkeypatch.setattr(m, "properties", props)
    result = m.MaintenanceChecks().timers()
    assert result.severity == Severity.WARN
    assert "last job failed (Result=exit-code, exit=1)" in result.details["items"][0]
    assert result.details["timers"] == [
        {"unit": "systemd-tmpfiles-clean.timer", "scope": "system", "action": "run"}
    ]


@pytest.mark.parametrize(
    ("values", "finding", "expected"),
    [
        ({"ExecMainExitTimestamp": ""}, "completion history unavailable", Severity.SKIP),
        ({"ConditionResult": "no"}, "service skipped by condition", Severity.SKIP),
        ({"AssertResult": "no"}, "assertion result has no execution timestamp", Severity.SKIP),
        (
            {"AssertResult": "no", "AssertTimestamp": RECENT},
            "service assertion failed",
            Severity.WARN,
        ),
    ],
)
def test_timer_distinguishes_unverified_jobs_from_failed_executions(
    monkeypatch, values, finding, expected
):
    def props(unit, scope="system", timer=False):
        if timer:
            return {"ActiveState": "active", "Triggers": "clean.service"}
        return {**healthy_service(), **values}

    monkeypatch.setattr(m, "properties", props)
    result = m.MaintenanceChecks().timers()
    assert result.severity == expected
    assert finding in result.details["items"][0]
    assert "last job failed" not in result.details["items"][0]
    assert result.details["timers"] == []


def test_timer_success_never_inferred_from_last_trigger(monkeypatch):
    def props(unit, scope="system", timer=False):
        if timer:
            return {"ActiveState": "active", "LastTriggerUSec": RECENT, "Triggers": "clean.service"}
        return {**healthy_service(), "ExecMainExitTimestamp": OLD}

    monkeypatch.setattr(m, "properties", props)
    assert m.MaintenanceChecks().timers().severity == Severity.WARN


@pytest.mark.parametrize("age,expected", [(1, Severity.PASS), (8, Severity.WARN)])
def test_timer_recovers_unloaded_service_completion_from_journal(monkeypatch, age, expected):
    def props(unit, scope="system", timer=False):
        if timer:
            return {"ActiveState": "active", "Triggers": "clean.service", "LastTriggerUSec": OLD}
        # systemd resets these fields when an inactive service is unloaded.
        return {
            **healthy_service(),
            "ExecMainExitTimestamp": "",
            "ConditionResult": "no",
            "AssertResult": "no",
            "ConditionTimestamp": "",
            "AssertTimestamp": "",
        }

    monkeypatch.setattr(m, "properties", props)
    monkeypatch.setattr(m, "service_completion_timestamp", lambda *args: NOW - age * 86400)
    result = m.MaintenanceChecks().timers()
    assert result.severity == expected
    if expected == Severity.WARN:
        assert "last success 8.0 days ago" in result.details["items"][0]
    assert result.details.get("timers", []) == []


@pytest.mark.parametrize(
    "values,expected",
    [
        ({"ActiveState": "activating"}, Severity.SKIP),
        ({"Result": "exit-code", "ExecMainStatus": "1"}, Severity.WARN),
        ({"ConditionResult": "no", "ConditionTimestamp": RECENT}, Severity.SKIP),
        ({"AssertResult": "no", "AssertTimestamp": RECENT}, Severity.WARN),
    ],
)
def test_old_journal_success_cannot_hide_current_service_problems(monkeypatch, values, expected):
    monkeypatch.setattr(
        m,
        "properties",
        lambda unit, scope="system", timer=False: (
            {"ActiveState": "active", "Triggers": "clean.service"}
            if timer
            else {**healthy_service(), "ExecMainExitTimestamp": "", **values}
        ),
    )

    def forbidden(*args):
        raise AssertionError("Do not replace a known current problem with old journal history")

    monkeypatch.setattr(m, "service_completion_timestamp", forbidden)
    assert m.MaintenanceChecks().timers().severity == expected


def test_journal_completion_before_latest_timer_trigger_is_unverified(monkeypatch):
    monkeypatch.setattr(
        m,
        "properties",
        lambda unit, scope="system", timer=False: (
            {"ActiveState": "active", "Triggers": "clean.service", "LastTriggerUSec": RECENT}
            if timer
            else {**healthy_service(), "ExecMainExitTimestamp": ""}
        ),
    )
    monkeypatch.setattr(m, "service_completion_timestamp", lambda *args: NOW - 2 * 86400)
    result = m.MaintenanceChecks().timers()
    assert result.severity == Severity.SKIP
    assert "latest trigger has no verified completion" in result.details["items"][0]


def test_unreadable_completion_history_is_neutral(monkeypatch):
    monkeypatch.setattr(
        m,
        "properties",
        lambda unit, scope="system", timer=False: (
            {"ActiveState": "active", "Triggers": "clean.service"}
            if timer
            else {**healthy_service(), "ExecMainExitTimestamp": ""}
        ),
    )

    def unavailable(*args):
        raise ValueError("service completion journal is unavailable")

    monkeypatch.setattr(m, "service_completion_timestamp", unavailable)
    result = m.MaintenanceChecks().timers()
    assert result.severity == Severity.SKIP
    assert result.details["verified"] is False
    assert "service completion journal is unavailable" in result.details["items"][0]


@pytest.mark.parametrize(
    "age,expected", [(14, Severity.PASS), (15, Severity.PASS), (15.01, Severity.WARN)]
)
def test_keyring_timer_allows_weekly_schedule_and_random_delay(monkeypatch, age, expected):
    monkeypatch.setattr(m.shutil, "which", lambda name: "/bin/pacman" if name == "pacman" else None)

    def props(unit, scope="system", timer=False):
        if timer:
            return {"ActiveState": "active", "Triggers": unit.replace(".timer", ".service")}
        return {
            **healthy_service(),
            "ExecMainExitTimestamp": (
                datetime.fromtimestamp(NOW - age * 86400, UTC).isoformat()
                if unit == "archlinux-keyring-wkd-sync.service"
                else RECENT
            ),
        }

    monkeypatch.setattr(m, "properties", props)
    assert m.MaintenanceChecks().timers().severity == expected


@pytest.mark.parametrize("scope", ["system", "user"])
def test_completion_reader_matches_service_scope_and_manager(monkeypatch, scope):
    field = "USER_UNIT" if scope == "user" else "UNIT"
    owner_field, owner_value = (
        ("_UID", str(readers.os.getuid())) if scope == "user" else ("_PID", "1")
    )
    record = {
        field: "clean.service",
        owner_field: owner_value,
        "SYSLOG_IDENTIFIER": "systemd",
        "MESSAGE_ID": readers.UNIT_SUCCESS,
        "__REALTIME_TIMESTAMP": str(int(NOW * 1_000_000)),
    }

    def capture(command, timeout=15):
        assert command[:4] == ["journalctl", "--no-pager", "--output=json", "--lines=1"]
        assert f"{field}=clean.service" in command
        assert f"{owner_field}={owner_value}" in command
        assert "SYSLOG_IDENTIFIER=systemd" in command
        assert {arg.split("=", 1)[1] for arg in command if arg.startswith("MESSAGE_ID=")} == set(
            readers.UNIT_OUTCOMES
        )
        assert "sudo" not in command
        return response(json.dumps(record))

    monkeypatch.setattr(readers, "capture", capture)
    assert readers.service_completion_timestamp("clean.service", scope) == NOW


@pytest.mark.parametrize(
    "message_id",
    [
        value
        for value in readers.UNIT_OUTCOMES
        if value not in {readers.UNIT_SUCCESS, *readers.UNIT_FAILURES}
    ],
)
def test_newer_skipped_or_started_job_does_not_count_as_completion(monkeypatch, message_id):
    monkeypatch.setattr(
        readers,
        "capture",
        lambda *args: response(json.dumps({"UNIT": "clean.service", "MESSAGE_ID": message_id})),
    )
    assert readers.service_completion_timestamp("clean.service") is None


@pytest.mark.parametrize("message_id", readers.UNIT_FAILURES)
def test_journal_recovers_a_confirmed_failed_job(monkeypatch, message_id):
    record = {
        "UNIT": "clean.service",
        "_PID": "1",
        "SYSLOG_IDENTIFIER": "systemd",
        "MESSAGE_ID": message_id,
        "__REALTIME_TIMESTAMP": str(int(NOW * 1_000_000)),
    }
    monkeypatch.setattr(readers, "capture", lambda *args: response(json.dumps(record)))
    with pytest.raises(readers.ServiceJobFailed, match="last recorded service job failed"):
        readers.service_completion_timestamp("clean.service")


def test_timer_with_reset_properties_retains_confirmed_journal_failure(monkeypatch):
    monkeypatch.setattr(
        m,
        "properties",
        lambda unit, scope="system", timer=False: (
            {"ActiveState": "active", "Triggers": "clean.service"}
            if timer
            else {**healthy_service(), "ExecMainExitTimestamp": ""}
        ),
    )

    def failed(*args):
        raise readers.ServiceJobFailed("last recorded service job failed")

    monkeypatch.setattr(m, "service_completion_timestamp", failed)
    result = m.MaintenanceChecks().timers()
    assert result.severity == Severity.WARN
    assert "last recorded service job failed" in result.details["items"][0]


@pytest.mark.parametrize(
    "output,code", [("", 0), ("Permission denied", 1), ("not json", 0), ("[]", 0)]
)
def test_missing_or_invalid_completion_journal_never_verifies_success(monkeypatch, output, code):
    monkeypatch.setattr(readers, "capture", lambda *args: response(output, code))
    if not output:
        assert readers.service_completion_timestamp("clean.service") is None
    else:
        with pytest.raises(ValueError):
            readers.service_completion_timestamp("clean.service")


@pytest.mark.parametrize(
    "values", [{"_PID": "123"}, {"SYSLOG_IDENTIFIER": "other"}, {"__REALTIME_TIMESTAMP": "invalid"}]
)
def test_completion_journal_requires_manager_source_and_timestamp(monkeypatch, values):
    record = {
        "UNIT": "clean.service",
        "_PID": "1",
        "SYSLOG_IDENTIFIER": "systemd",
        "MESSAGE_ID": readers.UNIT_SUCCESS,
        "__REALTIME_TIMESTAMP": str(int(NOW * 1_000_000)),
        **values,
    }
    monkeypatch.setattr(readers, "capture", lambda *args: response(json.dumps(record)))
    with pytest.raises(ValueError):
        readers.service_completion_timestamp("clean.service")


@pytest.mark.parametrize(
    "age,expected", [(6, Severity.PASS), (7, Severity.PASS), (7.01, Severity.WARN)]
)
def test_tmpfiles_timer_defaults_to_seven_day_freshness(monkeypatch, age, expected):
    def props(unit, scope="system", timer=False):
        if timer:
            return {"ActiveState": "active", "Triggers": "systemd-tmpfiles-clean.service"}
        return {
            **healthy_service(),
            "ExecMainExitTimestamp": datetime.fromtimestamp(NOW - age * 86400, UTC).isoformat(),
        }

    monkeypatch.setattr(m, "properties", props)
    assert m.MaintenanceChecks().timers().severity == expected


@pytest.mark.parametrize(
    "unit", ["systemd-tmpfiles-clean.timer", "archlinux-keyring-wkd-sync.timer"]
)
@pytest.mark.parametrize("limit,age,expected", [(1, 2, Severity.WARN), (14, 9, Severity.PASS)])
def test_configured_timer_overrides_default_without_duplicate_checks(
    monkeypatch, unit, limit, age, expected
):
    config = DotDoctorConfig(
        maintenance=MaintenanceConfig(timers=[TimerConfig(unit=unit, max_age_days=limit)])
    )
    monkeypatch.setattr(m.shutil, "which", lambda name: "/bin/pacman" if name == "pacman" else None)
    calls = []

    def props(name, scope="system", timer=False):
        calls.append((name, scope, timer))
        if timer:
            return {"ActiveState": "active", "Triggers": name.replace(".timer", ".service")}
        if name == unit.replace(".timer", ".service"):
            return {
                **healthy_service(),
                "ExecMainExitTimestamp": datetime.fromtimestamp(NOW - age * 86400, UTC).isoformat(),
            }
        return healthy_service()

    monkeypatch.setattr(m, "properties", props)
    result = m.MaintenanceChecks(config).timers()
    assert result.severity == expected
    assert calls == [
        ("systemd-tmpfiles-clean.timer", "system", True),
        ("systemd-tmpfiles-clean.service", "system", False),
        ("archlinux-keyring-wkd-sync.timer", "system", True),
        ("archlinux-keyring-wkd-sync.service", "system", False),
    ]
    if expected == Severity.WARN:
        assert result.details["items"] == [f"{unit}: last success {age:.1f} days ago"]


def test_same_timer_name_in_different_scopes_is_checked_separately(monkeypatch):
    unit = "systemd-tmpfiles-clean.timer"
    config = DotDoctorConfig(
        maintenance=MaintenanceConfig(timers=[TimerConfig(unit=unit, scope="user", max_age_days=1)])
    )
    calls = []

    def props(name, scope="system", timer=False):
        calls.append((name, scope, timer))
        if timer:
            return {"ActiveState": "active", "Triggers": "systemd-tmpfiles-clean.service"}
        return {
            **healthy_service(),
            "ExecMainExitTimestamp": datetime.fromtimestamp(NOW - 3 * 86400, UTC).isoformat(),
        }

    monkeypatch.setattr(m, "properties", props)
    result = m.MaintenanceChecks(config).timers()
    assert result.severity == Severity.WARN
    assert result.details["items"] == [f"{unit}: last success 3.0 days ago"]
    assert calls == [
        (unit, "system", True),
        ("systemd-tmpfiles-clean.service", "system", False),
        (unit, "user", True),
        ("systemd-tmpfiles-clean.service", "user", False),
    ]


def test_only_expected_timers_get_repair_actions(monkeypatch):
    config = DotDoctorConfig(
        maintenance=MaintenanceConfig(timers=[TimerConfig(unit="backup.timer", scope="user")])
    )

    def props(unit, scope="system", timer=False):
        if timer:
            return {"ActiveState": "inactive", "Triggers": "clean.service"}
        return healthy_service()

    monkeypatch.setattr(m, "properties", props)
    result = m.MaintenanceChecks(config).timers()
    assert {t["unit"] for t in result.details["timers"]} == {
        "backup.timer",
        "systemd-tmpfiles-clean.timer",
    }


@pytest.mark.parametrize("discard", ["discard", "discard=async", "discard=sync"])
def test_continuous_trim_does_not_require_timer(monkeypatch, discard):
    monkeypatch.setattr(
        m,
        "read_json",
        lambda *args: {
            "blockdevices": [{"path": "/dev/nvme0n1", "disc-max": 100, "mountpoints": ["/"]}]
        },
    )
    monkeypatch.setattr(
        m, "mounted_filesystems", lambda: [{"target": "/", "options": f"rw,{discard}"}]
    )
    assert m.MaintenanceChecks().trim().severity == Severity.PASS


def test_swap_does_not_need_a_trim_timer_beside_continuous_discard(monkeypatch):
    # CachyOS default: Btrfs with discard=async and zram swap, no fstrim.timer.
    # lsblk lists swap as the pseudo mountpoint "[SWAP]"; fstrim never trims swap.
    monkeypatch.setattr(
        m,
        "read_json",
        lambda *args: {
            "blockdevices": [
                {"path": "/dev/zram0", "disc-max": 100, "mountpoints": ["[SWAP]"]},
                {"path": "/dev/nvme0n1p2", "disc-max": 100, "mountpoints": ["/", "/home"]},
            ]
        },
    )
    monkeypatch.setattr(
        m,
        "mounted_filesystems",
        lambda: [
            {"target": "/", "options": "rw,ssd,discard=async"},
            {"target": "/home", "options": "rw,ssd,discard=async"},
        ],
    )
    result = m.MaintenanceChecks().trim()
    assert result.severity == Severity.PASS
    assert result.message == "continuous discard enabled on applicable mounts"


@pytest.mark.parametrize("completion", [RECENT, OLD, ""])
def test_trim_uses_last_success_and_handles_never_run(monkeypatch, completion):
    monkeypatch.setattr(
        m, "read_json", lambda *args: {"blockdevices": [{"disc-max": 100, "mountpoints": ["/"]}]}
    )
    monkeypatch.setattr(m, "mounted_filesystems", lambda: [{"target": "/", "options": "rw"}])

    def props(unit, **kwargs):
        if unit.endswith(".timer"):
            return {"ActiveState": "active"}
        return {**healthy_service(), "ExecMainExitTimestamp": completion}

    monkeypatch.setattr(m, "properties", props)
    result = m.MaintenanceChecks().trim()
    expected = {RECENT: Severity.PASS, OLD: Severity.WARN, "": Severity.SKIP}
    assert result.severity == expected[completion]
    if completion == OLD:
        assert result.details["actionable"] is True
    elif completion == "":
        assert result.details["actionable"] is False


@pytest.fixture
def trim_environment(monkeypatch):
    from dotdoctor.application.auto_fix import InteractiveAutoFixer

    timer = {"ActiveState": "active", "LastTriggerUSec": RECENT}
    # Real systemd output after the inactive oneshot has lost its exit timestamp.
    service = {**healthy_service(), "ExecMainExitTimestamp": ""}
    state = SimpleNamespace(
        timer=timer, service=service, completion=NOW - 86400, journal_calls=[], journal_error=None
    )
    monkeypatch.setattr(
        m, "read_json", lambda *a: {"blockdevices": [{"disc-max": 100, "mountpoints": ["/"]}]}
    )
    monkeypatch.setattr(m, "mounted_filesystems", lambda: [{"target": "/", "options": "rw"}])
    monkeypatch.setattr(m, "properties", lambda unit, **kw: timer if kw.get("timer") else service)

    def completion(unit, scope="system"):
        state.journal_calls.append((unit, scope))
        if state.journal_error is not None:
            raise state.journal_error
        return state.completion

    monkeypatch.setattr(m, "service_completion_timestamp", completion)
    state.can_fix = lambda result: InteractiveAutoFixer(Console()).can_fix(result)
    return state


def test_trim_recovers_success_from_journal_after_systemd_discards_timestamp(trim_environment):
    env = trim_environment
    result = m.MaintenanceChecks().trim()
    assert result.severity == Severity.PASS
    assert result.message == "periodic TRIM succeeded 1.0 days ago"
    assert result.details["verified"] is True
    assert result.details["completion_source"] == "journal"
    assert env.journal_calls == [("fstrim.service", "system")]
    assert not env.can_fix(result)


@pytest.mark.parametrize(
    "error",
    [None, PermissionError("denied"), ValueError("invalid journal"), subprocess.SubprocessError()],
)
def test_trim_unknown_history_is_neutral_and_cannot_offer_a_fix(trim_environment, error):
    env = trim_environment
    env.completion = None
    env.journal_error = error
    result = m.MaintenanceChecks().trim()
    assert result.severity == Severity.SKIP
    assert result.details["verified"] is False
    assert result.details["actionable"] is False
    assert result.remediation is None
    assert not env.can_fix(result)


@pytest.mark.parametrize("state", ["active", "activating", "deactivating"])
def test_trim_running_job_does_not_offer_to_run_again(trim_environment, state):
    env = trim_environment
    env.service["ActiveState"] = state
    result = m.MaintenanceChecks().trim()
    assert result.severity == Severity.SKIP
    assert "in progress" in result.message
    assert not env.can_fix(result)
    assert env.journal_calls == []


@pytest.mark.parametrize("state", ["inactive", "failed"])
def test_trim_inactive_or_failed_timer_is_an_actionable_finding(trim_environment, state):
    env = trim_environment
    env.timer["ActiveState"] = state
    result = m.MaintenanceChecks().trim()
    assert result.severity == Severity.WARN
    assert f"timer is {state}" in result.message
    assert env.can_fix(result)


@pytest.mark.parametrize(
    "field,value", [("Result", "exit-code"), ("ExecMainStatus", "1"), ("ActiveState", "failed")]
)
def test_trim_current_service_failure_remains_actionable(trim_environment, field, value):
    env = trim_environment
    env.service[field] = value
    result = m.MaintenanceChecks().trim()
    assert result.severity == Severity.WARN
    assert "last TRIM job failed" in result.message
    assert env.can_fix(result)
    assert env.journal_calls == []


def test_trim_journal_failure_is_not_hidden_by_default_success_properties(trim_environment):
    env = trim_environment
    env.journal_error = readers.ServiceJobFailed("last recorded service job failed")
    result = m.MaintenanceChecks().trim()
    assert result.severity == Severity.WARN
    assert result.message == "last recorded TRIM job failed"
    assert env.can_fix(result)


@pytest.mark.parametrize(
    "field,expected", [("Condition", Severity.SKIP), ("Assert", Severity.WARN)]
)
def test_trim_skipped_or_asserted_job_does_not_offer_to_run_again(
    trim_environment, field, expected
):
    env = trim_environment
    env.service.update({f"{field}Result": "no", f"{field}Timestamp": RECENT})
    result = m.MaintenanceChecks().trim()
    assert result.severity == expected
    assert not env.can_fix(result)
    assert env.journal_calls == []


def test_trim_default_condition_values_do_not_hide_a_journal_success(trim_environment):
    env = trim_environment
    env.service.update(
        {
            "ConditionResult": "no",
            "ConditionTimestamp": "",
            "AssertResult": "no",
            "AssertTimestamp": "",
        }
    )
    assert m.MaintenanceChecks().trim().severity == Severity.PASS
    assert env.journal_calls == [("fstrim.service", "system")]


def test_trim_latest_trigger_without_completion_cannot_use_an_older_success(trim_environment):
    env = trim_environment
    env.timer["LastTriggerUSec"] = NOW - 60
    result = m.MaintenanceChecks().trim()
    assert result.severity == Severity.SKIP
    assert result.message == "latest scheduled TRIM has no verified completion"
    assert not env.can_fix(result)


@pytest.mark.parametrize("source", ["systemd", "journal"])
@pytest.mark.parametrize(
    "age,expected",
    [(7.0, Severity.PASS), (7.1, Severity.PASS), (8.0, Severity.PASS), (8.1, Severity.WARN)],
)
def test_trim_weekly_schedule_has_grace_but_overdue_success_warns(
    trim_environment, source, age, expected
):
    env = trim_environment
    env.timer["LastTriggerUSec"] = ""
    env.completion = NOW - age * 86400
    if source == "systemd":
        env.service["ExecMainExitTimestamp"] = datetime.fromtimestamp(
            env.completion, UTC
        ).isoformat()
    result = m.MaintenanceChecks().trim()
    assert result.severity == expected
    assert result.details["verified"] is True
    assert result.details["completion_source"] == source
    assert env.can_fix(result) is (expected == Severity.WARN)


def test_trim_invalid_future_history_is_not_a_failure_or_an_invented_pass(trim_environment):
    env = trim_environment
    env.completion = NOW + 86400
    result = m.MaintenanceChecks().trim()
    assert result.severity == Severity.SKIP
    assert not env.can_fix(result)


@pytest.mark.parametrize("unit", ["fstrim.timer", "fstrim.service"])
def test_trim_unavailable_systemd_reader_does_not_offer_repair(monkeypatch, trim_environment, unit):
    env = trim_environment

    def props(name, **kwargs):
        if name == unit:
            raise ValueError("manager unavailable")
        return env.timer

    monkeypatch.setattr(m, "properties", props)
    result = m.MaintenanceChecks().trim()
    assert result.severity == Severity.SKIP
    assert not env.can_fix(result)


def test_news_acknowledgement_persists_only_reviewed_links(monkeypatch, tmp_path):
    items = [{"title": "Manual intervention", "url": "https://archlinux.org/news/test/"}]
    monkeypatch.setattr(m, "fetch_news", lambda: items)
    monkeypatch.setattr(readers, "NEWS_FRESH_SECONDS", 0)  # each check fetches the feed
    checks = m.MaintenanceChecks()
    assert checks.news().details["requires_review"]
    m.MaintenanceState().acknowledge_news([items[0]["url"]])
    assert checks.news().severity == Severity.PASS
    items.append({"title": "Another change", "url": "https://archlinux.org/news/another/"})
    assert len(checks.news().details["notices"]) == 1
    assert oct(m.MaintenanceState().path.stat().st_mode & 0o777) == "0o600"


LAST_UPGRADE = datetime(2026, 12, 1, tzinfo=UTC).timestamp()
OLD_NOTICE = {
    "title": "Old change",
    "url": "https://archlinux.org/news/old/",
    "published": "2026-06-01T12:00:00+00:00",
}
NEW_NOTICE = {
    "title": "New change",
    "url": "https://archlinux.org/news/new/",
    "published": "2026-12-10T12:00:00+00:00",
}


def test_news_lists_only_notices_published_after_the_last_full_upgrade(monkeypatch):
    monkeypatch.setattr(m, "fetch_news", lambda: [NEW_NOTICE, OLD_NOTICE])
    monkeypatch.setattr(m, "last_full_upgrade_time", lambda: LAST_UPGRADE)
    result = m.MaintenanceChecks().news()
    assert result.severity == Severity.WARN
    assert result.message == "1 unread Arch upgrade notice"
    assert result.details["notices"] == [NEW_NOTICE]


def test_news_published_before_the_last_full_upgrade_passes(monkeypatch):
    # A first run on an installed system must not report the whole feed as unread.
    monkeypatch.setattr(m, "fetch_news", lambda: [OLD_NOTICE])
    monkeypatch.setattr(m, "last_full_upgrade_time", lambda: LAST_UPGRADE)
    result = m.MaintenanceChecks().news()
    assert result.severity == Severity.PASS
    assert result.message == "no Arch notices since the last full upgrade"
    # The audit saves a copy of the feed but marks nothing as read.
    assert m.MaintenanceState().read().get("news", []) == []


@pytest.mark.parametrize(
    "notice,upgrade",
    [
        ({"title": "Undated", "url": "https://archlinux.org/news/undated/"}, LAST_UPGRADE),
        ({**OLD_NOTICE, "published": "not a date"}, LAST_UPGRADE),
        (OLD_NOTICE, None),
    ],
    ids=["no-date", "bad-date", "no-upgrade-history"],
)
def test_news_without_both_dates_stays_unread(monkeypatch, notice, upgrade):
    monkeypatch.setattr(m, "fetch_news", lambda: [notice])
    monkeypatch.setattr(m, "last_full_upgrade_time", lambda: upgrade)
    result = m.MaintenanceChecks().news()
    assert result.severity == Severity.WARN
    assert result.details["notices"] == [notice]


# Real pacman 7 log lines, captured in a container.
COMPLETED_UPGRADE = (
    "[2026-12-15T19:00:00+0100] [PACMAN] Running 'pacman -Syu --noconfirm'\n"
    "[2026-12-15T19:00:00+0100] [PACMAN] synchronizing package lists\n"
    "[2026-12-15T19:00:01+0100] [PACMAN] starting full system upgrade\n"
    "[2026-12-15T19:00:02+0100] [ALPM] transaction started\n"
    "[2026-12-15T19:00:02+0100] [ALPM] upgraded tzdata (2026e-1 -> 2026f-1)\n"
    "[2026-12-15T19:00:02+0100] [ALPM] transaction completed\n"
    "[2026-12-15T19:00:03+0100] [ALPM] running '35-systemd-update.hook'...\n"
)
# What a declined `pacman -Syu` and an up-to-date one both leave behind.
NO_TRANSACTION = (
    "[2026-12-16T09:36:40+0100] [PACMAN] Running 'pacman -Syu'\n"
    "[2026-12-16T09:36:41+0100] [PACMAN] synchronizing package lists\n"
    "[2026-12-16T09:36:42+0100] [PACMAN] starting full system upgrade\n"
)
FIRST_UPGRADE = datetime(2026, 12, 15, 18, 0, 1, tzinfo=UTC).timestamp()


def test_last_full_upgrade_time_reads_the_latest_completed_upgrade(tmp_path):
    log = tmp_path / "pacman.log"
    log.write_text(COMPLETED_UPGRADE, encoding="utf-8")
    assert readers.last_full_upgrade_time(log) == FIRST_UPGRADE


def test_a_declined_upgrade_is_not_a_full_upgrade(tmp_path):
    log = tmp_path / "pacman.log"
    log.write_text(COMPLETED_UPGRADE + NO_TRANSACTION, encoding="utf-8")
    assert readers.last_full_upgrade_time(log) == FIRST_UPGRADE


def test_a_later_unrelated_transaction_does_not_complete_a_declined_upgrade(tmp_path):
    log = tmp_path / "pacman.log"
    log.write_text(
        COMPLETED_UPGRADE
        + NO_TRANSACTION
        + "[2026-12-16T09:37:00+0100] [PACMAN] Running 'pacman -U libinput.pkg.tar.zst'\n"
        "[2026-12-16T09:37:00+0100] [ALPM] transaction started\n"
        "[2026-12-16T09:37:01+0100] [ALPM] downgraded libinput (1.33.0-1 -> 1.32.0-2)\n"
        "[2026-12-16T09:37:01+0100] [ALPM] transaction completed\n",
        encoding="utf-8",
    )
    assert readers.last_full_upgrade_time(log) == FIRST_UPGRADE


def test_an_interrupted_upgrade_is_not_a_full_upgrade(tmp_path):
    log = tmp_path / "pacman.log"
    log.write_text(
        COMPLETED_UPGRADE
        + NO_TRANSACTION
        + "[2026-12-16T09:36:43+0100] [ALPM] transaction started\n"
        "[2026-12-16T09:36:44+0100] [ALPM] upgraded bash (5.3-1 -> 5.3-2)\n",
        encoding="utf-8",
    )
    assert readers.last_full_upgrade_time(log) == FIRST_UPGRADE


@pytest.mark.parametrize("content", [None, "", "[2026-12-16T09:37:00+0100] [ALPM] upgraded x\n"])
def test_last_full_upgrade_time_is_unknown_without_an_upgrade_record(tmp_path, content):
    log = tmp_path / "pacman.log"
    if content is not None:
        log.write_text(content, encoding="utf-8")
    assert readers.last_full_upgrade_time(log) is None


@pytest.mark.parametrize("data", ["{broken", "[]", '{"news": {}}'])
def test_corrupt_news_state_is_never_a_pass(tmp_path, data):
    state = m.MaintenanceState()
    state.path.parent.mkdir(parents=True)
    state.path.write_text(data)
    checks = m.MaintenanceChecks()
    assert checked(checks, "sys.news", checks.news).severity == Severity.WARN


@pytest.mark.parametrize(
    "stdout,code,expected",
    [
        ("", 0, Severity.PASS),
        ("openssl\tHigh\t3.0-2\tCVE-2026-0001\n", 0, Severity.FAIL),
        ("openssl\tHigh\t\tCVE-2026-0001\n", 0, Severity.SKIP),
        ("", 1, Severity.WARN),
        ("unknown format", 0, Severity.WARN),
    ],
)
def test_security_includes_unfixed_and_rejects_errors(monkeypatch, stdout, code, expected):
    monkeypatch.setattr(m.shutil, "which", lambda name: "/usr/bin/arch-audit")
    commands = []

    def capture(cmd, *args):
        commands.append(cmd)
        return response(stdout, code)

    monkeypatch.setattr(m, "capture", capture)
    checks = m.MaintenanceChecks()
    result = checked(checks, "sys.security", checks.security)
    assert result.severity == expected
    assert "--upgradable" not in commands[0]
    if expected == Severity.FAIL:
        assert result.details["blocks_upgrade"] is False


@pytest.mark.parametrize(
    "stdout,expected,outdated,unresolved",
    [
        ("pam\tHigh\t\tCVE-2025-6020\n", Severity.SKIP, [], ["pam"]),
        ("pam\tHigh\t1.7.1-1\tCVE-2025-6020\n", Severity.FAIL, ["pam"], []),
        (
            "openssl\tHigh\t3.6.5-1\tCVE-2026-0001\npam\tHigh\t\tCVE-2025-6020\n",
            Severity.FAIL,
            ["openssl"],
            ["pam"],
        ),
    ],
)
def test_security_distinguishes_version_findings_from_incomplete_tracker_data(
    monkeypatch, stdout, expected, outdated, unresolved
):
    monkeypatch.setattr(m.shutil, "which", lambda name: "/usr/bin/arch-audit")
    monkeypatch.setattr(m, "capture", lambda *args: response(stdout))
    result = m.MaintenanceChecks().security()
    assert result.severity == expected
    assert result.details["outdated_packages"] == outdated
    assert result.details["unresolved_packages"] == unresolved
    assert result.details["verified"] is (not unresolved)
    assert result.remediation == "arch-audit -c"
    if unresolved:
        assert any(
            "not specified by tracker; needs review" in item for item in result.details["items"]
        )
    if not outdated:
        assert "unresolved security advisories" in result.message
    elif unresolved:
        assert "1 below fixed versions" in result.message
    else:
        assert "below advisory fixed versions" in result.message


def test_missing_security_tool_is_unknown():
    assert m.MaintenanceChecks().security().severity == Severity.WARN


@pytest.mark.parametrize(
    "payload,code,expected,block",
    [
        ({"smart_status": {"passed": True}}, 0, Severity.PASS, False),
        ({"smart_status": {"passed": False}}, 8, Severity.FAIL, True),
        ({"smart_status": {"passed": True}}, 64, Severity.WARN, False),
        ({"smart_status": {"passed": True}}, 2, Severity.WARN, False),
        ({}, 3, Severity.WARN, False),
        (
            {
                "smart_status": {"passed": True},
                "nvme_smart_health_information_log": {"critical_warning": 1},
            },
            0,
            Severity.FAIL,
            True,
        ),
        (
            {
                "smart_status": {"passed": True},
                "nvme_smart_health_information_log": {"media_errors": 1},
            },
            0,
            Severity.WARN,
            False,
        ),
    ],
)
def test_smart_decodes_bitmask_and_current_health(monkeypatch, payload, code, expected, block):
    monkeypatch.setattr(m.shutil, "which", lambda name: "/usr/bin/smartctl")
    monkeypatch.setattr(
        m, "read_json", lambda *args: {"blockdevices": [{"path": "/dev/nvme0n1", "type": "disk"}]}
    )
    commands = []

    def capture(cmd, *args):
        commands.append(cmd)
        return response(json.dumps(payload), code)

    monkeypatch.setattr(m, "capture", capture)
    result = m.MaintenanceChecks().smart()
    assert result.severity == expected
    assert result.details["blocks_upgrade"] is block
    assert "-t" not in commands[0]
    if commands[0][0] == "sudo":
        assert commands[0][1] == "-n"


def test_smart_pending_sectors_are_critical(monkeypatch):
    monkeypatch.setattr(m.shutil, "which", lambda name: "/bin/smartctl")
    monkeypatch.setattr(
        m, "read_json", lambda *args: {"blockdevices": [{"path": "/dev/sda", "type": "disk"}]}
    )
    payload = {
        "smart_status": {"passed": True},
        "ata_smart_attributes": {"table": [{"id": 197, "raw": {"value": 2}}]},
    }
    monkeypatch.setattr(m, "capture", lambda *args: response(json.dumps(payload)))
    assert m.MaintenanceChecks().smart().details["blocks_upgrade"]


@pytest.mark.parametrize(
    "stats,scrub,expected,targets",
    [
        (
            0,
            f"Scrub started: {RECENT}\nStatus: finished\nuncorrectable_errors: 0\n",
            Severity.PASS,
            [],
        ),
        (
            0,
            f"Scrub started: {OLD}\nStatus: finished\nuncorrectable_errors: 0\n",
            Severity.WARN,
            ["/"],
        ),
        (
            0,
            f"Scrub started: {RECENT}\nStatus: finished\nuncorrectable_errors: 2\n",
            Severity.FAIL,
            [],
        ),
        (1, "", Severity.WARN, []),
        (0, "Status: running\nuncorrectable_errors: 0", Severity.WARN, []),
    ],
)
def test_btrfs_deduplicates_subvolumes_and_never_repairs_errors(
    monkeypatch, stats, scrub, expected, targets
):
    monkeypatch.setattr(m.shutil, "which", lambda name: "/bin/btrfs")
    monkeypatch.setattr(
        m,
        "mounted_filesystems",
        lambda: [
            {"target": "/", "fstype": "btrfs", "uuid": "same", "source": "/dev/sda[/@]"},
            {"target": "/home", "fstype": "btrfs", "uuid": "same", "source": "/dev/sda[/@home]"},
        ],
    )
    commands = []

    def capture(cmd, *args):
        commands.append(cmd)
        return response(f"[/dev/sda].read_io_errs {stats}\n" if "stats" in cmd else scrub)

    monkeypatch.setattr(m, "capture", capture)
    result = m.MaintenanceChecks().btrfs()
    assert result.severity == expected
    assert result.details.get("scrub_targets", []) == targets
    assert len(commands) <= 2
    assert all("start" not in command for command in commands)


def test_integrity_filters_native_repair_targets(monkeypatch):
    def capture(cmd, *args):
        if cmd[:2] == ["pacman", "-Qkq"]:
            return response("bash /usr/bin/bash\ncustom /usr/bin/custom\n", 1)
        assert cmd[:2] == ["pacman", "-Qnq"]
        return response("bash\n", 1)

    monkeypatch.setattr(m, "capture", capture)
    result = m.MaintenanceChecks().integrity()
    assert result.severity == Severity.FAIL
    assert result.details["reinstall_packages"] == ["bash"]


POLKIT_RULES = "/usr/share/polkit-1/rules.d"


def test_integrity_unreadable_files_are_not_missing(monkeypatch):
    # Real pacman -Qkq output as a normal user on Manjaro, where rules.d is mode 750
    # root:polkitd: the files exist, -q prints no warning and the exit code is 1.
    stdout = (
        f"systemd {POLKIT_RULES}/empower.rules\nsystemd {POLKIT_RULES}/systemd-networkd.rules\n"
    )

    def capture(cmd, *args):
        assert cmd[:2] == ["pacman", "-Qkq"], "no repair targets without missing files"
        return response(stdout, 1)

    monkeypatch.setattr(m, "capture", capture)
    monkeypatch.setattr(m, "_permission_denied", lambda path: path.startswith(POLKIT_RULES))
    result = m.MaintenanceChecks().integrity()
    assert result.severity == Severity.PASS
    assert "2 not readable without root" in result.message
    assert result.details["unreadable_files"] == 2
    assert "packages" not in result.details


def test_integrity_reports_only_missing_files_beside_unreadable_ones(monkeypatch):
    stdout = f"bash /usr/bin/bash\nsystemd {POLKIT_RULES}/empower.rules\n"

    def capture(cmd, *args):
        if cmd[:2] == ["pacman", "-Qkq"]:
            return response(stdout, 1)
        assert cmd == ["pacman", "-Qnq", "--", "bash"]
        return response("bash\n")

    monkeypatch.setattr(m, "capture", capture)
    monkeypatch.setattr(m, "_permission_denied", lambda path: path.startswith(POLKIT_RULES))
    result = m.MaintenanceChecks().integrity()
    assert result.severity == Severity.FAIL
    assert result.message == "1 packages have missing files"
    assert result.details["packages"] == ["bash"]
    assert result.details["reinstall_packages"] == ["bash"]
    assert result.details["items"] == ["bash /usr/bin/bash"]
    assert result.details["unreadable_files"] == 1


@pytest.mark.skipif(os.geteuid() == 0, reason="root may look up any path")
def test_permission_denied_tells_unreadable_from_missing(tmp_path):
    locked = tmp_path / "locked"
    locked.mkdir()
    (locked / "rules").write_text("", encoding="utf-8")
    locked.chmod(0o600)  # no search permission: names inside cannot be looked up
    try:
        assert m._permission_denied(str(locked / "rules")) is True
        assert m._permission_denied(str(tmp_path / "absent")) is False
        assert m._permission_denied(str(tmp_path)) is False
    finally:
        locked.chmod(0o700)


def test_integrity_failed_empty_output_is_unknown(monkeypatch):
    monkeypatch.setattr(m, "capture", lambda *args: response("", 1))
    checks = m.MaintenanceChecks()
    assert checked(checks, "sys.integrity", checks.integrity).severity == Severity.WARN


def test_rebuild_parses_actual_package_repository_columns(monkeypatch):
    monkeypatch.setattr(m.shutil, "which", lambda name: "/bin/checkrebuild")
    monkeypatch.setattr(
        m,
        "capture",
        lambda cmd, *args: response("custom\n" if cmd[0] == "pacman" else "custom\tforeign\n"),
    )
    assert m.MaintenanceChecks().rebuild().details["rebuild_packages"] == ["custom"]


def test_rebuild_parsing_detector_formats(monkeypatch):
    foreign_pkgs = "pkg1\npkg2\npkg3\npkg4\npkg5\npkg6\n"
    detector_output = (
        "foreign\tpkg1\n"
        "ldd\tpkg2\n"
        "python\tpkg3\n"
        "perl\tpkg4\n"
        "pkg5\tforeign\n"
        "pkg6\n"
        "foreign\tpkg1\n"  # duplicate should be ignored
        "foreign\tunknown-pkg\n"  # not in foreign_pkgs
    )
    monkeypatch.setattr(m.shutil, "which", lambda name: "/bin/checkrebuild")
    monkeypatch.setattr(
        m,
        "capture",
        lambda cmd, *args: response(foreign_pkgs if cmd[0] == "pacman" else detector_output),
    )
    result = m.MaintenanceChecks().rebuild()
    assert result.severity == Severity.WARN
    assert result.details["rebuild_packages"] == ["pkg1", "pkg2", "pkg3", "pkg4", "pkg5", "pkg6"]


def test_rebuild_no_foreign_packages_code_1_is_pass(monkeypatch):
    monkeypatch.setattr(m, "capture", lambda cmd, *args: response("", 1))
    result = m.MaintenanceChecks().rebuild()
    assert result.severity == Severity.PASS
    assert "no foreign packages" in result.message


def test_checked_timeout_is_unknown(monkeypatch):
    def timed_out(*args):
        raise subprocess.TimeoutExpired(["pacman"], 60)

    monkeypatch.setattr(m, "capture", timed_out)
    checks = m.MaintenanceChecks()
    assert checked(checks, "sys.integrity", checks.integrity).severity == Severity.WARN


def test_disabled_preflight_checks_are_not_run(monkeypatch, tmp_path):
    checks = m.MaintenanceChecks(DotDoctorConfig(disabled_checks=["sys:backup"]))
    monkeypatch.setattr(
        checks,
        "registrations",
        lambda context: [("sys.backup", "backup", lambda: pytest.fail("disabled check executed"))],
    )
    context = ScanContext("system", tmp_path, tmp_path, "/bin", "/bin/bash")
    assert checks.run(context, m.PREFLIGHT_IDS) == []


def test_reader_never_requests_stdin_and_sets_locale(monkeypatch):
    calls = []

    def fake(cmd, **kwargs):
        calls.append(kwargs)
        return response()

    monkeypatch.setattr(readers.subprocess, "run", fake)
    readers.capture(["systemctl", "show", "test.timer"])
    assert calls[0]["stdin"] == subprocess.DEVNULL
    assert calls[0]["env"]["LC_ALL"] == "C"


def test_corrupt_state_reset_on_acknowledge(tmp_path):
    state = readers.MaintenanceState(tmp_path / "state.json")
    state.path.write_text("bad")
    state.acknowledge_news(["https://archlinux.org/news/test/"])
    assert state.read() == {"news": ["https://archlinux.org/news/test/"]}


@pytest.mark.parametrize("failure", ["none", "missing", "files"])
def test_keyring_checks_package_files_without_requiring_ntp(monkeypatch, failure):
    commands = []

    def capture(cmd, *args):
        commands.append(cmd)
        assert cmd[0] != "timedatectl", "NTP configuration is not a keyring failure"
        return response(
            returncode=int(
                (failure == "missing" and "-Q" in cmd) or (failure == "files" and "-Qk" in cmd)
            )
        )

    monkeypatch.setattr(m, "capture", capture)
    result = m.MaintenanceChecks().keyring()
    expected = {
        "none": Severity.PASS,
        "missing": Severity.FAIL,
        "files": Severity.FAIL,
    }
    assert result.severity == expected[failure]
    assert result.details.get("blocks_upgrade", False) == (failure in {"missing", "files"})
    assert commands[0] == ["pacman", "-Q", "--", "archlinux-keyring"]


@pytest.mark.parametrize(
    "options,free_bytes,inodes,expected",
    [
        ("rw", 1024**3, 100, Severity.PASS),
        ("ro", 1024**3, 100, Severity.FAIL),
        ("rw", 10, 100, Severity.FAIL),
        ("rw", 1024**3, 5, Severity.WARN),
        ("rw", 1024**3, 0, Severity.FAIL),
    ],
)
def test_capacity_checks_read_only_mounts_space_and_inodes(
    monkeypatch, options, free_bytes, inodes, expected
):
    monkeypatch.setattr(m, "mounted_filesystems", lambda: [{"target": "/", "options": options}])
    monkeypatch.setattr(
        m.os,
        "statvfs",
        lambda path: SimpleNamespace(
            f_bavail=free_bytes, f_frsize=1, f_files=1000, f_favail=inodes
        ),
    )
    result = m.MaintenanceChecks().mounts()
    assert result.severity == expected
    assert result.details.get("blocks_upgrade", False) == (expected == Severity.FAIL)


@pytest.mark.parametrize("property_name", ["ConditionResult", "AssertResult"])
def test_skipped_service_does_not_count_as_a_successful_job(property_name):
    assert not m.service_succeeded({**healthy_service(), property_name: "no"})


@pytest.mark.parametrize(
    "value",
    [
        {"backup": {"service": "--bad.service", "status_command": ["status"]}},
        {"backup": {"service": "ok.service", "status_command": [""]}},
        {"timers": [{"unit": "--bad.timer"}]},
        {"keyring_packages": ["--noconfirm"]},
        {"keyring_packages": []},
    ],
)
def test_config_rejects_invalid_command_targets(value):
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        MaintenanceConfig.model_validate(value)


def test_parallel_scan_routes_registered_checks_and_respects_disables(monkeypatch, tmp_path):
    from dotdoctor.application.system_update import SystemDryRunService
    from dotdoctor.domain.models import CheckResult

    monkeypatch.setattr(m.shutil, "which", lambda name: f"/bin/{name}")
    config = DotDoctorConfig(disabled_checks=["sys:keyring"])
    monkeypatch.setattr(
        m.MaintenanceChecks,
        "security",
        lambda self: CheckResult(
            check_id="sys.security", severity=Severity.FAIL, message="known vulnerability"
        ),
    )
    ctx = ScanContext("system", tmp_path, tmp_path, "/bin", "/bin/bash")
    report = SystemDryRunService(is_online_fn=lambda: True, config=config).run(
        ctx,
        disabled_checks=config.disabled_checks,
        include_checks=frozenset({"sys.keyring", "sys.backup", "sys.security"}),
    )
    assert {item.check_id for item in report.results} == {"sys.security"}
    assert report.exit_code == 2


def _offline_news_and_security(monkeypatch, tmp_path, disabled_checks):
    from dotdoctor.application.system_update import SystemDryRunService

    # Offline checks may start before the probe answers; whatever they fetch
    # must never reach the report.
    notice = {"title": "Manual intervention", "url": "https://archlinux.org/news/x/"}
    monkeypatch.setattr(m.shutil, "which", lambda name: f"/bin/{name}")
    monkeypatch.setattr(m, "fetch_news", lambda: [notice])
    monkeypatch.setattr(
        m.MaintenanceChecks,
        "security",
        lambda self: CheckResult(check_id="sys.security", severity=Severity.PASS, message="ok"),
    )
    ctx = ScanContext("system", tmp_path, tmp_path, "/bin", "/bin/bash")
    return SystemDryRunService(is_online_fn=lambda: False).run(
        ctx,
        include_checks=frozenset({"sys.news", "sys.security"}),
        disabled_checks=disabled_checks,
    )


def test_offline_scan_reports_the_network_once(monkeypatch, tmp_path):
    report = _offline_news_and_security(monkeypatch, tmp_path, [])

    assert [(item.check_id, item.severity) for item in report.results] == [
        ("sys.network", Severity.FAIL)
    ]
    assert report.exit_code == 2


def test_offline_scan_without_network_check_reports_blocked_checks(monkeypatch, tmp_path):
    report = _offline_news_and_security(monkeypatch, tmp_path, ["sys.network"])

    assert sorted(item.check_id for item in report.results) == ["sys.news", "sys.security"]
    assert all(item.severity == Severity.FAIL for item in report.results)
    assert all(
        item.message == "check blocked: internet access unavailable" for item in report.results
    )
    assert all(
        item.remediation == "check connection, DNS and proxy settings, then retry"
        for item in report.results
    )
    assert all(
        item.details == {"verified": False, "blocked_by": "sys.network"} for item in report.results
    )
    assert report.exit_code == 2


def test_missing_mount_information_cannot_report_healthy_capacity(monkeypatch):
    monkeypatch.setattr(m, "mounted_filesystems", lambda: [])
    checks = m.MaintenanceChecks()
    result = checked(checks, "sys.mounts", checks.mounts)
    assert result.severity == Severity.WARN
    assert result.details["verified"] is False


def test_expected_inactive_timer_can_be_enabled_before_its_first_run(monkeypatch):
    monkeypatch.setattr(
        m,
        "properties",
        lambda unit, scope="system", timer=False: (
            {"ActiveState": "inactive", "Triggers": "systemd-tmpfiles-clean.service"}
            if timer
            else {**healthy_service(), "ExecMainExitTimestamp": ""}
        ),
    )
    result = m.MaintenanceChecks().timers()
    assert result.severity == Severity.WARN
    assert result.details["timers"] == [{"unit": "systemd-tmpfiles-clean.timer", "scope": "system"}]


def test_smart_ignores_virtual_and_zram_devices(monkeypatch):
    monkeypatch.setattr(m.shutil, "which", lambda name: "/usr/bin/smartctl")
    monkeypatch.setattr(
        m,
        "read_json",
        lambda *args: {
            "blockdevices": [
                {"path": "/dev/zram0", "type": "disk"},
                {"path": "/dev/loop0", "type": "disk"},
                {"path": "/dev/ram0", "type": "disk"},
                {"path": "/dev/nvme0n1", "type": "disk"},
            ]
        },
    )
    checked_devices = []

    def capture(cmd, *args):
        checked_devices.append(cmd[-1])
        return response(json.dumps({"smart_status": {"passed": True}}), 0)

    monkeypatch.setattr(m, "capture", capture)
    result = m.MaintenanceChecks().smart()
    assert result.severity == Severity.PASS
    assert checked_devices == ["/dev/nvme0n1"]


def test_mounts_esp_threshold(monkeypatch):
    monkeypatch.setattr(
        m,
        "mounted_filesystems",
        lambda: [
            {"target": "/", "options": "rw"},
            {"target": "/boot/efi", "options": "rw"},
        ],
    )

    def statvfs(target):
        if target == "/":
            return SimpleNamespace(
                f_bavail=10 * 1024**3,
                f_frsize=1,
                f_blocks=100 * 1024**3,
                f_files=1000,
                f_favail=500,
            )
        return SimpleNamespace(
            f_bavail=33 * 1024**2,
            f_frsize=1,
            f_blocks=96 * 1024**2,
            f_files=1000,
            f_favail=500,
        )

    monkeypatch.setattr(m.os, "statvfs", statvfs)
    result = m.MaintenanceChecks().mounts()
    assert result.severity == Severity.PASS


def test_mounts_esp_fails_when_critically_low(monkeypatch):
    monkeypatch.setattr(
        m,
        "mounted_filesystems",
        lambda: [
            {"target": "/", "options": "rw"},
            {"target": "/boot/efi", "options": "rw"},
        ],
    )

    def statvfs(target):
        if target == "/":
            return SimpleNamespace(
                f_bavail=10 * 1024**3,
                f_frsize=1,
                f_blocks=100 * 1024**3,
                f_files=1000,
                f_favail=500,
            )
        return SimpleNamespace(
            f_bavail=2 * 1024**2,
            f_frsize=1,
            f_blocks=96 * 1024**2,
            f_files=1000,
            f_favail=500,
        )

    monkeypatch.setattr(m.os, "statvfs", statvfs)
    result = m.MaintenanceChecks().mounts()
    assert result.severity == Severity.FAIL
    assert result.details["blocks_upgrade"] is True
    assert any(
        "/boot/efi: critically low available space" in item for item in result.details["items"]
    )


def test_uninstalled_tools_not_registered(monkeypatch, tmp_path):
    ctx = ScanContext("system", tmp_path, tmp_path, "/bin", "/bin/bash")
    installed = {
        "pacman": "/usr/bin/pacman",
        "lsblk": "/usr/bin/lsblk",
        "findmnt": "/usr/bin/findmnt",
    }
    monkeypatch.setattr(m.shutil, "which", lambda name: installed.get(name))
    checks = m.MaintenanceChecks()
    registered_ids = {cid for cid, _, _ in checks.registrations(ctx)}

    assert "sys.security" not in registered_ids
    assert "sys.rebuild" not in registered_ids
    assert "sys.smart" not in registered_ids
    assert "sys.btrfs" not in registered_ids

    assert "sys.keyring" in registered_ids
    assert "sys.package-db" in registered_ids
    assert "sys.trim" in registered_ids
    assert "sys.mounts" in registered_ids


def test_installed_tools_are_registered(monkeypatch, tmp_path):
    ctx = ScanContext("system", tmp_path, tmp_path, "/bin", "/bin/bash")
    monkeypatch.setattr(m.shutil, "which", lambda name: f"/usr/bin/{name}")
    checks = m.MaintenanceChecks()
    registered_ids = {cid for cid, _, _ in checks.registrations(ctx)}

    assert "sys.security" in registered_ids
    assert "sys.rebuild" in registered_ids
    assert "sys.smart" in registered_ids
    assert "sys.btrfs" in registered_ids


def test_maintenance_state_sysup_timestamp_roundtrip_and_preserves_news(tmp_path):
    state = readers.MaintenanceState(tmp_path / "maintenance.json")
    assert state.read_last_sysup() is None

    state.acknowledge_news(["https://archlinux.org/news/test/"])
    assert state.read_last_sysup() is None

    state.record_sysup(1700000123.5)
    assert state.read_last_sysup() == 1700000123.5
    assert state.read()["news"] == ["https://archlinux.org/news/test/"]

    state.acknowledge_news(["https://archlinux.org/news/second/"])
    assert state.read_last_sysup() == 1700000123.5
    assert state.read()["news"] == [
        "https://archlinux.org/news/test/",
        "https://archlinux.org/news/second/",
    ]


@pytest.mark.parametrize(
    "payload",
    [
        "{broken",
        "[]",
        '{"news": {}}',
        '{"last_sysup_at": "invalid"}',
        '{"last_sysup_at": -5}',
        '{"last_sysup_at": true}',
        '{"last_sysup_at": null}',
    ],
)
def test_maintenance_state_read_last_sysup_handles_invalid_data(tmp_path, payload):
    state = readers.MaintenanceState(tmp_path / "maintenance.json")
    state.path.write_text(payload, encoding="utf-8")
    assert state.read_last_sysup() is None


def test_maintenance_state_record_sysup_resets_corrupt_json(tmp_path):
    state = readers.MaintenanceState(tmp_path / "maintenance.json")
    state.path.write_text("{broken", encoding="utf-8")
    state.record_sysup(1700000500.0)
    assert state.read_last_sysup() == 1700000500.0


def test_mounts_uses_binary_iec_units(monkeypatch):
    monkeypatch.setattr(
        m,
        "mounted_filesystems",
        lambda: [
            {"target": "/", "options": "rw"},
            {"target": "/boot/efi", "options": "rw"},
        ],
    )

    def statvfs(target):
        if target == "/":
            return SimpleNamespace(
                f_bavail=512 * 1024,
                f_frsize=1,
                f_blocks=10 * 1024**3,
                f_files=1000,
                f_favail=500,
            )
        return SimpleNamespace(
            f_bavail=2 * 1024**2,
            f_frsize=1,
            f_blocks=96 * 1024**2,
            f_files=1000,
            f_favail=500,
        )

    monkeypatch.setattr(m.os, "statvfs", statvfs)
    result = m.MaintenanceChecks().mounts()
    assert result.severity == Severity.FAIL
    items = result.details["items"]
    assert "/: critically low available space (512.0 KiB free, minimum 500.0 MiB)" in items
    assert "/boot/efi: critically low available space (2.0 MiB free, minimum 9.6 MiB)" in items


NOT_BOOTED = (
    "System has not been booted with systemd as init system (PID 1). Can't operate.\n"
    "Failed to connect to system scope bus via local transport: Host is down"
)


def test_systemd_running_follows_sd_booted(monkeypatch, tmp_path):
    seen = []
    monkeypatch.setattr(readers.os.path, "isdir", lambda path: seen.append(path) or True)
    assert readers.systemd_running() is True
    assert seen == ["/run/systemd/system"]


def test_timers_without_systemd_are_skipped_not_findings(monkeypatch):
    monkeypatch.setattr(m, "systemd_running", lambda: False)
    result = m.MaintenanceChecks().timers()
    assert result.severity == Severity.SKIP
    assert result.message == "systemd is not running"
    assert result.details["verified"] is False
    assert result.details["timers"] == []


def test_trim_without_systemd_is_skipped_with_one_line(trim_environment, monkeypatch):
    monkeypatch.setattr(m, "systemd_running", lambda: False)
    result = m.MaintenanceChecks().trim()
    assert result.severity == Severity.SKIP
    assert result.message == "systemd is not running"
    assert not trim_environment.can_fix(result)


def test_failed_systemctl_is_an_unverified_timer_not_a_finding(monkeypatch):
    from dotdoctor.application.auto_fix import InteractiveAutoFixer

    def props(unit, scope="system", timer=False):
        raise readers.SystemdUnavailable(NOT_BOOTED)

    monkeypatch.setattr(m, "properties", props)
    result = m.MaintenanceChecks().timers()
    assert result.severity == Severity.WARN
    assert result.details["verified"] is False
    assert result.message == "expected timers not verified (systemctl failed)"
    assert result.remediation == "systemctl list-timers --all"
    assert all("\n" not in item for item in result.details["items"])
    assert not InteractiveAutoFixer(Console()).can_fix(result)


def test_missing_expected_timer_stays_a_finding_beside_unreadable_one(monkeypatch):
    def props(unit, scope="system", timer=False):
        if unit == "systemd-tmpfiles-clean.timer":
            raise ValueError(f"{unit} is not loaded")
        raise readers.SystemdUnavailable(NOT_BOOTED)

    monkeypatch.setattr(m.shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(m, "properties", props)
    result = m.MaintenanceChecks().timers()
    assert result.severity == Severity.WARN
    assert result.message == "1 scheduled maintenance finding"
    assert result.details["items"] == [
        "systemd-tmpfiles-clean.timer: systemd-tmpfiles-clean.timer is not loaded"
    ]
    assert result.details["unverified_jobs"] == [
        "archlinux-keyring-wkd-sync.timer: System has not been booted with systemd "
        "as init system (PID 1). Can't operate."
    ]


def test_trim_reader_error_shows_one_line(trim_environment, monkeypatch):
    def props(name, **kwargs):
        raise readers.SystemdUnavailable(NOT_BOOTED)

    monkeypatch.setattr(m, "properties", props)
    result = m.MaintenanceChecks().trim()
    assert result.severity == Severity.SKIP
    assert "\n" not in result.message
    assert result.message.startswith("TRIM schedule could not be verified: System has not")


def test_systemctl_failure_reports_itself_as_systemd_unavailable(monkeypatch):
    monkeypatch.setattr(readers, "capture", lambda cmd: response(returncode=1, stderr=NOT_BOOTED))
    with pytest.raises(readers.SystemdUnavailable):
        readers.properties("fstrim.timer", timer=True)


@pytest.mark.parametrize(
    ("euid", "sudo_user", "expected"),
    [
        (1000, None, ["systemctl", "--user"]),
        (1000, "admin", ["systemctl", "--user"]),
        (0, "admin", ["systemctl", "--user", "--machine=admin@.host"]),
        (0, None, None),
        (0, "", None),
        (0, "root", None),
    ],
)
def test_user_manager_command_reaches_the_invoking_user(monkeypatch, euid, sudo_user, expected):
    monkeypatch.setattr(readers.os, "geteuid", lambda: euid)
    if sudo_user is None:
        monkeypatch.delenv("SUDO_USER", raising=False)
    else:
        monkeypatch.setenv("SUDO_USER", sudo_user)
    assert readers.user_manager_command() == expected


def _one_btrfs(monkeypatch, capture):
    monkeypatch.setattr(m.shutil, "which", lambda name: "/bin/btrfs")
    monkeypatch.setattr(
        m,
        "mounted_filesystems",
        lambda: [{"target": "/", "fstype": "btrfs", "uuid": "u", "source": "/dev/vda2[/@]"}],
    )
    monkeypatch.setattr(m, "capture", capture)


def test_btrfs_without_privileges_is_unverified_not_a_finding(monkeypatch):
    from dotdoctor.application.auto_fix import InteractiveAutoFixer

    monkeypatch.setattr(m.os, "geteuid", lambda: 1000)
    # What `sudo -n` prints when no credentials are cached.
    _one_btrfs(
        monkeypatch, lambda cmd, *a: response(returncode=1, stderr="sudo: a password is required")
    )
    result = m.MaintenanceChecks().btrfs()
    assert result.severity == Severity.WARN
    assert result.details["verified"] is False
    assert result.message == "Btrfs errors and scrubs not verified (root privileges required)"
    assert result.remediation == "sudo btrfs device stats /; sudo btrfs scrub status /"
    assert result.details["items"] == ["/: device statistics unavailable"]
    assert not InteractiveAutoFixer(Console()).can_fix(result)


def test_btrfs_never_scrubbed_names_a_runnable_command(monkeypatch):
    # Real btrfs-progs 6.x output on a fresh filesystem, as root.
    stats = "".join(
        f"[/dev/vda2].{name} 0\n"
        for name in (
            "write_io_errs",
            "read_io_errs",
            "flush_io_errs",
            "corruption_errs",
            "generation_errs",
        )
    )
    scrub = "UUID:             u\n\tno stats available\n"

    def capture(cmd, *args):
        return response(stats if "stats" in cmd else scrub)

    monkeypatch.setattr(m.os, "geteuid", lambda: 0)
    _one_btrfs(monkeypatch, capture)
    result = m.MaintenanceChecks().btrfs()
    assert result.severity == Severity.WARN
    assert result.details["items"] == ["/: no completed scrub recorded"]
    assert result.details["scrub_targets"] == ["/"]
    assert result.remediation == "sudo btrfs scrub start /"


# archlinux.org answers 429 Too Many Requests to repeated feed requests: six audits
# in a row got the feed three times, then "Arch news could not be retrieved".
FEED = [{"title": "Notice", "url": "https://archlinux.org/news/notice/"}]


def _fetcher(*results):
    calls = []

    def fetch():
        calls.append(1)
        result = results[min(len(calls), len(results)) - 1]
        if isinstance(result, Exception):
            raise result
        return result

    return fetch, calls


def _clock(monkeypatch, start=1_000_000.0):
    now = [start]
    monkeypatch.setattr(readers.time, "time", lambda: now[0])
    return now


def test_news_feed_is_reused_for_half_an_hour(monkeypatch):
    now = _clock(monkeypatch)
    fetch, calls = _fetcher(FEED)
    assert readers.cached_news(fetch) == (FEED, None)
    now[0] += 29 * 60
    assert readers.cached_news(fetch) == (FEED, 1_000_000.0)
    assert len(calls) == 1
    now[0] += 2 * 60
    assert readers.cached_news(fetch) == (FEED, None)
    assert len(calls) == 2


def test_a_failed_fetch_falls_back_to_a_copy_from_the_last_day(monkeypatch):
    now = _clock(monkeypatch)
    fetch, _ = _fetcher(FEED, readers.NewsRateLimited("rate limited"))
    readers.cached_news(fetch)
    now[0] += 23 * 3600
    assert readers.cached_news(fetch) == (FEED, 1_000_000.0)
    now[0] += 2 * 3600
    with pytest.raises(readers.NewsRateLimited):
        readers.cached_news(fetch)  # older than a day: too old to stand in


def test_without_a_copy_a_failed_fetch_still_fails(monkeypatch):
    _clock(monkeypatch)
    fetch, _ = _fetcher(OSError("network unreachable"))
    with pytest.raises(OSError):
        readers.cached_news(fetch)


def test_a_429_from_the_feed_is_reported_as_rate_limiting(monkeypatch):
    import urllib.error

    def refuse(request, timeout):
        raise urllib.error.HTTPError(readers.NEWS_URL, 429, "Too Many Requests", {}, None)

    monkeypatch.setattr(readers.urllib.request, "urlopen", refuse)
    with pytest.raises(readers.NewsRateLimited):
        readers.fetch_news()


def test_the_news_worker_passes_rate_limiting_to_the_audit(monkeypatch):
    monkeypatch.setattr(readers, "current_session", lambda: object())
    monkeypatch.setattr(
        readers, "capture", lambda *a, **k: SimpleNamespace(returncode=3, stdout="[]")
    )
    with pytest.raises(readers.NewsRateLimited):
        readers.fetch_news()


def test_rate_limited_news_says_so(monkeypatch):
    def refuse():
        raise readers.NewsRateLimited("rate limited")

    monkeypatch.setattr(m, "fetch_news", refuse)
    result = m.MaintenanceChecks().news()
    assert result.severity == Severity.SKIP
    assert result.message == "Arch news server is rate-limiting requests"
    assert result.details["verified"] is False


def test_news_from_the_saved_copy_says_when_it_was_fetched(monkeypatch):
    now = _clock(monkeypatch)
    monkeypatch.setattr(m, "fetch_news", lambda: FEED)
    m.MaintenanceChecks().news()
    now[0] += 60
    result = m.MaintenanceChecks().news()
    assert result.details["feed_fetched_at"] == datetime.fromtimestamp(1_000_000.0, UTC).isoformat()


@pytest.mark.parametrize("journal", [False, True])
@pytest.mark.parametrize(
    "age,next_days,custom,expected",
    [
        (15.7, 3.1, False, Severity.PASS),
        (15.7, 3.1, True, Severity.WARN),
        (15.7, -1, False, Severity.WARN),
        (21, 3, False, Severity.WARN),
        (23, 1, False, Severity.WARN),
    ],
)
def test_keyring_timer_scheduled_grace(monkeypatch, journal, age, next_days, custom, expected):
    from dotdoctor.application.auto_fix import InteractiveAutoFixer

    unit = "archlinux-keyring-wkd-sync.timer"
    cfg = DotDoctorConfig()
    if custom:
        cfg.maintenance.timers = [TimerConfig(unit=unit, max_age_days=15)]

    def props(name, scope="system", timer=False):
        if timer:
            return {
                "ActiveState": "active",
                "Triggers": name.replace(".timer", ".service"),
                "NextElapseUSecRealtime": f"@{NOW + next_days * 86400}",
            }
        if name.startswith("archlinux-"):
            return {
                **healthy_service(),
                "ExecMainExitTimestamp": "" if journal else f"@{NOW - age * 86400}",
            }
        return healthy_service()

    monkeypatch.setattr(m.shutil, "which", lambda name: "/bin/pacman")
    monkeypatch.setattr(m, "properties", props)
    monkeypatch.setattr(m, "service_completion_timestamp", lambda *args: NOW - age * 86400)
    result = m.MaintenanceChecks(cfg).timers()
    assert result.severity == expected
    fixer = InteractiveAutoFixer(Console(), cfg)
    assert fixer.can_fix(result) == (expected == Severity.WARN)
    if expected == Severity.WARN:
        assert result.remediation == "dotdoctor --fix"
        assert fixer._planned_commands(result)[0][0] == [
            "sudo",
            "systemctl",
            "start",
            "archlinux-keyring-wkd-sync.service",
        ]


def test_static_timer_is_started_without_enable(monkeypatch):
    from dotdoctor.application.auto_fix import InteractiveAutoFixer

    def props(unit, scope="system", timer=False):
        if timer:
            return {
                "ActiveState": "inactive",
                "UnitFileState": "static",
                "Triggers": "systemd-tmpfiles-clean.service",
            }
        return healthy_service()

    monkeypatch.setattr(m, "properties", props)
    result = m.MaintenanceChecks().timers()
    assert InteractiveAutoFixer(Console())._planned_commands(result)[0][0] == [
        "sudo",
        "systemctl",
        "start",
        "systemd-tmpfiles-clean.timer",
    ]
