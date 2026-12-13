"""Network checks against the connectivity probe: results, offline handling and timing."""

import os
import sys
import time
from collections.abc import Callable
from pathlib import Path

import pytest

from dotdoctor.application import system_update as s
from dotdoctor.domain.context import ScanContext
from dotdoctor.domain.models import CheckResult, Severity
from dotdoctor.infrastructure.audit_processes import capture

PROBE_SECONDS = 0.4


def _context(tmp_path: Path) -> ScanContext:
    return ScanContext(
        profile="system", cwd=tmp_path, home=tmp_path, path_value="/usr/bin", shell="/bin/sh"
    )


def _probe(online: bool) -> Callable[[], bool]:
    def probe() -> bool:
        time.sleep(PROBE_SECONDS)
        return online

    return probe


def _sleeping_check(seconds: float, check_id: str) -> Callable[..., CheckResult]:
    """A check whose network command is a harmless helper process."""

    def check(*args: object) -> CheckResult:
        capture([sys.executable, "-c", f"import time; time.sleep({seconds})"], 60)
        return CheckResult(check_id=check_id, severity=Severity.OUTD, message="1 update available")

    return check


@pytest.fixture
def service_with(monkeypatch: pytest.MonkeyPatch) -> Callable[..., s.SystemDryRunService]:
    monkeypatch.setattr(
        s.shutil,
        "which",
        lambda name: f"/usr/bin/{name}" if name in {"pacman", "checkupdates"} else None,
    )

    def build(online: bool, packages_seconds: float) -> s.SystemDryRunService:
        service = s.SystemDryRunService(is_online_fn=_probe(online))
        monkeypatch.setattr(
            service,
            "_check_arch_packages",
            _sleeping_check(packages_seconds, "sys.packages"),
        )
        return service

    return build


def test_online_network_check_reports_its_result(service_with, tmp_path) -> None:
    report = service_with(online=True, packages_seconds=0.1).run(
        _context(tmp_path), include_checks={"sys.packages"}
    )

    assert [(r.check_id, r.severity) for r in report.results] == [("sys.packages", Severity.OUTD)]


def test_offline_drops_network_results_and_reports_the_network(service_with, tmp_path) -> None:
    report = service_with(online=False, packages_seconds=0.0).run(
        _context(tmp_path), include_checks={"sys.packages"}
    )

    assert [(r.check_id, r.severity) for r in report.results] == [("sys.network", Severity.FAIL)]


def test_offline_hanging_network_command_does_not_hold_the_audit(service_with, tmp_path) -> None:
    started = time.monotonic()
    report = service_with(online=False, packages_seconds=30).run(
        _context(tmp_path), include_checks={"sys.packages"}
    )

    assert time.monotonic() - started < PROBE_SECONDS + 1.5
    assert [r.check_id for r in report.results] == ["sys.network"]


@pytest.mark.parametrize(
    ("online", "news_seconds", "expected"),
    [
        (True, 0.1, [("sys.news", Severity.OUTD, "1 update available")]),
        (
            False,
            30,
            [
                ("sys.network", Severity.FAIL, "internet access unavailable (HTTPS checks failed)"),
                ("sys.news", Severity.FAIL, "check blocked: internet access unavailable"),
            ],
        ),
    ],
)
def test_news_reports_a_blocked_check_offline_without_waiting_for_it(
    monkeypatch, service_with, tmp_path, online, news_seconds, expected
) -> None:
    monkeypatch.setattr(s.MaintenanceChecks, "news", _sleeping_check(news_seconds, "sys.news"))
    started = time.monotonic()
    report = service_with(online=online, packages_seconds=0).run(
        _context(tmp_path), include_checks={"sys.news"}
    )

    assert time.monotonic() - started < PROBE_SECONDS + 1.5
    assert [(r.check_id, r.severity, r.message) for r in report.results] == expected


def test_network_check_runs_alongside_the_probe(service_with, tmp_path) -> None:
    started = time.monotonic()
    report = service_with(online=True, packages_seconds=PROBE_SECONDS).run(
        _context(tmp_path), include_checks={"sys.packages"}
    )

    # Waiting for the probe first would take at least two PROBE_SECONDS.
    assert time.monotonic() - started < PROBE_SECONDS * 1.6
    assert [r.check_id for r in report.results] == ["sys.packages"]


def test_going_offline_stops_only_network_checks(monkeypatch, service_with, tmp_path) -> None:
    monkeypatch.setattr(
        s.shutil,
        "which",
        lambda name: f"/usr/bin/{name}" if name in {"pacman", "journalctl"} else None,
    )
    service = service_with(online=False, packages_seconds=30)

    def journal(*args: object) -> CheckResult:
        capture([sys.executable, "-c", "import time; time.sleep(0.8)"], 60)
        return CheckResult(check_id="sys.journal", severity=Severity.PASS, message="ok")

    monkeypatch.setattr(service, "_check_journal", journal)
    report = service.run(_context(tmp_path), include_checks={"sys.packages", "sys.journal"})

    assert [(r.check_id, r.severity) for r in report.results] == [
        ("sys.network", Severity.FAIL),
        ("sys.journal", Severity.PASS),
    ]


def test_stopped_network_command_does_not_outlive_the_audit(
    monkeypatch, service_with, tmp_path
) -> None:
    pid_file = tmp_path / "network-command.pid"
    service = service_with(online=False, packages_seconds=0)

    def hanging(*args: object) -> CheckResult:
        script = (
            f"import os, time; open({str(pid_file)!r}, 'w').write(str(os.getpid())); time.sleep(30)"
        )
        capture([sys.executable, "-c", script], 60)
        raise AssertionError("the command must be stopped")

    monkeypatch.setattr(service, "_check_arch_packages", hanging)
    service.run(_context(tmp_path), include_checks={"sys.packages"})

    pid = int(pid_file.read_text())
    with pytest.raises(ProcessLookupError):
        os.kill(pid, 0)


@pytest.mark.parametrize(
    ("online", "expected"),
    [
        (True, [("sys.packages", Severity.WARN)]),
        (False, [("sys.network", Severity.FAIL)]),
    ],
)
def test_network_check_error_counts_only_when_online(
    monkeypatch, service_with, tmp_path, online, expected
) -> None:
    service = service_with(online=online, packages_seconds=0)

    def broken(*args: object) -> CheckResult:
        raise RuntimeError("mirror list unreadable")

    monkeypatch.setattr(service, "_check_arch_packages", broken)
    report = service.run(_context(tmp_path), include_checks={"sys.packages"})

    assert [(r.check_id, r.severity) for r in report.results] == expected
