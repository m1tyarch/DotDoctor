"""How sys.packages invokes checkupdates."""

import fcntl
import os
import stat
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from dotdoctor.application.check_mixins import updates
from dotdoctor.application.system_update import SystemDryRunService
from dotdoctor.domain.context import ScanContext
from dotdoctor.domain.models import Severity
from dotdoctor.infrastructure.audit_processes import AuditCancelled, AuditSession


def _context(tmp_path: Path) -> ScanContext:
    return ScanContext(
        profile="system",
        cwd=tmp_path,
        home=tmp_path,
        path_value="/usr/bin",
        shell="/bin/bash",
    )


@pytest.fixture
def checkupdates_calls(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    calls: list[dict[str, Any]] = []

    def fake_run(command: list[str], **kwargs: Any) -> SimpleNamespace:
        calls.append({"command": command, **kwargs})
        return SimpleNamespace(returncode=2, stdout="", stderr="")

    monkeypatch.setattr(
        "dotdoctor.application.system_update.shutil.which", lambda name: f"/usr/bin/{name}"
    )
    monkeypatch.setattr("dotdoctor.application.system_update.subprocess.run", fake_run)
    return calls


def test_checkupdates_runs_once_with_c_locale_and_bounded_timeout(
    checkupdates_calls: list[dict[str, Any]], tmp_path: Path
) -> None:
    result = SystemDryRunService()._check_arch_packages(_context(tmp_path))

    assert result.severity is Severity.PASS
    assert len(checkupdates_calls) == 1
    call = checkupdates_calls[0]
    assert call["command"] == ["checkupdates"]
    assert call["timeout"] <= 60
    assert call["env"]["LC_ALL"] == "C"


def _hold_lock(runtime: Path) -> int:
    base = runtime / "dotdoctor"
    base.mkdir(mode=0o700, exist_ok=True)
    fd = os.open(base / "checkup-db.lock", os.O_RDWR | os.O_CREAT, 0o600)
    fcntl.flock(fd, fcntl.LOCK_EX)
    return fd


def test_checkupdates_syncs_a_private_database_in_the_runtime_dir(
    checkupdates_calls: list[dict[str, Any]], tmp_path: Path
) -> None:
    SystemDryRunService()._check_arch_packages(_context(tmp_path))

    base = Path(os.environ["XDG_RUNTIME_DIR"]) / "dotdoctor"
    assert checkupdates_calls[0]["env"]["CHECKUPDATES_DB"] == str(base / "checkup-db")
    assert stat.S_IMODE(base.stat().st_mode) == 0o700


def test_concurrent_audit_waits_for_the_database_instead_of_failing(
    checkupdates_calls: list[dict[str, Any]], tmp_path: Path
) -> None:
    fd = _hold_lock(Path(os.environ["XDG_RUNTIME_DIR"]))
    results: list[Any] = []
    worker = threading.Thread(
        target=lambda: results.append(
            SystemDryRunService()._check_arch_packages(_context(tmp_path))
        )
    )
    worker.start()
    time.sleep(0.3)
    assert checkupdates_calls == []
    os.close(fd)
    worker.join(timeout=5)

    assert len(checkupdates_calls) == 1
    assert results[0].severity is Severity.PASS


def test_database_held_past_the_budget_reports_a_timeout(
    checkupdates_calls: list[dict[str, Any]], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(updates, "_CHECKUPDATES_TIMEOUT", 0.2)
    fd = _hold_lock(Path(os.environ["XDG_RUNTIME_DIR"]))
    try:
        result = SystemDryRunService()._check_arch_packages(_context(tmp_path))
    finally:
        os.close(fd)

    assert checkupdates_calls == []
    assert result.severity is Severity.WARN
    assert result.message == "package check timed out"
    assert result.details["verified"] is False


def test_waiting_for_the_database_stops_when_the_audit_is_cancelled(
    checkupdates_calls: list[dict[str, Any]], tmp_path: Path
) -> None:
    fd = _hold_lock(Path(os.environ["XDG_RUNTIME_DIR"]))
    session = AuditSession()
    worker_error: list[BaseException] = []

    def audit() -> None:
        with session.bind():
            try:
                SystemDryRunService()._check_arch_packages(_context(tmp_path))
            except BaseException as exc:
                worker_error.append(exc)

    worker = threading.Thread(target=audit)
    worker.start()
    time.sleep(0.3)
    session.cancel()
    worker.join(timeout=5)
    os.close(fd)

    assert not worker.is_alive()
    assert len(worker_error) == 1 and isinstance(worker_error[0], AuditCancelled)

    assert checkupdates_calls == []


def test_stale_lock_from_a_killed_sync_is_removed_before_running(
    checkupdates_calls: list[dict[str, Any]], tmp_path: Path
) -> None:
    base = Path(os.environ["XDG_RUNTIME_DIR"]) / "dotdoctor"
    base.mkdir(mode=0o700)
    database = base / "checkup-db"
    database.mkdir()
    (database / "db.lck").touch()

    SystemDryRunService()._check_arch_packages(_context(tmp_path))

    assert not (database / "db.lck").exists()
    assert len(checkupdates_calls) == 1


@pytest.mark.parametrize(
    "runtime_state", ["unset", "relative", "shared", "missing", "shared-subdir"]
)
def test_without_a_private_runtime_dir_checkupdates_keeps_its_default_database(
    checkupdates_calls: list[dict[str, Any]],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    runtime_state: str,
) -> None:
    if runtime_state == "unset":
        monkeypatch.delenv("XDG_RUNTIME_DIR")
    elif runtime_state == "relative":
        monkeypatch.setenv("XDG_RUNTIME_DIR", "run/user")
    elif runtime_state == "shared":
        shared = tmp_path / "shared"
        shared.mkdir()
        shared.chmod(0o777)
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(shared))
    elif runtime_state == "missing":
        monkeypatch.setenv("XDG_RUNTIME_DIR", str(tmp_path / "absent"))
    else:
        subdir = Path(os.environ["XDG_RUNTIME_DIR"]) / "dotdoctor"
        subdir.mkdir()
        subdir.chmod(0o755)

    result = SystemDryRunService()._check_arch_packages(_context(tmp_path))

    assert result.severity is Severity.PASS
    assert len(checkupdates_calls) == 1
    assert "CHECKUPDATES_DB" not in checkupdates_calls[0]["env"]


def _private_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    runtime = tmp_path / "run"
    runtime.mkdir(mode=0o700, exist_ok=True)
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(runtime))
    database = runtime / "dotdoctor" / "checkup-db"
    (database / "sync").mkdir(parents=True)
    os.chmod(runtime / "dotdoctor", 0o700)
    return database


def _pacman(monkeypatch, stdout="", returncode=0):
    from dotdoctor.infrastructure import checkupdates_db

    calls = []

    def capture(command, timeout, input_str=None, env=None):
        calls.append((command, env))
        return SimpleNamespace(returncode=returncode, stdout=stdout, stderr="")

    monkeypatch.setattr(checkupdates_db, "capture", capture)
    return calls


def test_download_size_sums_what_pacman_would_fetch(tmp_path, monkeypatch):
    from dotdoctor.infrastructure.checkupdates_db import pending_download_bytes

    database = _private_db(tmp_path, monkeypatch)
    # Real `pacman -Sup --print-format %s` output: cached packages report 0.
    calls = _pacman(monkeypatch, "411435\n0\n0\n")
    assert pending_download_bytes() == 411435
    ((command, env),) = calls
    assert command == [
        "pacman",
        "-Sup",
        "--dbpath",
        str(database),
        "--logfile",
        "/dev/null",
        "--print-format",
        "%s",
    ]
    assert env is not None and env["LC_ALL"] == "C"


@pytest.mark.parametrize(
    ("stdout", "returncode"),
    [("", 1), ("error: failed to init transaction\n", 1), ("12\nnot a size\n", 0)],
)
def test_download_size_is_unknown_when_pacman_cannot_say(tmp_path, monkeypatch, stdout, returncode):
    from dotdoctor.infrastructure.checkupdates_db import pending_download_bytes

    _private_db(tmp_path, monkeypatch)
    _pacman(monkeypatch, stdout, returncode)
    assert pending_download_bytes() is None


def test_download_size_needs_the_synced_private_database(tmp_path, monkeypatch):
    from dotdoctor.infrastructure.checkupdates_db import pending_download_bytes

    monkeypatch.setenv("XDG_RUNTIME_DIR", "relative")
    calls = _pacman(monkeypatch, "5\n")
    assert pending_download_bytes() is None
    assert calls == []
