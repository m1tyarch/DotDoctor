"""Keep legacy command-mocking suites independent of host network and new checks.

Maintenance integration is exercised separately in test_maintenance and
test_maintenance_flows, with explicit command readers and pre/post-flight fixtures.
"""

import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from dotdoctor.application.maintenance import MaintenanceChecks
from dotdoctor.application.system_update import SystemDryRunService, SystemUpgradeService
from dotdoctor.infrastructure.audit_processes import AuditSession

_REAL_RUN = subprocess.run


@pytest.fixture(autouse=True)
def isolate_legacy_system_tests(
    request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    runtime = tmp_path / "runtime"
    runtime.mkdir(mode=0o700)
    monkeypatch.setenv("XDG_RUNTIME_DIR", str(runtime))
    # Checks read systemd as running unless a test says otherwise, whatever the host runs.
    import dotdoctor.application.maintenance as maintenance_checks
    import dotdoctor.application.system_update as facade

    monkeypatch.setattr(maintenance_checks, "systemd_running", lambda: True)
    monkeypatch.setattr(facade, "systemd_running", lambda: True)
    # Every test runs as on an Arch-based system; test_unsupported_system says otherwise.
    import dotdoctor.cli.app as cli_app

    if request.node.path.name != "test_unsupported_system.py":
        monkeypatch.setattr(cli_app, "pacman_installed", lambda: True)
    # Tests answer questions through typer.confirm. A [y/N/?] question (cli.prompt.ask)
    # reads through typer.prompt, so route its answer to the same typer.confirm, as
    # patched by the test at the time of asking. Tests of `?` patch typer.prompt.
    import typer

    original_prompt = typer.prompt

    def answer_through_confirm(text: str, **kwargs: object) -> object:
        for suffix in (" [y/N/?]", " [y/N]"):
            if text.endswith(suffix):
                return "y" if typer.confirm(text[: -len(suffix)], default=False) else "n"
        return original_prompt(text, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(typer, "prompt", answer_through_confirm)
    if request.path.name not in {"test_system_update.py", "test_cli.py"}:
        return
    monkeypatch.setattr(MaintenanceChecks, "registrations", lambda self, context: [])

    def mocked_capture(self, command, timeout, input_str=None, env=None):
        assert subprocess.run is not _REAL_RUN, "Legacy command tests must mock subprocess.run"
        return subprocess.run(
            command, capture_output=True, text=True, check=False, timeout=timeout, input=input_str
        )

    monkeypatch.setattr(AuditSession, "capture", mocked_capture)

    def offline_independent(original: Callable[..., None]) -> Callable[..., None]:
        def initialize(self: Any, *args: Any, **kwargs: Any) -> None:
            if not args:
                kwargs.setdefault("is_online_fn", lambda: True)
            original(self, *args, **kwargs)

        return initialize

    for cls in (SystemDryRunService, SystemUpgradeService):
        monkeypatch.setattr(cls, "__init__", offline_independent(cls.__init__))
