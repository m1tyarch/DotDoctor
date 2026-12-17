"""DotDoctor on a system without pacman: one clear line, not a page of warnings."""

import pytest
from typer.testing import CliRunner

from dotdoctor.cli import app as cli_app

UNSUPPORTED = "DotDoctor supports Arch Linux and Arch-based systems; pacman was not found."


@pytest.fixture
def no_pacman(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    started: list[str] = []
    monkeypatch.setattr(cli_app, "pacman_installed", lambda: False)
    for name in ("_system_dry_run_impl", "_system_upgrade_impl", "_system_fix_impl"):
        monkeypatch.setattr(cli_app, name, lambda *a, _name=name, **k: started.append(_name))
    return started


@pytest.mark.parametrize("args", [[], ["--sysup"], ["--fix"], ["--json"], ["--only", "updates"]])
def test_every_mode_stops_with_one_line_on_a_system_without_pacman(no_pacman, args):
    result = CliRunner().invoke(cli_app.app, args)
    assert result.exit_code == 3
    assert result.output.strip() == UNSUPPORTED
    assert no_pacman == []


def test_version_and_help_still_work_without_pacman(no_pacman):
    runner = CliRunner()
    assert runner.invoke(cli_app.app, ["version"]).exit_code == 0
    assert runner.invoke(cli_app.app, ["--version"]).exit_code == 0
    assert runner.invoke(cli_app.app, ["--help"]).exit_code == 0


def test_pacman_installed_looks_on_path(monkeypatch):
    monkeypatch.setattr(
        cli_app.shutil, "which", lambda name: "/usr/bin/pacman" if name == "pacman" else None
    )
    assert cli_app.pacman_installed() is True
    monkeypatch.setattr(cli_app.shutil, "which", lambda name: None)
    assert cli_app.pacman_installed() is False
