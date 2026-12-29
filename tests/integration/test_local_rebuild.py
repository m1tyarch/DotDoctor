import os
import subprocess
from pathlib import Path

import pytest
from typer.testing import CliRunner

from dotdoctor.application import rebuild
from dotdoctor.application.checks import SystemDryRunService
from dotdoctor.cli.app import app
from dotdoctor.domain.context import ScanContext
from dotdoctor.domain.models import Severity


@pytest.fixture
def recipe(tmp_path, monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    folder = Path(os.environ["XDG_CONFIG_HOME"]) / "dotdoctor/rebuild.d"
    folder.mkdir(parents=True)
    path = folder / "demo.toml"
    (tmp_path / "input").write_text("one")
    path.write_text(f"""directory = "{tmp_path}"
trigger = "files"
files = ["input"]
build = [["cp", "input", "output"]]
artifact = "output"
target = "{tmp_path}/bin/demo"
""")
    return path


def invoke(*args, code=0):
    result = CliRunner().invoke(app, list(args))
    assert result.exit_code == code, (result.output, result.exception)
    return result.output


def test_build_modes_and_read_only_scan(recipe, tmp_path):
    ctx = ScanContext("system", tmp_path, tmp_path, "/bin", "/bin/bash")
    service = SystemDryRunService()
    ids = {rebuild.CHECK_ID}
    assert not service.build_tasks(ctx, disabled_checks=ids, include_checks=ids)
    result = service.run(ctx, include_checks=ids).results[0]
    assert result.severity == Severity.OUTD
    assert not (tmp_path / "output").exists()
    target = tmp_path / "bin/demo"
    assert "DONE" in invoke("--rebuild")
    assert target.read_text() == "one"
    assert rebuild.audit().severity == Severity.PASS
    assert "SKIP" in invoke("--rebuild")
    assert "DONE" in invoke("--rebuild", "demo")
    assert "DONE" in invoke("--rebuild-all")
    (tmp_path / "input").write_text("two")
    assert "DONE" in invoke("--rebuild")
    assert target.read_text() == "two"
    assert (rebuild._state() / "demo/previous").read_text() == "one"
    target.unlink()
    assert "DONE" in invoke("--rebuild")
    assert "Unknown" in invoke("--rebuild", "unknown", code=2)


@pytest.mark.parametrize("previous", [True, False])
def test_rollback(recipe, tmp_path, previous):
    target = tmp_path / "bin/demo"
    if previous:
        target.parent.mkdir()
        target.write_text("old")
    recipe.write_text(recipe.read_text() + 'verify = ["false"]\n')
    assert "FAIL" in invoke("--rebuild", code=2)
    assert target.exists() == previous
    if previous:
        assert target.read_text() == "old"
    assert rebuild.audit().severity == Severity.OUTD


def test_installed_abi(recipe, monkeypatch):
    recipe.write_text(recipe.read_text().replace('"files"', '"hyprland-abi"'))

    def capture(cmd, timeout):
        assert cmd == ["/usr/bin/Hyprland", "--version-json"]
        return subprocess.CompletedProcess(cmd, 0, output)

    monkeypatch.setattr(rebuild, "capture", capture)
    output = '{"abiHash":"first"}'
    invoke("--rebuild")
    assert "SKIP" in invoke("--rebuild")
    output = '{"abiHash":"next"}'
    assert "DONE" in invoke("--rebuild")
    output = "{}"
    assert rebuild.audit().severity == Severity.WARN
    invoke("--rebuild", code=2)


def test_invalid_recipe_does_not_block_other_builds(recipe):
    recipe.with_name("bad.toml").write_text("broken")
    assert rebuild.audit().details["pending"] == ["demo"]
    assert "DONE" in invoke("--rebuild", code=2)


def test_custom_install_and_failed_build(recipe, tmp_path):
    recipe.write_text(
        recipe.read_text().split("artifact")[0] + 'install = ["cp","output","installed"]'
    )
    invoke("--rebuild")
    assert (tmp_path / "installed").read_text() == "one"
    recipe.write_text(recipe.read_text().replace('"cp"', '"false"'))
    invoke("--rebuild", code=2)
    assert rebuild.audit().severity == Severity.OUTD


def test_no_recipes_and_conflicts():
    assert "SKIP" in invoke("--rebuild")
    invoke("--rebuild", "--sysup", code=2)
    invoke("--rebuild", "--rebuild-all", code=2)


def test_root_refused(recipe, monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    assert "regular user" in invoke("--rebuild", code=2)


@pytest.mark.parametrize("args", [[], ["--sysup"]])
def test_local_only_update_without_package_manager(recipe, tmp_path, monkeypatch, args):
    import dotdoctor.cli.app as cli
    from dotdoctor.domain.models import ScanReport

    monkeypatch.setattr(SystemDryRunService, "build_tasks", lambda *a, **kw: [])
    monkeypatch.setattr(
        cli,
        "_run_tasks_with_progress",
        lambda *a, **kw: ScanReport(profile="system", results=[rebuild.audit()]),
    )
    monkeypatch.setattr(cli, "_can_prompt", lambda: True)
    monkeypatch.setattr(cli, "_safe_confirm", lambda *a, **kw: True)
    assert "DONE" in invoke(*args)
    assert (tmp_path / "bin/demo").read_text() == "one"


def test_invalid_inputs_and_retry(recipe, tmp_path):
    (tmp_path / "input").unlink()
    assert "missing file" in invoke("--rebuild", code=2)
    (tmp_path / "input").write_text("changed")
    recipe.write_text(recipe.read_text() + 'verify = ["cp","output","input"]\n')
    assert "DONE" in invoke("--rebuild")
    recipe.write_text(
        recipe.read_text().replace('["cp","output","input"]', '["truncate","-s","0","input"]')
    )
    assert "inputs changed" in invoke("--rebuild", code=2)
    assert rebuild.audit().severity == Severity.OUTD


def test_post_install_after_verification(recipe, tmp_path, monkeypatch):
    import hashlib
    import sys

    monkeypatch.setattr(rebuild, "_installed_abi", lambda: "abi-1")
    (tmp_path / "hook.py").write_text(
        "import os, pathlib\n"
        "assert pathlib.Path('verified').exists()\n"
        "pathlib.Path('receipt').write_text('|'.join(os.environ['DOTDOCTOR_'+key] "
        "for key in ('TARGET','TARGET_SHA256','HYPRLAND_ABI')))\n"
    )
    recipe.write_text(
        recipe.read_text().replace('"files"', '"hyprland-abi"')
        + f'verify = ["touch", "verified"]\npost_install = ["{sys.executable}", "hook.py"]\n'
    )
    invoke("--rebuild")
    receipt = tmp_path / "receipt"
    assert receipt.read_text() == f"{tmp_path}/bin/demo|{hashlib.sha256(b'one').hexdigest()}|abi-1"
    receipt.unlink()
    assert "SKIP" in invoke("--rebuild")
    assert not receipt.exists()


def test_hook_failure_rolls_back_and_failed_verification_skips_hook(recipe, tmp_path):
    invoke("--rebuild")
    (tmp_path / "input").write_text("two")
    recipe.write_text(recipe.read_text() + 'post_install = ["false"]\n')
    invoke("--rebuild", code=2)
    assert (tmp_path / "bin/demo").read_text() == "one"
    assert rebuild.audit().severity == Severity.OUTD
    recipe.write_text(
        recipe.read_text().replace('["false"]', '["touch", "ran"]') + 'verify = ["false"]\n'
    )
    invoke("--rebuild", code=2)
    assert not (tmp_path / "ran").exists()
