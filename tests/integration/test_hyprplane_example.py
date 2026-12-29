import hashlib
import importlib.util
import json
from pathlib import Path

import pytest


@pytest.fixture
def checker(tmp_path, monkeypatch):
    path = Path(__file__).resolve().parents[2] / "examples/hyprplane/check.py"
    spec = importlib.util.spec_from_file_location("checker", path)
    c = importlib.util.module_from_spec(spec)
    monkeypatch.setenv("HOME", str(tmp_path))
    spec.loader.exec_module(c)
    c.STATE.mkdir(parents=True)
    c.PLUGIN.parent.mkdir(parents=True)
    c.PLUGIN.write_bytes(b"build-commit")
    monkeypatch.setenv("DOTDOCTOR_TARGET", str(c.PLUGIN))
    monkeypatch.setenv("DOTDOCTOR_TARGET_SHA256", hashlib.sha256(c.PLUGIN.read_bytes()).hexdigest())
    monkeypatch.setenv("DOTDOCTOR_HYPRLAND_ABI", "commit_hg_0.9")
    monkeypatch.setenv("HYPRLAND_INSTANCE_SIGNATURE", "new-session")
    state = {"active": "old", "loaded": False}

    def query(*cmd):
        if cmd[0] == "/usr/bin/Hyprland":
            return {"version": "1.0", "abiHash": "commit_hg_0.9", "commit": "commit"}
        if cmd[-1] == "version":
            return {"abiHash": state["active"]}
        return [{"name": "hyprplane"}] if state["loaded"] else []

    def reload_config(cmd, **kwargs):
        assert cmd == ["hyprctl", "reload"]
        assert c.GATE.read_text().splitlines()[0] == "new-session"
        state["loaded"] = True

    monkeypatch.setattr(c, "query", query)
    monkeypatch.setattr(c.subprocess, "run", reload_config)
    return c, state


def test_delayed_activation(checker):
    c, state = checker
    c.check("--stage")
    c.check("--notify")
    assert c.PENDING.exists() and not c.GATE.exists() and not state["loaded"]
    state["active"] = "commit_hg_0.9"
    c.check("--notify")
    assert state["loaded"] and not c.PENDING.exists()
    assert json.loads(c.APPROVED.read_text())["abi"] == state["active"]
    assert (c.STATE / c.GATE.read_text().splitlines()[1]).read_bytes() == c.PLUGIN.read_bytes()


def test_reject_changed_plugin(checker):
    c, state = checker
    c.check("--stage")
    state["active"] = "commit_hg_0.9"
    c.PLUGIN.write_bytes(b"different-commit")
    for mode in ("--stage", "--notify"):
        with pytest.raises(ValueError):
            c.check(mode)
    assert not c.GATE.exists() and not state["loaded"]
