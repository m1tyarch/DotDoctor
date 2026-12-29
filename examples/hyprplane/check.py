#!/usr/bin/python
"""Stage a tested Hyprplane build, then authorize it for a single Hyprland session."""

import fcntl
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HOME = Path.home()
PLUGIN = HOME / ".local/lib/hyprplane/libhyprplane.so"
STATE = HOME / ".local/state/hyprplane-builds"
GATE = STATE / "session"
APPROVED = STATE / "approved.json"
PENDING = STATE / "pending.json"


def atomic(path, data):
    with tempfile.TemporaryDirectory(dir=path.parent) as folder:
        tmp = Path(folder) / "new"
        tmp.write_bytes(data)
        tmp.replace(path)


def query(*args):
    return json.loads(subprocess.check_output(args, timeout=6, stderr=subprocess.DEVNULL))


def matches(path, meta):
    return path.is_file() and json.loads(path.read_bytes()) == meta


def loaded():
    return any(p["name"] == "hyprplane" for p in query("hyprctl", "-j", "plugin", "list"))


def check(mode):
    installed = query("/usr/bin/Hyprland", "--version-json")
    abi = installed["abiHash"]
    if not re.fullmatch(r"[a-zA-Z0-9_.+-]+", abi) or abi in (".", ".."):
        raise ValueError("Invalid installed ABI")
    if mode == "--notify" and query("hyprctl", "-j", "version")["abiHash"] != abi:
        return "Hyprland updated on disk. Deferring plugin activation until the next login."
    data = PLUGIN.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if not installed["commit"] or installed["commit"].encode() not in data:
        raise ValueError("Hyprplane does not match the installed Hyprland commit")
    meta = dict(abi=abi, version=installed["version"], sha256=digest)
    record = json.dumps(meta, indent=2).encode()
    if mode == "--stage":
        if (
            os.getenv("DOTDOCTOR_TARGET") != str(PLUGIN)
            or os.getenv("DOTDOCTOR_TARGET_SHA256") != digest
            or os.getenv("DOTDOCTOR_HYPRLAND_ABI") != abi
        ):
            raise ValueError("DotDoctor build metadata does not match the installed plugin")
        atomic(PENDING, record)
        return "Hyprplane staged for session verification"

    signature = os.environ.get("HYPRLAND_INSTANCE_SIGNATURE")
    if not signature:
        raise ValueError("No Hyprland session")
    pending = matches(PENDING, meta)
    if mode != "--notify" and query("hyprctl", "-j", "version")["abiHash"] != abi:
        raise ValueError("Hyprland changed on disk. Rebuild Hyprplane before the next login.")
    if not pending and mode != "--accept" and not matches(APPROVED, meta):
        raise ValueError("Unrecognized Hyprplane build. Run dotdoctor --rebuild hyprplane")

    if pending and mode in ("", "--notify") and loaded() and not matches(APPROVED, meta):
        return "Updated plugin staged for the next session"

    # Load the exact bytes checked above, even if the install path changes during reload.
    folder = STATE / abi / digest
    folder.mkdir(parents=True, exist_ok=True)
    snapshot = folder / "libhyprplane.so"
    if not snapshot.exists() or snapshot.read_bytes() != data:
        atomic(snapshot, data)
    atomic(folder / "build.json", record)
    atomic(GATE, f"{signature}\n{abi}/{digest}/libhyprplane.so\n".encode())
    if mode == "--notify" and not loaded():
        subprocess.run(["hyprctl", "reload"], check=True, timeout=8)
        for _ in range(20):
            if loaded():
                break
            time.sleep(0.15)
        else:
            raise ValueError("Hyprplane did not load. Check hyprctl configerrors")
    if mode == "" and not loaded():
        raise ValueError("Hyprplane is not loaded")
    atomic(APPROVED, record)
    PENDING.unlink(missing_ok=True)
    return f"Hyprplane matches Hyprland {meta['version']}"


def main():
    if sys.argv[1:] not in ([], ["--accept"], ["--notify"], ["--stage"]):
        sys.exit("Usage: hyprplane-check [--stage|--accept|--notify]")
    mode = sys.argv[1] if len(sys.argv) > 1 else ""
    os.umask(0o077)
    STATE.mkdir(parents=True, exist_ok=True)
    with (STATE / "check.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        # While staging, keep the current session on its previously verified snapshot.
        try:
            print(check(mode))
        except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as exc:
            GATE.unlink(missing_ok=True)
            if mode == "--notify":
                subprocess.run(["notify-send", "-u", "critical", "Hyprplane", str(exc)], timeout=5)
            sys.exit(str(exc))


if __name__ == "__main__":
    main()
