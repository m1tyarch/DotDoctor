"""Run one DotDoctor scenario inside a disposable test container.

Prepares the condition as root, runs DotDoctor as the scenario's user and records
output, exit code and duration in /out. Audit scenarios decline every [y/N] prompt,
so they never proceed to an update or a fix. Upgrade scenarios (sysup*,
audit-accept) roll a few packages back from the Arch Linux Archive, accept every
prompt except a reboot, and record those packages' versions before and after.
sysup-prepared upgrades whatever the caller rolled back (vm.py: the kernel).
Real pacman runs here only inside the container or a disposable test VM.
"""

from __future__ import annotations

import fcntl
import json
import os
import pty
import pwd
import re
import select
import struct
import subprocess
import sys
import termios
import time
import urllib.request
from functools import cmp_to_key
from pathlib import Path

OUT = Path(os.environ.get("ENVTEST_OUT", "/out"))
TIMEOUT = 180.0
UPGRADE_TIMEOUT = 900.0
UPGRADES = {
    "sysup",
    "sysup-nothing",
    "sysup-offline",
    "sysup-prepared",
    "audit-accept",
    "audit-explain",
}
ROLLBACK = ("tzdata", "iana-etc")  # data-only, in every image
# Packages whose versions meta.json records; a VM run tracks the kernel instead.
TRACKED = tuple(os.environ.get("ENVTEST_TRACK", " ".join(ROLLBACK)).split())
ARCHIVE = "https://archive.archlinux.org/packages"


def versions(packages: tuple[str, ...]) -> dict[str, str]:
    done = subprocess.run(["pacman", "-Q", *packages], capture_output=True, text=True)
    return dict(line.split() for line in done.stdout.splitlines() if line.strip())


def vercmp(a: str, b: str) -> int:
    return int(subprocess.run(["vercmp", a, b], capture_output=True, text=True).stdout)


def roll_back(packages: tuple[str, ...]) -> None:
    """Install the previous archived version of each package, so updates are pending."""
    installed = versions(packages)
    for package in packages:
        with urllib.request.urlopen(f"{ARCHIVE}/{package[0]}/{package}/", timeout=30) as page:
            index = page.read().decode()
        name = re.escape(package)
        pattern = rf'href="({name}-([^"/]+-[^"/-]+)-(?:x86_64|any)\.pkg\.tar\.zst)"'
        older = [
            (version, filename)
            for filename, version in set(re.findall(pattern, index))
            if vercmp(version, installed[package]) < 0
        ]
        _, filename = max(older, key=cmp_to_key(lambda a, b: vercmp(a[0], b[0])))
        url = f"{ARCHIVE}/{package[0]}/{package}/{filename}"
        subprocess.run(["pacman", "-U", "--noconfirm", url], check=True, capture_output=True)


def prepare(name: str) -> None:
    if name in {"sysup", "audit-accept", "audit-explain"}:
        roll_back(ROLLBACK)
    elif name == "sysup-nothing":  # the image may predate the repositories' latest packages
        subprocess.run(["pacman", "-Syu", "--noconfirm"], check=True, capture_output=True)
    elif name == "no-contrib":
        subprocess.run(["pacman", "-Rdd", "--noconfirm", "pacman-contrib"], check=True)
    elif name == "no-fakeroot":
        subprocess.run(["pacman", "-Rdd", "--noconfirm", "fakeroot"], check=True)
    elif name == "pacman-lock":
        Path("/var/lib/pacman/db.lck").touch()
    elif name == "bad-config":
        config = Path("/home/tester/.config/dotdoctor/config.yml")
        config.parent.mkdir(parents=True, exist_ok=True)
        config.write_text("disabled_checks: [unclosed\n", encoding="utf-8")
        subprocess.run(["chown", "-R", "tester:tester", "/home/tester/.config"], check=True)


def command_for(name: str) -> tuple[list[str], dict[str, str], bool, int]:
    """Return argv, extra environment, whether to use a terminal, and its width."""
    user = {"root": "root", "sudoer": "admin", "sudo": "admin"}.get(name, "tester")
    if name in UPGRADES:
        user = "admin"
    env = {"TERM": "xterm-256color", "LANG": "en_US.UTF-8"}
    tty = name not in {"pipe", "json-stdout"}
    width = 100
    args = ["dotdoctor", "-v", "--json-output", "/tmp/report.json"]
    if name == "no-color":
        env["NO_COLOR"] = "1"
    elif name == "dumb":
        env["TERM"] = "dumb"
    elif name == "narrow":
        width = 40
    elif name == "ru-locale":
        env["LANG"] = "ru_RU.UTF-8"
    elif name == "json-stdout":
        args = ["dotdoctor", "--json"]
    elif name.startswith("sysup"):
        args = ["dotdoctor", "--sysup"]
    elif name in {"audit-accept", "audit-explain"}:
        args = ["dotdoctor"]
    home = "/root" if user == "root" else f"/home/{user}"
    base_env = {"HOME": home, "USER": user, "LOGNAME": user, "PATH": os.environ["PATH"]}
    runtime = Path(f"/run/user/{pwd.getpwnam(user).pw_uid}")
    if runtime.is_dir():  # a running user manager, as in a desktop session
        base_env["XDG_RUNTIME_DIR"] = str(runtime)
    argv = ["runuser", "-u", user, "--", "env", "-i"]
    argv += [f"{k}={v}" for k, v in {**base_env, **env}.items()]
    if name == "sudo":  # run the audit through sudo, as `sudo dotdoctor`
        args = ["sudo", *args]
    return argv + args, env, tty, width


PROMPT = re.compile(rb"\[y/N(/\?)?\]")
EXPLAIN = os.environ.get("ENVTEST_EXPLAIN") == "1" or sys.argv[-1].endswith("explain")


def answer(output: bytes, accept: bool, last: bytes) -> bytes:
    """Decline, or with accept say yes to everything but a reboot.

    With ENVTEST_EXPLAIN=1, a [y/N/?] question is first answered with ?, which
    shows what yes would do and asks again; the umbrella fix question is then
    accepted so that each fix is explained in turn, and each fix declined.
    """
    marker = list(PROMPT.finditer(output))[-1]
    if EXPLAIN and marker[1] and last != b"?\r":
        return b"?\r"
    prompt = output[: marker.start()].rsplit(b"\n", 1)[-1].lower()
    if EXPLAIN and prompt.startswith(b"apply fixes"):
        return b"y\r"  # go on to each fix, which is explained and then declined
    return b"y\r" if accept and b"reboot" not in prompt else b"n\r"


def run_tty(argv: list[str], width: int, accept: bool, timeout: float) -> tuple[int, bytes, int]:
    pid, fd = pty.fork()
    if pid == 0:
        os.execvp(argv[0], argv)
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 40, width, 0, 0))
    output = b""
    answered = 0
    last = b""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        ready, _, _ = select.select([fd], [], [], 0.5)
        if not ready:
            if os.waitpid(pid, os.WNOHANG)[0]:
                break
            continue
        try:
            chunk = os.read(fd, 65536)
        except OSError:
            break
        if not chunk:
            break
        output += chunk
        if len(PROMPT.findall(output)) > answered:
            answered = len(PROMPT.findall(output))
            last = answer(output, accept, last)
            os.write(fd, last)
    else:
        os.kill(pid, 9)
        output += b"\n[envtest] TIMEOUT\n"
    _, status = os.waitpid(pid, 0)
    return os.waitstatus_to_exitcode(status), output, answered


def run_pipe(argv: list[str]) -> tuple[int, bytes, int]:
    try:
        done = subprocess.run(
            argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=TIMEOUT, check=False
        )
    except subprocess.TimeoutExpired as exc:
        return -9, (exc.stdout or b"") + b"\n[envtest] TIMEOUT\n", 0
    (OUT / "stderr.txt").write_bytes(done.stderr)
    return done.returncode, done.stdout, 0


def main() -> None:
    name = sys.argv[1]
    # A VM runs several scenarios: never pick up an earlier run's report.
    Path("/tmp/report.json").unlink(missing_ok=True)
    prepare(name)
    argv, env, tty, width = command_for(name)
    upgrade = name in UPGRADES
    before = versions(TRACKED)
    started = time.monotonic()
    if tty:
        timeout = UPGRADE_TIMEOUT if upgrade else TIMEOUT
        code, output, prompts = run_tty(argv, width, upgrade, timeout)
    else:
        code, output, prompts = run_pipe(argv)
    duration = time.monotonic() - started
    (OUT / "output.txt").write_bytes(output)
    report = Path("/tmp/report.json")
    if report.exists():
        (OUT / "report.json").write_bytes(report.read_bytes())
    python = sys.version.split()[0]
    meta = {
        "scenario": name,
        "exit_code": code,
        "duration": round(duration, 2),
        "prompts_answered": prompts,
        "packages_before": before,
        "packages_after": versions(TRACKED),
        "tty": tty,
        "width": width,
        "env": env,
        "python": python,
    }
    (OUT / "meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
