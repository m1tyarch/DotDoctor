"""Run one DotDoctor audit scenario inside a disposable test container.

Prepares the condition as root, runs `dotdoctor -v` as the scenario's user and
records output, exit code and duration in /out. Every [y/N] prompt is declined,
so the audit never proceeds to an update or a fix.
"""

from __future__ import annotations

import fcntl
import json
import os
import pty
import select
import struct
import subprocess
import sys
import termios
import time
from pathlib import Path

OUT = Path("/out")
TIMEOUT = 180.0


def prepare(name: str) -> None:
    if name == "no-contrib":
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
    user = {"root": "root", "sudoer": "admin"}.get(name, "tester")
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
    home = "/root" if user == "root" else f"/home/{user}"
    base_env = {"HOME": home, "USER": user, "LOGNAME": user, "PATH": os.environ["PATH"]}
    argv = ["runuser", "-u", user, "--", "env", "-i"]
    argv += [f"{k}={v}" for k, v in {**base_env, **env}.items()]
    return argv + args, env, tty, width


def run_tty(argv: list[str], width: int) -> tuple[int, bytes, int]:
    pid, fd = pty.fork()
    if pid == 0:
        os.execvp(argv[0], argv)
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 40, width, 0, 0))
    output = b""
    answered = 0
    deadline = time.monotonic() + TIMEOUT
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
        if output.count(b"[y/N]") > answered:
            answered = output.count(b"[y/N]")
            os.write(fd, b"n\r")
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
    prepare(name)
    argv, env, tty, width = command_for(name)
    started = time.monotonic()
    code, output, prompts = run_tty(argv, width) if tty else run_pipe(argv)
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
        "prompts_declined": prompts,
        "tty": tty,
        "width": width,
        "env": env,
        "python": python,
    }
    (OUT / "meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
