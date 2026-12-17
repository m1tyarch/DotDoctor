#!/usr/bin/env python3
"""Run DotDoctor audits across Arch-based distributions and conditions in Docker.

Usage: python scripts/envtest/run.py [--distro NAME ...] [--scenario NAME ...] [--out DIR]

Builds a wheel from this checkout, builds one disposable image per distribution,
runs every scenario in a fresh container and checks the results. Audits only:
every [y/N] prompt is declined, and nothing runs on the host system.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent

# Name: (base image, flavor.sh argument). EndeavourOS and Garuda publish no image,
# so they are Arch plus their own repositories and default tools.
DISTROS = {
    "arch": ("archlinux:latest", ""),
    "cachyos": ("cachyos/cachyos:latest", ""),
    "manjaro": ("manjarolinux/base:latest", ""),
    "endeavouros": ("archlinux:latest", "endeavouros"),
    "garuda": ("archlinux:latest", "garuda"),
}
SCENARIOS = [
    "user",
    "root",
    "sudoer",
    "offline",
    "pipe",
    "no-color",
    "dumb",
    "narrow",
    "ru-locale",
    "no-contrib",
    "no-fakeroot",
    "pacman-lock",
    "bad-config",
    "json-stdout",
]
# Audits in a container booted with systemd as PID 1. CAP_SYS_ADMIN only lets systemd
# remount its own cgroup namespace writable; udev stays masked and /sys read-only, so
# the container cannot touch host devices. firstboot is masked: it waits for console
# input. The test user lingers, so its user manager runs as in a desktop session.
_UDEV_UNITS = (
    "systemd-udevd.service systemd-udevd-control.socket systemd-udevd-kernel.socket "
    "systemd-udev-trigger.service systemd-udev-settle.service systemd-firstboot.service"
)
_BOOT = (
    f"systemctl mask {_UDEV_UNITS} >/dev/null 2>&1; "
    "mount -o remount,rw /sys/fs/cgroup && exec /usr/lib/systemd/systemd"
)
_FAILING_UNIT = (
    "printf '[Service]\\nExecStart=/usr/bin/false\\n' "
    "> /etc/systemd/system/envtest-broken.service && systemctl daemon-reload "
    "&& systemctl start envtest-broken.service; sleep 1"
)
SYSTEMD_SCENARIOS: dict[str, tuple[str, ...]] = {
    "sd-clean": (),
    "sd-failed-unit": (_FAILING_UNIT,),
    "sd-timer-off": ("systemctl stop systemd-tmpfiles-clean.timer",),
    # Answers ? before declining each [y/N/?] question (ENVTEST_EXPLAIN in scenario.py).
    "sd-explain": (),
    # Real upgrades, inside the container only (scenario.py rolls packages back first).
    "sysup": (),
    "sysup-nothing": (),
    "sysup-offline": (),
    "audit-accept": (),
    # As audit-accept, answering ? before each choice: the update runs the plan it showed.
    "audit-explain": (),
}
UPGRADES = {"sysup", "sysup-nothing", "sysup-offline", "audit-accept", "audit-explain"}
SCENARIOS += list(SYSTEMD_SCENARIOS)
NETWORK_CHECKS = {"sys.packages", "sys.aur", "sys.flatpak", "sys.firmware", "sys.news"}
ANSI = re.compile(rb"\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07]*\x07")
COLOR_SGR = re.compile(rb"\x1b\[(?:[0-9;]*;)?(?:3[0-7]|9[0-7]|38;[25])[;m]")


def build_wheel(dest: Path) -> Path:
    subprocess.run(
        [sys.executable, "-m", "build", "--wheel", "--outdir", str(dest), str(ROOT)],
        check=True,
        capture_output=True,
    )
    return next(dest.glob("*.whl"))


def cpu_limit(cpus: int | None) -> list[str]:
    return [f"--cpuset-cpus=0-{cpus - 1}", "--cpu-shares=256"] if cpus else []


def build_image(name: str, base: str, flavor: str, context: Path, cpus: int | None) -> str:
    tag = f"dotdoctor-envtest:{name}"
    subprocess.run(
        [
            "docker",
            "build",
            "--pull",
            "-q",
            *cpu_limit(cpus),
            "-t",
            tag,
            "--build-arg",
            f"BASE={base}",
            "--build-arg",
            f"FLAVOR={flavor}",
            str(context),
        ],
        check=True,
        stdout=subprocess.DEVNULL,
    )
    return tag


def run_scenario(tag: str, scenario: str, out: Path, cpus: int | None) -> None:
    out.mkdir(parents=True, exist_ok=True)
    cmd = ["docker", "run", "--rm", *cpu_limit(cpus), "-v", f"{out}:/out"]
    if scenario == "offline":
        cmd += ["--network", "none"]
    subprocess.run([*cmd, tag, scenario], check=True, capture_output=True, timeout=300)


def run_systemd_scenario(tag: str, scenario: str, out: Path, cpus: int | None) -> None:
    out.mkdir(parents=True, exist_ok=True)
    name = f"dotdoctor-envtest-{scenario}"
    subprocess.run(["docker", "rm", "-f", name], capture_output=True, check=False)
    boot = ["docker", "run", "-d", "-t", "--name", name, *cpu_limit(cpus)]
    boot += ["-e", "container=docker", "--cap-add", "SYS_ADMIN", "--cgroupns=private"]
    boot += ["--tmpfs", "/run", "--tmpfs", "/run/lock", "--tmpfs", "/tmp"]
    if scenario.endswith("offline"):
        boot += ["--network", "none"]
    boot += ["-v", f"{out}:/out", "--entrypoint", "sh", tag, "-c", _BOOT]
    subprocess.run(boot, check=True, capture_output=True)
    try:
        for _ in range(60):
            state = subprocess.run(
                ["docker", "exec", name, "systemctl", "is-system-running"],
                capture_output=True,
                text=True,
                check=False,
            ).stdout.strip()
            if state in {"running", "degraded"}:
                break
            time.sleep(1)
        else:
            raise RuntimeError(f"systemd did not finish booting ({state or 'not running'})")
        for setup in (
            "loginctl enable-linger tester admin && sleep 2",
            *SYSTEMD_SCENARIOS[scenario],
        ):
            subprocess.run(["docker", "exec", name, "sh", "-c", setup], check=True, timeout=60)
        subprocess.run(
            ["docker", "exec", name, "python", "/usr/local/lib/envtest/scenario.py", scenario],
            check=True,
            capture_output=True,
            timeout=1000,
        )
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True, check=False)


def visible_lines(output: bytes) -> list[str]:
    text = ANSI.sub(b"", output).decode("utf-8", "replace")
    return [raw.rsplit("\r", 1)[-1] for raw in text.replace("\r\n", "\n").split("\n")]


def check_upgrade(scenario: str, meta: dict[str, object], output: bytes) -> list[str]:
    before, after = meta["packages_before"], meta["packages_after"]
    assert isinstance(before, dict) and isinstance(after, dict)
    problems: list[str] = []
    if scenario in {"sysup", "audit-accept", "audit-explain"}:
        stale = [p for p in before if before[p] == after.get(p)]
        if stale:
            problems.append(f"packages not upgraded: {', '.join(stale)}")
        if b"All updates completed successfully" not in output:
            problems.append("no successful upgrade summary")
    else:
        if before != after:
            problems.append("packages changed although nothing should be upgraded")
    if scenario == "sysup-nothing" and b"Nothing to update" not in output:
        problems.append("no 'Nothing to update' message")
    if scenario == "sysup-offline" and b"sys.network" not in output and b"Aborting" not in output:
        problems.append("offline upgrade did not stop for the missing network")
    return problems


def evaluate(scenario: str, out: Path) -> tuple[dict[str, object], list[str]]:
    meta = json.loads((out / "meta.json").read_text())
    output = (out / "output.txt").read_bytes()
    report_file = out / "report.json"
    report = json.loads(report_file.read_text()) if report_file.exists() else None
    problems: list[str] = []
    code = meta["exit_code"]
    text = output + ((out / "stderr.txt").read_bytes() if (out / "stderr.txt").exists() else b"")

    if b"Traceback (most recent call last)" in text:
        problems.append("Python traceback in output")
    if b"[envtest] TIMEOUT" in output:
        problems.append("timed out")
    expected = {3} if scenario == "bad-config" else {0, 1, 2}
    if scenario in UPGRADES:
        # Offline, --sysup stops at its audit (sys.network FAIL, 2) before any change.
        # audit-accept exits with the findings left after the update and fixes (0 or 1).
        expected = {"sysup-offline": {1, 2}, "audit-accept": {0, 1}, "audit-explain": {0, 1}}.get(
            scenario, {0}
        )
    if code not in expected:
        problems.append(f"exit code {code}, expected one of {sorted(expected)}")

    if scenario == "json-stdout":
        try:
            report = json.loads(output)
        except ValueError:
            problems.append("--json stdout is not valid JSON")
    if report is not None:
        if report.get("exit_code") != code and scenario != "bad-config":
            problems.append(f"exit code {code} differs from report exit_code {report['exit_code']}")
        results = {r["check_id"]: r for r in report.get("results", [])}
        for cid, result in results.items():
            details = result.get("details") or {}
            if result["severity"] == "PASS" and details.get("verified") is False:
                problems.append(f"{cid} is PASS but marked unverified")
        if scenario.startswith("sd-"):
            services = results.get("sys.services") or {}
            if (services.get("details") or {}).get("verified") is False:
                problems.append("sys.services not verified although systemd is running")
            if "sys.timers" not in results:
                problems.append("sys.timers missing although systemd is running")
        if scenario == "sd-failed-unit":
            services = results.get("sys.services", {})
            if services.get("severity") not in {"WARN", "FAIL"} or "envtest-broken" not in (
                json.dumps(services)
            ):
                problems.append("failed envtest-broken.service not reported by sys.services")
        if scenario == "audit-explain":
            shown = "\n".join(visible_lines(output))
            if not re.search(r"^ {8}sudo pacman -Syu --noconfirm$", shown, re.M):
                problems.append("? before the update did not show the pacman command")
            if not re.search(
                r"^ {8}(Downloads .* of official packages"
                r"|Official packages are already downloaded)",
                shown,
                re.M,
            ):
                problems.append("? before the update did not show the download size")
        if scenario == "sd-explain":
            shown = "\n".join(visible_lines(output))
            if "Each fix asks again" not in shown:
                problems.append("? before fixes did not list the offered fixes")
            if not re.search(r"^ {8}sudo \S", shown, re.M):
                problems.append("? at a fix did not show its commands")
        if scenario == "sd-timer-off":
            timers = results.get("sys.timers", {})
            if timers.get("severity") != "WARN" or "systemd-tmpfiles-clean" not in json.dumps(
                timers
            ):
                problems.append("disabled systemd-tmpfiles-clean.timer not reported")
        if scenario == "offline":
            problems.extend(
                f"{cid} is PASS without internet"
                for cid in NETWORK_CHECKS & results.keys()
                if results[cid]["severity"] == "PASS"
            )
            if "sys.network" not in results:
                problems.append("offline audit does not report sys.network")
    elif scenario not in {"bad-config", *UPGRADES}:
        problems.append("no JSON report written")
    if scenario in UPGRADES:
        problems.extend(check_upgrade(scenario, meta, output))

    if scenario in {"pipe", "json-stdout"} and b"\x1b" in output:
        problems.append("escape sequences in non-terminal output")
    if scenario == "dumb" and (b"\x1b[?25l" in output or b"\x1b[1A" in output):
        problems.append("animated output on TERM=dumb")
    if scenario == "no-color" and COLOR_SGR.search(output):
        problems.append("colors despite NO_COLOR")
    if meta["tty"]:
        hide, show = output.rfind(b"\x1b[?25l"), output.rfind(b"\x1b[?25h")
        if hide != -1 and show < hide:
            problems.append("cursor left hidden")
    if scenario == "narrow":
        # A prompt line includes the echoed answer; the terminal wraps it, not DotDoctor.
        long = [
            line
            for line in visible_lines(output)
            if len(line.rstrip()) > meta["width"] and "[y/N" not in line
        ]
        if long:
            problems.append(f"{len(long)} lines wider than {meta['width']} columns")
    if meta["duration"] > 120:
        problems.append(f"took {meta['duration']} s")

    summary = report.get("summary", {}) if report else {}
    row = {
        "code": code,
        "sec": meta["duration"],
        "py": meta["python"],
        "counts": " ".join(f"{k}{v}" for k, v in summary.items() if v),
        "prompts": meta["prompts_answered"],
    }
    return row, problems


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--distro", action="append", choices=sorted(DISTROS))
    parser.add_argument("--scenario", action="append", choices=SCENARIOS)
    parser.add_argument(
        "--cpus", type=int, help="limit builds and audits to this many CPU cores, at low weight"
    )
    parser.add_argument("--out", type=Path, help="results directory (default: a temporary one)")
    args = parser.parse_args()
    distros = args.distro or list(DISTROS)
    scenarios = args.scenario or SCENARIOS
    out_root = args.out or Path(tempfile.mkdtemp(prefix="dotdoctor-envtest-"))
    out_root.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory() as tmp:
        context = Path(tmp)
        wheel = build_wheel(context)
        shutil.copy(HERE / "Dockerfile", context)
        shutil.copy(HERE / "scenario.py", context)
        shutil.copy(HERE / "flavor.sh", context)
        print(f"wheel {wheel.name}; results in {out_root}")
        failures = 0
        for distro in distros:
            base, flavor = DISTROS[distro]
            origin = f"{base} + {flavor} repositories" if flavor else base
            print(f"\n{distro}: building image from {origin}", flush=True)
            tag = build_image(distro, base, flavor, context, args.cpus)
            for scenario in scenarios:
                out = out_root / distro / scenario
                try:
                    runner = run_systemd_scenario if scenario in SYSTEMD_SCENARIOS else run_scenario
                    runner(tag, scenario, out, args.cpus)
                    row, problems = evaluate(scenario, out)
                except (subprocess.SubprocessError, OSError, ValueError, RuntimeError) as exc:
                    row, problems = {}, [f"harness error: {exc}"]
                    # The scenario's own traceback says why, e.g. an archive download.
                    stderr = getattr(exc, "stderr", None) or b""
                    if isinstance(stderr, bytes):
                        stderr = stderr.decode("utf-8", "replace")
                    problems += [f"  {line}" for line in stderr.strip().splitlines()[-6:]]
                failures += bool(problems)
                status = "FAIL" if problems else "ok  "
                info = "  ".join(f"{k}={v}" for k, v in row.items())
                print(f"  {status} {scenario:<12} {info}", flush=True)
                for problem in problems:
                    print(f"         - {problem}")
    print(f"\n{failures} failing run(s); outputs in {out_root}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
