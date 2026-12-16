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
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent

DISTROS = {
    "arch": "archlinux:latest",
    "cachyos": "cachyos/cachyos:latest",
    "manjaro": "manjarolinux/base:latest",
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


def build_image(name: str, base: str, context: Path, cpus: int | None) -> str:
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


def visible_lines(output: bytes) -> list[str]:
    text = ANSI.sub(b"", output).decode("utf-8", "replace")
    return [raw.rsplit("\r", 1)[-1] for raw in text.replace("\r\n", "\n").split("\n")]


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
        if scenario == "offline":
            problems.extend(
                f"{cid} is PASS without internet"
                for cid in NETWORK_CHECKS & results.keys()
                if results[cid]["severity"] == "PASS"
            )
            if "sys.network" not in results:
                problems.append("offline audit does not report sys.network")
    elif scenario not in {"bad-config"}:
        problems.append("no JSON report written")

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
            if len(line.rstrip()) > meta["width"] and "[y/N]" not in line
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
        "prompts": meta["prompts_declined"],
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
        print(f"wheel {wheel.name}; results in {out_root}")
        failures = 0
        for distro in distros:
            print(f"\n{distro}: building image from {DISTROS[distro]}", flush=True)
            tag = build_image(distro, DISTROS[distro], context, args.cpus)
            for scenario in scenarios:
                out = out_root / distro / scenario
                try:
                    run_scenario(tag, scenario, out, args.cpus)
                    row, problems = evaluate(scenario, out)
                except (subprocess.SubprocessError, OSError, ValueError) as exc:
                    row, problems = {}, [f"harness error: {exc}"]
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
