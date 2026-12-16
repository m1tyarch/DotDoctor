"""Run DotDoctor in a disposable QEMU/KVM virtual machine (envtest level C).

Covers what a container cannot: a real boot, a kernel update followed by a reboot
through the bootloader, and snapper snapshots on the Btrfs root of the Arch cloud
image. Each scenario boots a fresh copy-on-write overlay of the verified cloud
image; the overlay is deleted afterwards. Real pacman and dotdoctor --sysup run
only inside the VM.

    python scripts/envtest/vm.py [--scenario NAME ...] [--cpus 2] [--keep]

The cloud image is downloaded once to ~/.cache/dotdoctor-envtest/vm and checked
against its published SHA256. Results land in ~/.cache/dotdoctor-envtest/vm/out.
"""

from __future__ import annotations

import argparse
import contextlib
import functools
import http.server
import json
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from collections.abc import Iterator
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from run import build_wheel, visible_lines  # noqa: E402

CACHE = Path.home() / ".cache" / "dotdoctor-envtest" / "vm"
IMAGE_URL = "https://geo.mirror.pkgbuild.com/images/latest/Arch-Linux-x86_64-cloudimg.qcow2"
IMAGE = CACHE / "Arch-Linux-x86_64-cloudimg.qcow2"
SCENARIOS = ["vm-audit", "vm-kernel", "vm-snapper", "vm-snapper-unconfigured", "vm-explain"]
GUEST_OUT = "/var/tmp/envtest-out"
BOOT_TIMEOUT = 300.0


def fetch_image() -> None:
    CACHE.mkdir(parents=True, exist_ok=True)
    checksum = CACHE / (IMAGE.name + ".SHA256")
    if IMAGE.exists() and checksum.exists():
        return
    print("downloading the Arch cloud image", flush=True)
    for url, dest in ((IMAGE_URL + ".SHA256", checksum), (IMAGE_URL, IMAGE)):
        with urllib.request.urlopen(url, timeout=60) as response, dest.open("wb") as out:
            shutil.copyfileobj(response, out)
    subprocess.run(["sha256sum", "-c", checksum.name], cwd=CACHE, check=True)


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@contextlib.contextmanager
def seed_server(public_key: str) -> Iterator[int]:
    """Serve cloud-init NoCloud data; QEMU user networking maps 10.0.2.2 to host loopback."""
    seed = Path(tempfile.mkdtemp(prefix="seed-", dir=CACHE))
    (seed / "meta-data").write_text("instance-id: envtest\nlocal-hostname: envtest\n")
    (seed / "user-data").write_text(
        "#cloud-config\n"
        "users:\n"
        "  - name: arch\n"
        "    sudo: ALL=(ALL) NOPASSWD:ALL\n"
        f"    ssh_authorized_keys: [{json.dumps(public_key)}]\n"
    )
    (seed / "vendor-data").write_text("")
    (seed / "network-config").write_text(
        'version: 2\nethernets:\n  wired:\n    match: {name: "e*"}\n    dhcp4: true\n'
    )

    class Quiet(http.server.SimpleHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            pass

    handler = functools.partial(Quiet, directory=str(seed))
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield int(server.server_address[1])
    finally:
        server.shutdown()
        shutil.rmtree(seed)


class Vm:
    def __init__(self, workdir: Path, cpus: int, seed_port: int) -> None:
        self.workdir = workdir
        self.key = CACHE / "id_ed25519"
        self.ssh_port = free_port()
        self.disk = workdir / "disk.qcow2"
        self.console = workdir / "console.log"
        subprocess.run(
            [
                "qemu-img",
                "create",
                "-q",
                "-f",
                "qcow2",
                "-F",
                "qcow2",
                "-b",
                str(IMAGE),
                str(self.disk),
                "10G",
            ],
            check=True,
        )
        self.argv = [
            "taskset",
            "-c",
            ",".join(str(n) for n in range(cpus)),
            "qemu-system-x86_64",
            "-enable-kvm",
            "-cpu",
            "host",
            "-smp",
            str(cpus),
            "-m",
            "3072",
            "-display",
            "none",
            "-serial",
            f"file:{self.console}",
            "-drive",
            f"file={self.disk},if=virtio,discard=unmap,detect-zeroes=unmap",
            "-nic",
            f"user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:{self.ssh_port}-:22",
            "-smbios",
            f"type=1,serial=ds=nocloud;s=http://10.0.2.2:{seed_port}/",
        ]
        self.process: subprocess.Popen[bytes] | None = None

    def start(self) -> None:
        self.process = subprocess.Popen(self.argv, stdin=subprocess.DEVNULL)
        self.wait_ssh()

    def ssh_argv(self) -> list[str]:
        return [
            "-i",
            str(self.key),
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "LogLevel=ERROR",
            "-o",
            "ConnectTimeout=5",
        ]

    def run(self, command: str, check: bool = True, timeout: float = 1800) -> str:
        done = subprocess.run(
            ["ssh", *self.ssh_argv(), "-p", str(self.ssh_port), "arch@127.0.0.1", command],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        if check and done.returncode:
            raise RuntimeError(f"{command!r} failed ({done.returncode}): {done.stderr[-2000:]}")
        return done.stdout

    def copy_to(self, source: Path, dest: str) -> None:
        subprocess.run(
            [
                "scp",
                *self.ssh_argv(),
                "-P",
                str(self.ssh_port),
                str(source),
                f"arch@127.0.0.1:{dest}",
            ],
            check=True,
            capture_output=True,
        )

    def copy_from(self, source: str, dest: Path) -> None:
        dest.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            [
                "scp",
                "-r",
                *self.ssh_argv(),
                "-P",
                str(self.ssh_port),
                f"arch@127.0.0.1:{source}/.",
                str(dest),
            ],
            check=True,
            capture_output=True,
        )

    def wait_ssh(self) -> None:
        deadline = time.monotonic() + BOOT_TIMEOUT
        while time.monotonic() < deadline:
            if self.process is not None and self.process.poll() is not None:
                raise RuntimeError("qemu exited during boot")
            with contextlib.suppress(subprocess.TimeoutExpired):
                if not subprocess.run(
                    [
                        "ssh",
                        *self.ssh_argv(),
                        "-p",
                        str(self.ssh_port),
                        "arch@127.0.0.1",
                        "systemctl is-system-running --wait >/dev/null; true",
                    ],
                    capture_output=True,
                    timeout=120,
                    check=False,
                ).returncode:
                    return
            time.sleep(2)
        raise RuntimeError("the VM did not answer over ssh")

    def reboot(self) -> None:
        self.run("sudo systemctl reboot", check=False, timeout=30)
        time.sleep(5)
        self.wait_ssh()

    def stop(self) -> None:
        if self.process is None:
            return
        self.run("sudo systemctl poweroff", check=False, timeout=30)
        try:
            self.process.wait(timeout=60)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()


def provision(vm: Vm, wheel: Path, extra: str = "") -> None:
    """Bring the image up to date, as a maintained machine is, and install DotDoctor."""
    vm.run(
        "sudo pacman -Syu --noconfirm --needed python sudo pacman-contrib fakeroot"
        f" glibc-locales {extra} >/dev/null"
    )
    vm.run(
        "sudo useradd -m tester && sudo useradd -m admin"
        " && echo 'admin ALL=(ALL) NOPASSWD: ALL' | sudo tee /etc/sudoers.d/admin >/dev/null"
        " && sudo loginctl enable-linger tester admin"
    )
    vm.copy_to(wheel, "/tmp/")
    vm.copy_to(HERE / "scenario.py", "/tmp/scenario.py")
    vm.run(
        f"sudo python -m venv /opt/dotdoctor && sudo /opt/dotdoctor/bin/pip install -q"
        f" --disable-pip-version-check /tmp/{wheel.name}"
        " && sudo ln -sf /opt/dotdoctor/bin/dotdoctor /usr/local/bin/dotdoctor"
        " && sudo install -D -m644 /tmp/scenario.py /opt/envtest/scenario.py"
    )
    vm.reboot()  # run the kernel the upgrade installed


def run_scenario(vm: Vm, name: str, out: Path, track: str = "linux") -> dict[str, object]:
    """Run one scenario.py case inside the VM and fetch its results."""
    env = f"ENVTEST_OUT={GUEST_OUT} ENVTEST_TRACK={shlex.quote(track)}"
    vm.run(
        f"sudo rm -rf {GUEST_OUT} && sudo mkdir -p {GUEST_OUT}"
        f" && sudo {env} python /opt/envtest/scenario.py {name}"
        f" && sudo chown -R arch {GUEST_OUT}"
    )
    vm.copy_from(GUEST_OUT, out)
    meta: dict[str, object] = json.loads((out / "meta.json").read_text())
    report = out / "report.json"
    if report.exists():
        meta["results"] = {r["check_id"]: r for r in json.loads(report.read_text())["results"]}
    return meta


def result(meta: dict[str, object], check_id: str) -> dict[str, object]:
    results = meta.get("results")
    assert isinstance(results, dict)
    found = results.get(check_id)
    return found if isinstance(found, dict) else {}


def common_problems(meta: dict[str, object], out: Path) -> list[str]:
    problems: list[str] = []
    text = "\n".join(visible_lines((out / "output.txt").read_bytes()))
    if "Traceback" in text:
        problems.append("traceback in output")
    if "TIMEOUT" in text:
        problems.append("timed out")
    for check_id, r in (meta.get("results") or {}).items():  # type: ignore[union-attr]
        if r["severity"] == "PASS" and r.get("details", {}).get("verified") is False:
            problems.append(f"{check_id} PASS while unverified")
    return problems


def scenario_audit(vm: Vm, out: Path) -> list[str]:
    problems: list[str] = []
    vm.run(  # a failed unit in admin's user manager, which sudo must still see
        "sudo -u admin XDG_RUNTIME_DIR=/run/user/$(id -u admin) sh -c 'mkdir -p"
        ' ~/.config/systemd/user && printf "[Service]\\nExecStart=/usr/bin/false\\n"'
        " > ~/.config/systemd/user/envtest-broken.service && systemctl --user daemon-reload"
        " && systemctl --user start envtest-broken.service; true'"
    )
    for case in ("user", "root", "sudo"):
        meta = run_scenario(vm, case, out / case)
        problems += [f"{case}: {p}" for p in common_problems(meta, out / case)]
        reboot = result(meta, "sys.reboot")
        if reboot.get("severity") != "PASS":
            problems.append(
                f"{case}: sys.reboot {reboot.get('severity')} after a clean boot:"
                f" {reboot.get('message')}"
            )
        services = result(meta, "sys.services")
        if case == "sudo" and "envtest-broken.service (user)" not in services.get(
            "details", {}
        ).get("failed_units", []):
            problems.append(f"sudo: the invoking user's failed unit is missing: {services}")
        if case == "root" and services.get("severity") != "PASS":
            problems.append(
                f"root: sys.services {services.get('severity')}: {services.get('message')}"
            )
        for check_id in ("sys.services", "sys.trim", "sys.btrfs", "sys.timers"):
            r = result(meta, check_id)
            if not r:
                problems.append(f"{case}: {check_id} missing on a real systemd VM")
            elif r.get("message") == "systemd is not running":
                problems.append(f"{case}: {check_id} thinks systemd is not running")
    return problems


def scenario_kernel(vm: Vm, out: Path) -> list[str]:
    problems: list[str] = []
    new = vm.run("uname -r").strip()
    vm.run("cd /opt/envtest && sudo python -c 'import scenario; scenario.roll_back((\"linux\",))'")
    vm.reboot()
    old = vm.run("uname -r").strip()
    if old == new:
        return [f"rollback did not boot an older kernel ({old})"]

    meta = run_scenario(vm, "sysup-prepared", out / "sysup")
    problems += [f"sysup: {p}" for p in common_problems(meta, out / "sysup")]
    text = "\n".join(visible_lines((out / "sysup" / "output.txt").read_bytes()))
    if meta["exit_code"] != 0:
        problems.append(f"sysup exit code {meta['exit_code']}")
    if meta["packages_before"] == meta["packages_after"]:
        problems.append("sysup did not upgrade the kernel")
    if "reboot" not in text.lower() or "[y/N]" not in text:
        problems.append("sysup did not offer a reboot after a kernel update")

    meta = run_scenario(vm, "user", out / "pending")
    reboot = result(meta, "sys.reboot")
    if reboot.get("severity") != "WARN" or "reboot required" not in str(reboot.get("message")):
        problems.append(
            f"after the kernel update sys.reboot is {reboot.get('severity')}:"
            f" {reboot.get('message')}"
        )

    vm.reboot()
    booted = vm.run("uname -r").strip()
    if booted != new:
        problems.append(f"the bootloader started {booted}, expected the updated {new}")
    meta = run_scenario(vm, "user", out / "rebooted")
    reboot = result(meta, "sys.reboot")
    if reboot.get("severity") != "PASS":
        problems.append(
            f"after rebooting sys.reboot is {reboot.get('severity')}: {reboot.get('message')}"
        )
    (out / "kernels.json").write_text(json.dumps({"old": old, "new": new, "booted": booted}))
    return problems


def scenario_snapper(vm: Vm, out: Path) -> list[str]:
    vm.run("sudo snapper -c root create-config /")
    before = vm.run("sudo snapper -c root --csvout list --columns number").split()
    vm.run(
        "cd /opt/envtest && sudo python -c 'import scenario; scenario.roll_back(scenario.ROLLBACK)'"
    )
    meta = run_scenario(vm, "sysup-prepared", out / "sysup", track="tzdata iana-etc")
    problems = [f"sysup: {p}" for p in common_problems(meta, out / "sysup")]
    text = "\n".join(visible_lines((out / "sysup" / "output.txt").read_bytes()))
    after = vm.run("sudo snapper -c root --csvout list --columns number,type,description")
    (out / "snapper.csv").write_text(after)
    if meta["exit_code"] != 0:
        problems.append(f"sysup exit code {meta['exit_code']}")
    if not any("DONE" in line and "snapshot" in line.lower() for line in text.splitlines()):
        problems.append("no DONE pre-update snapshot step")
    if len(after.split()) <= len(before):
        problems.append("snapper has no new snapshot")
    return problems


def scenario_snapper_unconfigured(vm: Vm, out: Path) -> list[str]:
    """snapper installed without a config for /: sysup must not abort over it."""
    vm.run(
        "cd /opt/envtest && sudo python -c 'import scenario; scenario.roll_back(scenario.ROLLBACK)'"
    )
    meta = run_scenario(vm, "sysup-prepared", out / "sysup", track="tzdata iana-etc")
    problems = [f"sysup: {p}" for p in common_problems(meta, out / "sysup")]
    text = "\n".join(visible_lines((out / "sysup" / "output.txt").read_bytes()))
    if meta["exit_code"] != 0:
        problems.append(f"sysup exit code {meta['exit_code']}")
    if meta["packages_before"] == meta["packages_after"]:
        problems.append("sysup did not upgrade")
    if not any("SKIP" in line and "snapshot" in line.lower() for line in text.splitlines()):
        problems.append("no SKIP pre-update snapshot step")
    return problems


SETUP = {  # extra packages
    "vm-snapper": "snapper",
    "vm-snapper-unconfigured": "snapper",
    "vm-explain": "snapper",
}


def scenario_explain(vm: Vm, out: Path) -> list[str]:
    """`?` before the update shows the snapshot and undo, and that plan is what runs."""
    vm.run("sudo snapper -c root create-config /")
    meta = run_scenario(vm, "audit-explain", out / "audit", track="tzdata iana-etc")
    problems = [f"audit: {p}" for p in common_problems(meta, out / "audit")]
    text = "\n".join(visible_lines((out / "audit" / "output.txt").read_bytes()))
    expected = (
        "        sudo snapper create -d 'dotdoctor pre-sysup' -t single -p",
        "        Undo: sudo snapper rollback",
        "DONE  Pre-update snapshot (snapper)",
    )
    problems += [f"missing: {line.strip()}" for line in expected if line not in text]
    if meta["packages_before"] == meta["packages_after"]:
        problems.append("the update did not run")
    return problems


RUNNERS = {
    "vm-audit": scenario_audit,
    "vm-kernel": scenario_kernel,
    "vm-snapper": scenario_snapper,
    "vm-snapper-unconfigured": scenario_snapper_unconfigured,
    "vm-explain": scenario_explain,
}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--scenario", action="append", choices=SCENARIOS)
    parser.add_argument("--cpus", type=int, default=2)
    parser.add_argument("--keep", action="store_true", help="keep each VM's disk")
    args = parser.parse_args()
    if not Path("/dev/kvm").exists():
        print("KVM is unavailable", file=sys.stderr)
        return 2
    fetch_image()
    key = CACHE / "id_ed25519"
    if not key.exists():
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
    out_root = CACHE / "out"
    shutil.rmtree(out_root, ignore_errors=True)
    shutil.rmtree(CACHE / "wheel", ignore_errors=True)
    wheel = build_wheel(CACHE / "wheel")
    failures = 0
    with seed_server((CACHE / "id_ed25519.pub").read_text().strip()) as seed_port:
        for name in args.scenario or SCENARIOS:
            out = out_root / name
            out.mkdir(parents=True)
            workdir = Path(tempfile.mkdtemp(prefix=f"{name}-", dir=CACHE))
            vm = Vm(workdir, args.cpus, seed_port)
            started = time.monotonic()
            try:
                vm.start()
                provision(vm, wheel, SETUP.get(name, ""))
                problems = RUNNERS[name](vm, out)
            except Exception as exc:  # report the failure and keep going
                problems = [f"harness: {exc}"]
            finally:
                vm.stop()
                shutil.copy(vm.console, out / "console.log")
                if not args.keep:
                    shutil.rmtree(workdir)
            failures += bool(problems)
            status = "FAIL" if problems else "ok  "
            print(f"  {status} {name:<11} sec={time.monotonic() - started:.0f}", flush=True)
            for problem in problems:
                print(f"         - {problem}", flush=True)
    print(f"\n{failures} failing scenario(s); outputs in {out_root}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
