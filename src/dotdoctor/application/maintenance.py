"""Regular maintenance checks. Audits never request privileges or run repairs."""

import json
import math
import os
import re
import shlex
import shutil
import subprocess
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from typing import Any
from xml.etree.ElementTree import ParseError  # nosec: B405

from dotdoctor.application.disk import _format_bytes
from dotdoctor.domain.config import DotDoctorConfig, TimerConfig
from dotdoctor.domain.context import ScanContext
from dotdoctor.domain.models import CheckResult, Severity
from dotdoctor.infrastructure.maintenance import (
    MaintenanceState,
    NewsRateLimited,
    ServiceJobFailed,
    SystemdUnavailable,
    cached_news,
    capture,
    fetch_news,
    last_full_upgrade_time,
    properties,
    read_json,
    service_completion_timestamp,
    systemd_running,
)

PACKAGE_RE = re.compile(r"^[a-zA-Z0-9@_+][a-zA-Z0-9@_.+\-]*$")
PREFLIGHT_IDS = frozenset(
    {
        "sys.keyring",
        "sys.news",
        "sys.backup",
        "sys.smart",
        "sys.btrfs",
        "sys.mounts",
        "sys.package-db",
    }
)
POSTFLIGHT_IDS = frozenset({"sys.security", "sys.rebuild", "sys.integrity", "sys.package-db"})
MAINTENANCE_CHECK_IDS = frozenset(PREFLIGHT_IDS | POSTFLIGHT_IDS | {"sys.timers", "sys.trim"})
# Weekly timer plus randomized delay, scheduling accuracy and a day of grace.
TRIM_MAX_AGE_DAYS = 8


def _result(
    cid: str, severity: Severity, message: str, remediation: str | None = None, **details: Any
) -> CheckResult:
    return CheckResult(
        check_id=cid, severity=severity, message=message, remediation=remediation, details=details
    )


def _published_after(item: dict[str, str], since: float | None) -> bool:
    """Whether a notice may postdate the last full upgrade; unknown dates count as newer."""
    if since is None or "published" not in item:
        return True
    try:
        return datetime.fromisoformat(item["published"]).timestamp() > since
    except ValueError:
        return True


def _permission_denied(path: str) -> bool:
    """Whether this user may not look up path, so it may exist without our seeing it."""
    try:
        os.lstat(path)
    except PermissionError:
        return True
    except OSError:
        return False
    return False


def timestamp(value: str | int | float) -> float:
    if isinstance(value, (int, float)):
        if isinstance(value, bool) or not math.isfinite(value):
            raise ValueError("invalid completion timestamp")
        return float(value)
    if not value or value in {"n/a", "0"}:
        raise ValueError("no completed execution recorded")
    val = value.strip()
    if val.startswith("@"):
        try:
            parsed = float(val[1:])
            if not math.isfinite(parsed):
                raise ValueError("invalid completion timestamp")
            return parsed
        except ValueError:
            raise ValueError(f"invalid completion timestamp: {value}") from None
    try:
        dt = datetime.fromisoformat(val.replace("Z", "+00:00"))
    except ValueError:
        result = capture(["date", "--date", val, "+%s"])
        if result.returncode:
            raise ValueError("invalid completion timestamp") from None
        return float(result.stdout.strip())
    if dt.tzinfo is None:
        raise ValueError("timestamp must include a timezone")
    return dt.timestamp()


def _age_days(value: str | int | float) -> float:
    age = (time.time() - timestamp(value)) / 86400
    if age < -5 / 1440:
        raise ValueError("completion timestamp is in the future")
    return max(0, age)


def service_succeeded(values: dict[str, str]) -> bool:
    return (
        values.get("Result") == "success"
        and values.get("ExecMainStatus") == "0"
        and values.get("ConditionResult") != "no"
        and values.get("AssertResult") != "no"
    )


def privileged(command: list[str]) -> list[str]:
    # Read-only audits may use cached sudo, but must never stop for a password.
    return command if os.geteuid() == 0 else ["sudo", "-n", *command]


def _devices(values: list[dict[str, Any]]) -> list[dict[str, Any]]:
    if not isinstance(values, list) or any(not isinstance(value, dict) for value in values):
        raise ValueError("invalid block device information")
    collected = []
    for value in values:
        collected.append(value)
        collected.extend(_devices(value.get("children", [])))
    return collected


def mounted_filesystems() -> list[dict[str, Any]]:
    data = read_json(
        ["findmnt", "--json", "--list", "--output", "TARGET,SOURCE,FSTYPE,OPTIONS,UUID"]
    )
    if not isinstance(data, dict) or not isinstance(data.get("filesystems"), list):
        raise ValueError("invalid mount information")
    return [fs for fs in data["filesystems"] if isinstance(fs, dict)]


NO_SYSTEMD = "systemd is not running"


def _first_line(exc: BaseException) -> str:
    """systemctl explains one failure over several lines; the first names it."""
    return next(
        (line.strip() for line in str(exc).splitlines() if line.strip()), type(exc).__name__
    )


class MaintenanceChecks:
    def __init__(self, config: DotDoctorConfig | None = None) -> None:
        self.config = config or DotDoctorConfig()
        self._cache_lock = threading.Lock()
        self._mounts_cache: list[dict[str, Any]] | None = None
        self._lsblk_cache: dict[str, Any] | None = None

    def _get_mounted_filesystems(self) -> list[dict[str, Any]]:
        with self._cache_lock:
            if self._mounts_cache is None:
                self._mounts_cache = mounted_filesystems()
            return self._mounts_cache

    def _get_lsblk_json(self) -> dict[str, Any]:
        with self._cache_lock:
            if self._lsblk_cache is None:
                data = read_json(
                    ["lsblk", "--json", "--bytes", "--output", "PATH,TYPE,DISC-MAX,MOUNTPOINTS"]
                )
                if not isinstance(data, dict):
                    data = {}
                self._lsblk_cache = data
            return self._lsblk_cache

    def registrations(
        self, context: ScanContext
    ) -> list[tuple[str, str, Callable[[], CheckResult]]]:
        checks: list[tuple[str, str, Callable[[], CheckResult]]] = []
        if shutil.which("pacman"):
            checks.extend(
                [
                    ("sys.keyring", "Package signing keys", self.keyring),
                    ("sys.news", "Arch upgrade notices", self.news),
                    ("sys.package-db", "Package database", self.package_database),
                    ("sys.integrity", "Installed package files", self.integrity),
                ]
            )
            if shutil.which("arch-audit"):
                checks.append(("sys.security", "Known package vulnerabilities", self.security))
            if shutil.which("checkrebuild"):
                checks.append(("sys.rebuild", "Package rebuilds", self.rebuild))
        if self.config.maintenance.backup is not None:
            checks.append(("sys.backup", "Backup freshness", self.backup))
        if shutil.which("systemctl"):
            checks.append(("sys.timers", "Scheduled maintenance", self.timers))
        if shutil.which("lsblk"):
            checks.append(("sys.trim", "SSD discard maintenance", self.trim))
            if shutil.which("smartctl"):
                checks.append(("sys.smart", "Storage health", self.smart))
        if shutil.which("findmnt"):
            if shutil.which("btrfs"):
                checks.append(("sys.btrfs", "Btrfs health and scrub", self.btrfs))
            checks.append(("sys.mounts", "Filesystem capacity", self.mounts))
        for cid, _, _ in checks:
            if cid not in MAINTENANCE_CHECK_IDS:
                raise ValueError(f"Unregistered maintenance check_id: {cid}")
        return [(cid, label, self._checked(cid, fn)) for cid, label, fn in checks]

    def _checked(self, cid: str, fn: Callable[[], CheckResult]) -> Callable[[], CheckResult]:
        def run() -> CheckResult:
            try:
                return fn()
            except (
                OSError,
                ValueError,
                TypeError,
                KeyError,
                AttributeError,
                subprocess.SubprocessError,
                ParseError,
            ) as exc:
                backup = self.config.maintenance.backup
                return _result(
                    cid,
                    Severity.WARN,
                    f"not verified: {str(exc)[:160]}",
                    verified=False,
                    blocks_upgrade=bool(
                        cid == "sys.backup" and backup and backup.required_before_upgrade
                    ),
                )

        return run

    def run(self, context: ScanContext, ids: frozenset[str]) -> list[CheckResult]:
        disabled = {cid.replace(":", ".") for cid in self.config.disabled_checks}
        selected = [
            (cid, fn)
            for cid, _, fn in self.registrations(context)
            if cid in ids and cid not in disabled
        ]
        if not selected:
            return []
        if len(selected) == 1:
            return [selected[0][1]()]

        with ThreadPoolExecutor(max_workers=len(selected)) as executor:
            futures = [executor.submit(fn) for _, fn in selected]
            return [future.result() for future in futures]

    def keyring(self) -> CheckResult:
        cid = "sys.keyring"
        packages = self.config.maintenance.keyring_packages
        if not packages or any(not PACKAGE_RE.fullmatch(p) for p in packages):
            return _result(
                cid, Severity.WARN, "configure valid keyring package names", verified=False
            )
        res = capture(["pacman", "-Q", "--", *packages])
        if res.returncode:
            return _result(
                cid,
                Severity.FAIL,
                "required keyring package is missing",
                f"sudo pacman -Sy {shlex.join(packages)} && sudo pacman -Su",
                blocks_upgrade=True,
            )
        files = capture(["pacman", "-Qk", "--", *packages])
        if files.returncode:
            return _result(
                cid,
                Severity.FAIL,
                "keyring files could not be verified",
                f"sudo pacman -Sy {shlex.join(packages)} && sudo pacman -Su",
                blocks_upgrade=True,
            )
        return _result(
            cid,
            Severity.PASS,
            "keyring package files present",
            keyrings=packages,
            signatures_verified=False,
        )

    def news(self) -> CheckResult:
        seen = MaintenanceState().read().get("news", [])
        # Notices published before the last -Syu were for that upgrade, already done.
        since = last_full_upgrade_time()
        try:
            feed, fetched_at = cached_news(fetch_news)
        except NewsRateLimited:
            return _result(
                "sys.news",
                Severity.SKIP,
                "Arch news server is rate-limiting requests",
                verified=False,
            )
        except (ValueError, OSError):
            return _result(
                "sys.news",
                Severity.SKIP,
                "Arch news could not be retrieved",
                verified=False,
            )
        items = [item for item in feed if item["url"] not in seen and _published_after(item, since)]
        # A saved copy says when it was fetched, in JSON and -v.
        cached: dict[str, str] = {}
        if fetched_at is not None:
            cached["feed_fetched_at"] = datetime.fromtimestamp(fetched_at, UTC).isoformat()
        if items:
            return _result(
                "sys.news",
                Severity.WARN,
                f"{len(items)} unread Arch upgrade notice" + ("s" if len(items) != 1 else ""),
                "https://archlinux.org/news/",
                notices=items,
                items=[f"{item['title']} {item['url']}" for item in items],
                requires_review=True,
                **cached,
            )
        if since is not None:
            return _result(
                "sys.news", Severity.PASS, "no Arch notices since the last full upgrade", **cached
            )
        return _result("sys.news", Severity.PASS, "current Arch notices acknowledged", **cached)

    def backup(self) -> CheckResult:
        cid = "sys.backup"
        config = self.config.maintenance.backup
        if config is None:
            return _result(
                cid,
                Severity.SKIP,
                "backup monitoring is not configured",
                verified=False,
            )
        if (
            not isinstance(config.status_command, list)
            or not config.status_command
            or not all(isinstance(arg, str) and arg.strip() for arg in config.status_command)
        ):
            return _result(
                cid,
                Severity.WARN,
                "backup status_command must be a non-empty list of non-empty strings",
                verified=False,
                blocks_upgrade=config.required_before_upgrade,
            )
        if os.geteuid() == 0:
            return _result(
                cid,
                Severity.WARN,
                "backup status_command skipped when running with root privileges (sudo)",
                remediation=(
                    "verify backup freshness as regular user or disable required_before_upgrade"
                ),
                verified=False,
                blocks_upgrade=config.required_before_upgrade,
            )
        service = properties(config.service, config.scope)
        info = read_json(config.status_command)
        if (
            not isinstance(info, dict)
            or "completed_at" not in info
            or info.get("verified") is not True
        ):
            return _result(
                cid,
                Severity.WARN,
                "backup adapter has not verified a completed copy",
                verified=False,
                blocks_upgrade=config.required_before_upgrade,
            )
        age = _age_days(info["completed_at"])
        healthy = service_succeeded(service)
        details: dict[str, Any] = dict(
            service=config.service,
            scope=config.scope,
            age_days=round(age, 2),
            verified=True,
            blocks_upgrade=config.required_before_upgrade,
        )
        if not healthy or age > config.max_age_days:
            reason = (
                "last backup job failed"
                if not healthy
                else f"last verified backup is {age:.1f} days old"
            )
            return _result(
                cid,
                Severity.WARN,
                reason,
                shlex.join(self.service_command(config.service, config.scope)),
                **details,
            )
        details["blocks_upgrade"] = False
        return _result(
            cid, Severity.PASS, f"verified backup completed {age:.1f} days ago", **details
        )

    @staticmethod
    def service_command(unit: str, scope: str) -> list[str]:
        return (["systemctl", "--user"] if scope == "user" else ["sudo", "systemctl"]) + [
            "start",
            unit,
        ]

    def expected_timers(self) -> dict[tuple[str, str], TimerConfig]:
        defaults = [TimerConfig(unit="systemd-tmpfiles-clean.timer", max_age_days=7)]
        if (
            shutil.which("pacman")
            and "archlinux-keyring" in self.config.maintenance.keyring_packages
        ):
            defaults.append(TimerConfig(unit="archlinux-keyring-wkd-sync.timer", max_age_days=15))
        return {(cfg.unit, cfg.scope): cfg for cfg in [*defaults, *self.config.maintenance.timers]}

    def _timer_overdue(self, config: TimerConfig, timer: dict[str, str], age: float) -> bool:
        if age <= config.max_age_days:
            return False
        # A reboot can reschedule the randomized weekly run. Allow one extra
        # week at most, never extending an explicit user freshness limit.
        if (
            config.unit != "archlinux-keyring-wkd-sync.timer"
            or config.scope != "system"
            or config in self.config.maintenance.timers
            or timer.get("ActiveState") != "active"
            or age >= config.max_age_days + 7
        ):
            return True
        try:
            remaining = timestamp(timer.get("NextElapseUSecRealtime", "")) - time.time()
        except ValueError:
            return True
        return not (
            0 < remaining <= 7 * 86400 and age + remaining / 86400 <= config.max_age_days + 7
        )

    def timers(self) -> CheckResult:
        if not systemd_running():
            return _result("sys.timers", Severity.SKIP, NO_SYSTEMD, verified=False, timers=[])
        configs = self.expected_timers()
        issues: list[str] = []
        unverified: list[str] = []
        unreadable: list[str] = []
        repairs: list[dict[str, str]] = []
        for config in configs.values():
            try:
                timer = properties(config.unit, config.scope, timer=True)
                target = {"unit": config.unit, "scope": config.scope}
                if timer.get("ActiveState") in {"inactive", "failed"}:
                    issues.append(f"{config.unit}: expected timer is {timer['ActiveState']}")
                    if timer.get("UnitFileState") in {
                        "static",
                        "enabled",
                        "enabled-runtime",
                        "generated",
                        "indirect",
                    }:
                        repairs.append({**target, "action": "start"})
                    else:
                        repairs.append(target)
                elif timer.get("ActiveState") != "active":
                    issues.append(f"{config.unit}: expected timer is not active")
                trigger = timer.get("Triggers", "").split()
                if not trigger:
                    raise ValueError("no triggered service")
                service = properties(trigger[0], config.scope)
                # Never offer to start an unrelated or ambiguous trigger.
                can_run = (
                    timer.get("ActiveState") == "active"
                    and trigger == [config.unit.removesuffix(".timer") + ".service"]
                    and service.get("ActiveState") in {"inactive", "failed"}
                )
                retry = {**target, "action": "run"}
                completed: float | None = None
                if (
                    service.get("ActiveState") == "failed"
                    or service.get("Result") not in {None, "success"}
                    or service.get("ExecMainStatus") not in {None, "0"}
                ):
                    if can_run:
                        repairs.append(retry)
                    issues.append(
                        f"{config.unit}: last job failed "
                        f"(Result={service.get('Result', 'unknown')}, "
                        f"exit={service.get('ExecMainStatus', 'unknown')})"
                    )
                elif service.get("AssertResult") == "no" and service.get(
                    "AssertTimestamp", ""
                ) not in {"", "n/a", "0"}:
                    issues.append(f"{config.unit}: service assertion failed; job did not run")
                elif service.get("ConditionResult") == "no" and service.get(
                    "ConditionTimestamp", ""
                ) not in {"", "n/a", "0"}:
                    unverified.append(f"{config.unit}: service skipped by condition")
                elif service.get("ActiveState") in {"active", "activating", "deactivating"}:
                    unverified.append(f"{config.unit}: service execution in progress")
                elif service.get("ExecMainExitTimestamp", "") in {"", "n/a", "0"}:
                    if service.get("ActiveState") == "inactive" and all(
                        service.get(name, "") in {"", "n/a", "0"}
                        for name in ("ConditionTimestamp", "AssertTimestamp")
                    ):
                        try:
                            completed = service_completion_timestamp(trigger[0], config.scope)
                        except ServiceJobFailed as exc:
                            if can_run:
                                repairs.append(retry)
                            issues.append(f"{config.unit}: {exc}")
                            continue
                        except (OSError, ValueError, subprocess.SubprocessError) as exc:
                            unverified.append(
                                f"{config.unit}: completion history unavailable ({exc})"
                            )
                            continue
                    if completed is None:
                        unverified.append(f"{config.unit}: completion history unavailable")
                    elif (
                        timer.get("LastTriggerUSec", "") not in {"", "n/a", "0"}
                        and timestamp(timer["LastTriggerUSec"]) > completed
                    ):
                        unverified.append(
                            f"{config.unit}: latest trigger has no verified completion"
                        )
                        completed = None
                elif service.get("AssertResult") == "no":
                    unverified.append(f"{config.unit}: assertion result has no execution timestamp")
                elif service.get("ConditionResult") == "no":
                    unverified.append(
                        f"{config.unit}: service skipped by condition; last success is not verified"
                    )
                elif not service_succeeded(service):
                    unverified.append(f"{config.unit}: last job success is not verified")
                else:
                    completed = timestamp(service["ExecMainExitTimestamp"])
                if completed is not None:
                    age = _age_days(completed)
                    if self._timer_overdue(config, timer, age):
                        if can_run:
                            repairs.append(retry)
                        issues.append(f"{config.unit}: last success {age:.1f} days ago")
            except (SystemdUnavailable, OSError, subprocess.SubprocessError) as exc:
                # systemctl failed: nothing about this timer is known, so it is no finding.
                unreadable.append(f"{config.unit}: {_first_line(exc)}")
            except ValueError as exc:
                issues.append(f"{config.unit}: {exc}")
        if issues:
            return _result(
                "sys.timers",
                Severity.WARN,
                f"{len(issues)} scheduled maintenance finding" + ("s" if len(issues) != 1 else ""),
                "dotdoctor --fix" if repairs else "systemctl list-timers --all",
                items=issues,
                timers=repairs,
                unverified_jobs=[*unreadable, *unverified],
            )
        if unreadable:
            return _result(
                "sys.timers",
                Severity.WARN,
                "expected timers not verified (systemctl failed)",
                "systemctl list-timers --all",
                items=[*unreadable, *unverified],
                timers=[],
                verified=False,
            )
        if unverified:
            return _result(
                "sys.timers",
                Severity.SKIP,
                "expected timers active; job completion not verified",
                items=unverified,
                timers=[],
                verified=False,
            )
        return _result(
            "sys.timers", Severity.PASS, "expected timers and their latest jobs succeeded"
        )

    def trim(self) -> CheckResult:
        cid = "sys.trim"
        data = self._get_lsblk_json()
        if not isinstance(data, dict) or "blockdevices" not in data:
            raise ValueError("block device information unavailable")
        devices = _devices(data["blockdevices"])
        mounts = {
            m
            for d in devices
            if int(d.get("disc-max") or 0) > 0
            for m in (d.get("mountpoints") or [])
            # Only real paths: lsblk marks swap "[SWAP]", which fstrim never trims.
            if m and m.startswith("/")
        }
        if not mounts:
            return _result(
                cid, Severity.PASS, "no mounted discard-capable devices detected", applicable=False
            )
        fs = self._get_mounted_filesystems()
        continuous = {
            m["target"]
            for m in fs
            if any(
                o in {"discard", "discard=async", "discard=sync"}
                for o in m.get("options", "").split(",")
            )
        }
        if mounts.issubset(continuous):
            return _result(cid, Severity.PASS, "continuous discard enabled on applicable mounts")

        def unverified(reason: str) -> CheckResult:
            return _result(
                cid,
                Severity.SKIP,
                reason,
                verified=False,
                actionable=False,
                mounts=sorted(mounts - continuous),
            )

        def finding(reason: str, **details: Any) -> CheckResult:
            return _result(
                cid,
                Severity.WARN,
                reason,
                "sudo systemctl enable --now fstrim.timer && sudo systemctl start fstrim.service",
                actionable=True,
                mounts=sorted(mounts - continuous),
                **details,
            )

        if not systemd_running():
            return unverified(NO_SYSTEMD)
        try:
            timer = properties("fstrim.timer", timer=True)
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            return unverified(f"TRIM schedule could not be verified: {_first_line(exc)}")
        if timer.get("ActiveState") in {"inactive", "failed"}:
            return finding(f"periodic TRIM timer is {timer['ActiveState']}")
        if timer.get("ActiveState") != "active":
            return unverified("periodic TRIM timer state is not verified")

        try:
            service = properties("fstrim.service")
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            return unverified(f"TRIM service could not be verified: {_first_line(exc)}")
        if service.get("ActiveState") in {"active", "activating", "deactivating"}:
            return unverified("TRIM execution is in progress")
        if (
            service.get("ActiveState") == "failed"
            or service.get("Result") not in {None, "success"}
            or service.get("ExecMainStatus") not in {None, "0"}
        ):
            return finding(
                "last TRIM job failed "
                f"(Result={service.get('Result', 'unknown')}, "
                f"exit={service.get('ExecMainStatus', 'unknown')})"
            )
        if service.get("AssertResult") == "no" and service.get("AssertTimestamp", "") not in {
            "",
            "n/a",
            "0",
        }:
            return _result(
                cid,
                Severity.WARN,
                "TRIM service assertion failed; job did not run",
                "systemctl status fstrim.service",
                actionable=False,
            )
        if service.get("ConditionResult") == "no" and service.get("ConditionTimestamp", "") not in {
            "",
            "n/a",
            "0",
        }:
            return unverified("TRIM job was skipped by its execution conditions")

        completed: float | None
        try:
            completed_value = service.get("ExecMainExitTimestamp", "")
            if completed_value not in {"", "n/a", "0"}:
                if not service_succeeded(service):
                    return unverified("last TRIM job success is not verified")
                completed = timestamp(completed_value)
                source = "systemd"
            elif service.get("ActiveState") == "inactive":
                completed = service_completion_timestamp("fstrim.service")
                source = "journal"
            else:
                return unverified("TRIM service state is not verified")
            if completed is None:
                return unverified("TRIM completion history is unavailable")
            triggered = timer.get("LastTriggerUSec", "")
            if triggered not in {"", "n/a", "0"} and timestamp(triggered) > completed:
                return unverified("latest scheduled TRIM has no verified completion")
            age = _age_days(completed)
        except ServiceJobFailed:
            return finding("last recorded TRIM job failed")
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            return unverified(f"TRIM completion history could not be verified: {_first_line(exc)}")
        details: dict[str, Any] = {
            "verified": True,
            "last_success": completed,
            "age_days": age,
            "completion_source": source,
            "max_age_days": TRIM_MAX_AGE_DAYS,
        }
        if age > TRIM_MAX_AGE_DAYS:
            return finding(f"last verified TRIM was {age:.1f} days ago", **details)
        return _result(cid, Severity.PASS, f"periodic TRIM succeeded {age:.1f} days ago", **details)

    def smart(self) -> CheckResult:
        cid = "sys.smart"
        if not shutil.which("smartctl"):
            return _result(
                cid,
                Severity.WARN,
                "smartctl not installed; disk health not verified",
                "sudo pacman -Syu smartmontools",
                verified=False,
            )
        data = self._get_lsblk_json()
        disks = [
            d["path"]
            for d in _devices(data.get("blockdevices", []))
            if d.get("type") == "disk"
            and d.get("path")
            and not os.path.basename(str(d["path"])).startswith(("zram", "loop", "ram"))
        ]
        issues: list[str] = []
        critical = False
        if not disks:
            return _result(
                cid,
                Severity.WARN,
                "no physical disks detected; health not verified",
                verified=False,
            )
        for disk in dict.fromkeys(disks):
            result = capture(privileged(["smartctl", "-x", "-j", "-n", "standby,3", disk]), 20)
            try:
                report = json.loads(result.stdout)
            except ValueError:
                issues.append(
                    f"{disk}: SMART unavailable (permission, sleeping disk, or unsupported device)"
                )
                continue
            if result.returncode & 7 or not isinstance(
                report.get("smart_status", {}).get("passed"), bool
            ):
                issues.append(f"{disk}: SMART status could not be verified")
                continue
            nvme = report.get("nvme_smart_health_information_log", {})
            if report["smart_status"]["passed"] is False or int(nvme.get("critical_warning", 0)):
                critical = True
                issues.append(f"{disk}: current SMART health failure")
            elif result.returncode & 248 or int(nvme.get("media_errors", 0)):
                issues.append(f"{disk}: SMART error history requires review")
            attributes = report.get("ata_smart_attributes", {}).get("table", [])
            if any(
                a.get("id") in {197, 198} and a.get("raw", {}).get("value", 0) > 0
                for a in attributes
            ):
                critical = True
                issues.append(f"{disk}: pending or uncorrectable sectors")
        if issues:
            has_hardware_issues = critical or any(
                "history" in i or "failure" in i or "sectors" in i for i in issues
            )
            remediation = (
                "back up data and inspect the affected device"
                if has_hardware_issues
                else "sudo smartctl -x <device>"
            )
            return _result(
                cid,
                Severity.FAIL if critical else Severity.WARN,
                f"{len(issues)} disk health findings",
                remediation,
                items=issues,
                blocks_upgrade=critical,
                verified=False,
            )
        return _result(
            cid,
            Severity.PASS,
            f"SMART health checked on {len(set(disks))} devices",
            verified=True,
            blocks_upgrade=False,
        )

    def btrfs(self) -> CheckResult:
        cid = "sys.btrfs"
        filesystems = [fs for fs in self._get_mounted_filesystems() if fs.get("fstype") == "btrfs"]
        if not filesystems:
            return _result(cid, Severity.PASS, "no mounted Btrfs filesystems", applicable=False)
        if not shutil.which("btrfs"):
            return _result(
                cid,
                Severity.WARN,
                "btrfs tools missing; scrub and errors not verified",
                "sudo pacman -Syu btrfs-progs",
                verified=False,
            )
        issues: list[str] = []
        # What btrfs could not tell (no privileges, unknown output) is not a finding.
        unverified: list[str] = []
        due: list[str] = []
        seen: set[str] = set()
        critical = False
        for fs in filesystems:
            identity = fs.get("uuid") or fs["source"].split("[")[0]
            if identity in seen:
                continue
            seen.add(identity)
            target = fs["target"]
            stats = capture(privileged(["btrfs", "device", "stats", target]))
            if stats.returncode:
                unverified.append(f"{target}: device statistics unavailable")
                continue
            counters = re.findall(
                r"\.(?:write_io_errs|read_io_errs|flush_io_errs|corruption_errs|generation_errs)\s+(\d+)",
                stats.stdout,
            )
            if not counters:
                unverified.append(f"{target}: device statistics could not be parsed")
                continue
            if any(int(n) > 0 for n in counters):
                issues.append(f"{target}: cumulative device errors; inspect before another scrub")
                continue
            scrub = capture(privileged(["btrfs", "scrub", "status", "-R", target]))
            output = scrub.stdout
            if "no stats available" in (output + scrub.stderr).lower():
                issues.append(f"{target}: no completed scrub recorded")
                due.append(target)
                continue
            if scrub.returncode and "no stats available" not in (output + scrub.stderr).lower():
                unverified.append(f"{target}: scrub status unavailable")
                continue
            uncorrectable = re.search(r"uncorrectable(?:_errors)?\s*:\s*(\d+)", output, re.I)
            if uncorrectable and int(uncorrectable[1]) > 0:
                critical = True
                issues.append(f"{target}: uncorrectable scrub errors")
                continue
            if not uncorrectable:
                unverified.append(f"{target}: scrub error counters could not be verified")
                continue
            corrected = re.search(r"corrected(?:_errors)?\s*:\s*(\d+)", output, re.I)
            if corrected and int(corrected[1]) > 0:
                issues.append(f"{target}: scrub corrected errors; inspect device health")
                continue
            if re.search(r"(?:status:\s*running|status:\s*paused|running for)", output, re.I):
                issues.append(f"{target}: scrub has not completed")
                continue
            started = re.search(r"(?:scrub started at|scrub started:)\s*(.+)", output, re.I)
            if not started or not re.search(r"finished", output, re.I):
                issues.append(f"{target}: no completed scrub recorded")
                due.append(target)
            elif _age_days(started[1].strip()) > self.config.maintenance.scrub_max_age_days:
                issues.append(f"{target}: scrub is overdue")
                due.append(target)
        if issues:
            return _result(
                cid,
                Severity.FAIL if critical else Severity.WARN,
                f"{len(issues)} Btrfs findings",
                f"sudo btrfs scrub start {due[0]}"
                if due and not critical
                else f"sudo btrfs device stats {issues[0].split(': ', 1)[0]}",
                items=issues,
                unverified=unverified,
                scrub_targets=due if not critical else [],
                blocks_upgrade=critical,
            )
        if unverified:
            target = unverified[0].split(": ", 1)[0]
            return _result(
                cid,
                Severity.WARN,
                "Btrfs errors and scrubs not verified"
                + (" (root privileges required)" if os.geteuid() != 0 else ""),
                f"sudo btrfs device stats {target}; sudo btrfs scrub status {target}",
                items=unverified,
                scrub_targets=[],
                verified=False,
            )
        return _result(
            cid, Severity.PASS, f"{len(seen)} Btrfs filesystems have recent completed scrubs"
        )

    def mounts(self) -> CheckResult:
        targets = {"/", "/home", "/var", "/boot", "/boot/efi", "/efi"}
        issues = []
        critical = False
        filesystems = self._get_mounted_filesystems()
        if not any(fs.get("target") == "/" for fs in filesystems):
            raise ValueError("root mount information unavailable")
        for fs in filesystems:
            if fs.get("target") not in targets:
                continue
            target = fs["target"]
            values = os.statvfs(target)
            available = values.f_bavail * values.f_frsize
            total = getattr(values, "f_blocks", 0) * values.f_frsize
            if target in {"/", "/home", "/var"}:
                minimum = 500 * 1024**2
            elif target in {"/boot/efi", "/efi"} or (0 < total < 256 * 1024**2):
                minimum = (
                    min(15 * 1024**2, max(5 * 1024**2, int(total * 0.10)))
                    if total > 0
                    else 15 * 1024**2
                )
            else:
                minimum = 50 * 1024**2
            if "ro" in fs.get("options", "").split(","):
                critical = True
                issues.append(f"{target}: read-only filesystem")
            if available < minimum:
                critical = True
                issues.append(
                    f"{target}: critically low available space "
                    f"({_format_bytes(available)} free, minimum {_format_bytes(minimum)})"
                )
            if values.f_files and values.f_favail / values.f_files < 0.01:
                issues.append(f"{target}: fewer than 1% free inodes")
                critical |= values.f_favail == 0
        if issues:
            return _result(
                "sys.mounts",
                Severity.FAIL if critical else Severity.WARN,
                f"{len(issues)} filesystem capacity findings",
                "df -h; df -i",
                items=issues,
                blocks_upgrade=critical,
            )
        return _result("sys.mounts", Severity.PASS, "system mounts have available space and inodes")

    def security(self) -> CheckResult:
        cid = "sys.security"
        if not shutil.which("arch-audit"):
            return _result(
                cid,
                Severity.WARN,
                "arch-audit not installed; advisories not checked",
                "sudo pacman -Syu arch-audit",
                verified=False,
            )
        result = capture(["arch-audit", "--color", "never", "--format", "%n\t%s\t%v\t%c"], 30)
        if result.returncode:
            raise ValueError(result.stderr.strip() or "security audit failed")
        data = []
        for line in result.stdout.splitlines():
            if not line.strip():
                continue
            fields = line.split("\t", 3)
            if len(fields) != 4 or not PACKAGE_RE.fullmatch(fields[0]):
                raise ValueError("unsupported security audit output")
            data.append(
                dict(
                    package=fields[0],
                    severity=fields[1],
                    fixed_version=fields[2].strip(),
                    cves=fields[3],
                )
            )
        if data:
            outdated = [entry["package"] for entry in data if entry["fixed_version"]]
            unresolved = [entry["package"] for entry in data if not entry["fixed_version"]]
            noun = "package" if len(data) == 1 else "packages"
            if not outdated:
                message = f"{len(data)} {noun} with unresolved security advisories"
            elif unresolved:
                message = (
                    f"{len(data)} {noun} with security advisories "
                    f"({len(outdated)} below fixed versions)"
                )
            else:
                message = f"{len(data)} {noun} below advisory fixed versions"
            unspecified = "not specified by tracker; needs review"
            return _result(
                cid,
                Severity.FAIL if outdated else Severity.SKIP,
                message,
                "arch-audit -c",
                advisories=data,
                items=[
                    f"{entry['package']}: {entry['severity']} {entry['cves']}; "
                    f"fixed version: {entry['fixed_version'] or unspecified}"
                    for entry in data
                ],
                outdated_packages=outdated,
                unresolved_packages=unresolved,
                blocks_upgrade=False,
                verified=not unresolved,
                coverage="Arch Security Tracker; excludes AUR and Flatpak",
            )
        return _result(
            cid,
            Severity.PASS,
            "no known vulnerabilities in Arch Security Tracker coverage",
            verified=True,
            coverage="Arch Security Tracker; excludes AUR and Flatpak",
        )

    def package_database(self) -> CheckResult:
        result = capture(["pacman", "-Dk"], 30)
        if result.returncode:
            return _result(
                "sys.package-db",
                Severity.FAIL,
                "package database is inconsistent or inaccessible",
                "pacman -Dk",
                items=(result.stdout + result.stderr).splitlines()[-10:],
                blocks_upgrade=True,
            )
        return _result("sys.package-db", Severity.PASS, "local package database is consistent")

    def integrity(self) -> CheckResult:
        result = capture(["pacman", "-Qkq"], self.config.maintenance.integrity_timeout_seconds)
        # pacman -Qkq lists a file it may not stat (in a 750 directory, as a normal user)
        # exactly like a missing one, and -q hides the warning that tells them apart.
        reported = [line for line in result.stdout.splitlines() if line.strip()]
        unreadable = {line for line in reported if _permission_denied(line.partition(" ")[2])}
        lines = [line for line in reported if line not in unreadable]
        extra: dict[str, Any] = {"unreadable_files": len(unreadable)} if unreadable else {}
        packages = sorted(
            {
                line.split()[0]
                for line in lines
                if len(line.split()) >= 2 and PACKAGE_RE.fullmatch(line.split()[0])
            }
        )
        if result.returncode and not packages and not unreadable:
            raise ValueError(result.stderr.strip() or "package file check failed")
        if packages:
            # Limit auto-reinstallation to native packages, without guessing foreign provenance.
            native = capture(["pacman", "-Qnq", "--", *packages])
            packages_set = set(packages)
            official = [p for p in native.stdout.splitlines() if p in packages_set]
            return _result(
                "sys.integrity",
                Severity.FAIL,
                f"{len(packages)} packages have missing files",
                "dotdoctor --fix",
                packages=packages,
                reinstall_packages=official,
                items=lines[:20],
                blocks_upgrade=False,
                **extra,
            )
        note = f"; {len(unreadable)} not readable without root" if unreadable else ""
        return _result(
            "sys.integrity",
            Severity.PASS,
            f"package files present (contents not hashed{note})",
            **extra,
        )

    def rebuild(self) -> CheckResult:
        cid = "sys.rebuild"
        foreign = capture(["pacman", "-Qmq"])
        if foreign.returncode == 1 and not foreign.stdout.strip() and not foreign.stderr.strip():
            return _result(cid, Severity.PASS, "no foreign packages require rebuild checks")
        if foreign.returncode:
            raise ValueError("foreign package list unavailable")
        if not foreign.stdout.strip():
            return _result(cid, Severity.PASS, "no foreign packages require rebuild checks")
        if not shutil.which("checkrebuild"):
            return _result(
                cid,
                Severity.WARN,
                "checkrebuild not installed; foreign package compatibility not verified",
                "sudo pacman -Syu rebuild-detector",
                verified=False,
            )
        result = capture(["checkrebuild"], 60)
        if result.returncode:
            raise ValueError(result.stderr.strip() or "rebuild check failed")
        entries = [line.strip() for line in result.stdout.splitlines() if line.strip()]
        foreign_set = {line.strip() for line in foreign.stdout.splitlines() if line.strip()}
        candidates: list[str] = []
        for line in entries:
            parts = line.split()
            if not parts:
                continue
            pkg = (
                parts[1]
                if len(parts) >= 2 and parts[0] in {"foreign", "ldd", "python", "perl"}
                else parts[0]
            )
            if PACKAGE_RE.fullmatch(pkg) and pkg in foreign_set and pkg not in candidates:
                candidates.append(pkg)
        if entries:
            return _result(
                cid,
                Severity.WARN,
                f"{len(entries)} foreign package compatibility findings",
                "checkrebuild -v",
                items=entries,
                rebuild_packages=candidates,
                blocks_upgrade=False,
            )
        return _result(cid, Severity.PASS, "no foreign package rebuild findings")
