"""Bounded, non-interactive readers used by maintenance checks."""

import json
import math
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from contextlib import suppress
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any
from xml.etree import ElementTree  # nosec: B405

from dotdoctor import __version__
from dotdoctor.infrastructure.audit_processes import capture as capture_command
from dotdoctor.infrastructure.audit_processes import current_session

NEWS_URL = "https://archlinux.org/feeds/news/"
# Successful fetches finish within one or two seconds. A connection that stalls (for
# example a TLS handshake that never completes) only ends in "could not be
# retrieved", so give up early instead of holding the whole audit for it.
NEWS_TIMEOUT_SECONDS = 3
# archlinux.org answers repeated feed requests with 429, and news appears a few
# times a month: reuse a fetched feed for half an hour, and when a fetch fails,
# fall back to one from the last day.
NEWS_FRESH_SECONDS = 30 * 60
NEWS_FALLBACK_SECONDS = 24 * 3600
NEWS_RATE_LIMITED_EXIT = 3


class NewsRateLimited(ValueError):
    """archlinux.org refused the feed with 429 Too Many Requests."""


# Stable systemd MESSAGE_IDs: completion, failure, skipped job and new start.
# Query all outcomes so an older success cannot hide a later unsuccessful run.
UNIT_SUCCESS = "7ad2d189f7e94e70a38c781354912448"
UNIT_FAILURES = {"d9b373ed55a64feb8242e02dbe79a49c", "be02cf6855d2428ba40df7e9d022f03d"}
UNIT_OUTCOMES = (
    UNIT_SUCCESS,
    "d9b373ed55a64feb8242e02dbe79a49c",  # UNIT_FAILURE_RESULT
    "be02cf6855d2428ba40df7e9d022f03d",  # UNIT_FAILED
    "0e4284a0caca4bfc81c0bb6786972673",  # UNIT_SKIPPED
    "7d4958e842da4a758f6c1cdc7b36dcc5",  # UNIT_STARTING
)


class ServiceJobFailed(ValueError):
    """The latest relevant manager event records a failed service job."""


def capture(
    command: list[str], timeout: int = 15, extra_env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    return capture_command(command, timeout, env={**os.environ, "LC_ALL": "C", **(extra_env or {})})


def read_json(command: list[str], timeout: int = 15) -> Any:
    result = capture(command, timeout)
    if result.returncode:
        raise ValueError(result.stderr.strip() or f"command exited with {result.returncode}")
    return json.loads(result.stdout)


class SystemdUnavailable(ValueError):
    """systemctl itself failed, so no unit state was read."""


def systemd_running() -> bool:
    """Report whether systemd is the init system, as sd_booted(3) decides it."""
    return os.path.isdir("/run/systemd/system")


def user_manager_command() -> list[str] | None:
    """Return the systemctl prefix for the invoking user's manager.

    Root has no user manager of its own: under sudo, reach the invoking user's
    manager instead; logged in as root, there is none to check.
    """
    if os.geteuid() != 0:
        return ["systemctl", "--user"]
    sudo_user = os.environ.get("SUDO_USER")
    if sudo_user in (None, "", "root"):
        return None
    return ["systemctl", "--user", f"--machine={sudo_user}@.host"]


def properties(unit: str, scope: str = "system", timer: bool = False) -> dict[str, str]:
    names = [
        "LoadState",
        "ActiveState",
        "Result",
        "ExecMainStatus",
        "ExecMainExitTimestamp",
        "ConditionResult",
        "AssertResult",
        "ConditionTimestamp",
        "AssertTimestamp",
    ]
    if timer:
        names += ["LastTriggerUSec", "NextElapseUSecRealtime", "Triggers", "UnitFileState"]
    args = ["systemctl"] + (["--user"] if scope == "user" else [])
    result = capture(
        [*args, "show", unit, "--timestamp=unix", *[f"--property={name}" for name in names]]
    )
    if result.returncode:
        raise SystemdUnavailable(result.stderr.strip() or "systemd properties unavailable")
    values = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
    if values.get("LoadState") != "loaded":
        raise ValueError(f"{unit} is not loaded")
    return values


def service_completion_timestamp(unit: str, scope: str = "system") -> float | None:
    """Recover a completed execution after systemd unloads an inactive service.

    Only a manager's successful deactivation counts, never a start/trigger event.
    No sudo is requested; missing or unreadable history stays unverified.
    """
    field = "USER_UNIT" if scope == "user" else "UNIT"
    owner = f"_UID={os.getuid()}" if scope == "user" else "_PID=1"
    result = capture(
        [
            "journalctl",
            "--no-pager",
            "--output=json",
            "--lines=1",
            f"{field}={unit}",
            owner,
            "SYSLOG_IDENTIFIER=systemd",
            *[f"MESSAGE_ID={value}" for value in UNIT_OUTCOMES],
        ]
    )
    if result.returncode:
        raise ValueError("service completion journal is unavailable")
    if not result.stdout.strip():
        return None
    record = json.loads(result.stdout)
    if not isinstance(record, dict):
        raise ValueError("invalid service completion journal")
    if record.get(field) != unit or record.get("MESSAGE_ID") not in {UNIT_SUCCESS, *UNIT_FAILURES}:
        return None
    if (
        record.get("SYSLOG_IDENTIFIER") != "systemd"
        or record.get(owner.split("=")[0]) != owner.split("=")[1]
    ):
        raise ValueError("invalid service completion journal source")
    value = record.get("__REALTIME_TIMESTAMP", "")
    if not isinstance(value, str) or not value.isdigit():
        raise ValueError("invalid service completion journal timestamp")
    if record["MESSAGE_ID"] in UNIT_FAILURES:
        raise ServiceJobFailed("last recorded service job failed")
    return int(value) / 1_000_000


PACMAN_LOG = Path("/var/log/pacman.log")
_FULL_UPGRADE_RE = re.compile(r"^\[([^\]]+)\] \[PACMAN\] starting full system upgrade$")
_PACMAN_LOG_TAIL = 2 * 1024 * 1024


def last_full_upgrade_time(pacman_log: Path = PACMAN_LOG) -> float | None:
    """When pacman last started a full system upgrade that completed, or None.

    pacman logs "starting full system upgrade" before its own question, so a
    declined -Syu leaves the same line as an accepted one; so does an upgrade with
    nothing to do. Only an upgrade whose transaction completed, before pacman ran
    another command, counts. Without one, an earlier upgrade counts instead, which
    can only show more news, never hide it.
    """
    try:
        with pacman_log.open("rb") as stream:
            stream.seek(max(0, pacman_log.stat().st_size - _PACMAN_LOG_TAIL))
            tail = stream.read().decode("utf-8", errors="replace")
    except OSError:
        return None
    started: str | None = None
    completed: str | None = None
    for line in tail.splitlines():
        match = _FULL_UPGRADE_RE.match(line)
        if match:
            started = match.group(1)
        elif " [PACMAN] Running " in line:
            started = None  # a new command: an unfinished upgrade did not happen
        elif line.endswith(" [ALPM] transaction completed") and started is not None:
            completed, started = started, None
    if completed is None:
        return None
    try:
        return datetime.fromisoformat(completed).timestamp()
    except ValueError:
        return None


def _rss_date(value: str) -> str | None:
    """An RSS pubDate as ISO 8601 UTC, or None if it is not a date."""
    try:
        published = parsedate_to_datetime(value)
    except (TypeError, ValueError, IndexError):
        return None
    if published.tzinfo is None:
        published = published.replace(tzinfo=UTC)
    return published.astimezone(UTC).isoformat()


def fetch_news() -> list[dict[str, str]]:
    if current_session() is not None:
        result = capture([sys.executable, "-m", "dotdoctor.infrastructure.news_worker"], 15)
        if result.returncode == NEWS_RATE_LIMITED_EXIT:
            raise NewsRateLimited("Arch news server is rate-limiting requests")
        if result.returncode:
            raise ValueError("Arch news could not be fetched")
        data = json.loads(result.stdout)
        if not isinstance(data, list) or not data:
            raise ValueError("invalid Arch news response")
        return data
    if not NEWS_URL.startswith("https://"):
        raise ValueError("Invalid news URL scheme")
    request = urllib.request.Request(NEWS_URL, headers={"User-Agent": f"DotDoctor/{__version__}"})
    try:
        with urllib.request.urlopen(  # nosec: B310
            request, timeout=NEWS_TIMEOUT_SECONDS
        ) as response:
            payload = response.read(1024 * 1024 + 1)
    except urllib.error.HTTPError as exc:
        if exc.code == 429:
            raise NewsRateLimited("Arch news server is rate-limiting requests") from None
        raise
    if len(payload) > 1024 * 1024:
        raise ValueError("news feed exceeds size limit")
    root = ElementTree.fromstring(payload)  # nosec: B314
    if root.tag != "rss" or root.find("channel") is None:
        raise ValueError("invalid Arch news feed")
    items = []
    for item in root.findall("./channel/item"):
        title = item.findtext("title", "").strip()
        link = item.findtext("link", "").strip()
        if title and link.startswith("https://archlinux.org/news/"):
            entry = {"title": title, "url": link}
            published = _rss_date(item.findtext("pubDate", "").strip())
            if published:
                entry["published"] = published
            items.append(entry)
    if not items:
        raise ValueError("news feed contains no valid items")
    return items


def _resolve_user_home() -> Path:
    sudo_user = os.environ.get("SUDO_USER")
    if os.geteuid() == 0 and sudo_user and sudo_user != "root":
        try:
            import pwd

            return Path(pwd.getpwnam(sudo_user).pw_dir)
        except (KeyError, OSError):
            pass
    return Path.home()


def cached_news(
    fetch: Callable[[], list[dict[str, str]]],
) -> tuple[list[dict[str, str]], float | None]:
    """Return the feed's items and, when they come from the saved copy, its fetch time.

    A copy younger than NEWS_FRESH_SECONDS is used without a request. When a fetch
    fails, a copy younger than NEWS_FALLBACK_SECONDS stands in; otherwise the
    failure propagates. The copy lives in the maintenance state file, which already
    resolves the invoking user's home and ownership under sudo.
    """
    state = MaintenanceState()
    saved = state.read_news_feed()
    now = time.time()
    age = None if saved is None else now - saved[0]
    if saved is not None and age is not None and 0 <= age < NEWS_FRESH_SECONDS:
        return saved[1], saved[0]
    try:
        items = fetch()
    except (ValueError, OSError):
        if saved is not None and age is not None and 0 <= age < NEWS_FALLBACK_SECONDS:
            return saved[1], saved[0]
        raise
    with suppress(OSError):
        state.record_news_feed(items, now)
    return items, None


class MaintenanceState:
    def __init__(self, path: Path | None = None) -> None:
        user_home = _resolve_user_home()
        xdg_state = os.environ.get("XDG_STATE_HOME")
        if (
            os.geteuid() == 0
            and os.environ.get("SUDO_USER") not in (None, "", "root")
            and xdg_state
            and xdg_state.startswith("/root")
        ):
            xdg_state = None
        base = Path(xdg_state) if xdg_state else user_home / ".local/state"
        self.path = path or base / "dotdoctor" / "maintenance.json"

    def read(self) -> dict[str, Any]:
        if not self.path.exists():
            return {}
        data = json.loads(self.path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not isinstance(data.get("news", []), list):
            raise ValueError("invalid maintenance state")
        return data

    def _read_for_update(self) -> dict[str, Any]:
        try:
            return self.read()
        except (ValueError, OSError):
            return {}

    def _write_atomic(self, data: dict[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd, name = tempfile.mkstemp(dir=self.path.parent, prefix=".maintenance-")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                json.dump(data, stream)
            os.replace(name, self.path)
            self._fix_ownership(self.path)
        finally:
            if os.path.exists(name):
                os.unlink(name)

    def acknowledge_news(self, urls: list[str]) -> None:
        data = self._read_for_update()
        data["news"] = list(dict.fromkeys([*data.get("news", []), *urls]))[-200:]
        self._write_atomic(data)

    def read_news_feed(self) -> tuple[float, list[dict[str, str]]] | None:
        try:
            feed = self.read().get("news_feed")
        except (ValueError, OSError):
            return None
        if not isinstance(feed, dict):
            return None
        fetched, items = feed.get("fetched_at"), feed.get("items")
        if isinstance(fetched, bool) or not isinstance(fetched, (int, float)):
            return None
        if not isinstance(items, list) or not items:
            return None
        if not all(
            isinstance(item, dict)
            and all(isinstance(k, str) and isinstance(v, str) for k, v in item.items())
            and "title" in item
            and str(item.get("url", "")).startswith("https://archlinux.org/news/")
            for item in items
        ):
            return None
        return float(fetched), items

    def record_news_feed(self, items: list[dict[str, str]], fetched_at: float) -> None:
        data = self._read_for_update()
        data["news_feed"] = {"fetched_at": fetched_at, "items": items}
        self._write_atomic(data)

    def read_last_sysup(self) -> float | None:
        try:
            data = self.read()
        except (ValueError, OSError):
            return None
        value = data.get("last_sysup_at")
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return None
        ts = float(value)
        if not math.isfinite(ts) or ts < 0:
            return None
        return ts

    def record_sysup(self, timestamp: float | None = None) -> None:
        if timestamp is not None and (
            isinstance(timestamp, bool) or not isinstance(timestamp, (int, float))
        ):
            raise ValueError("invalid sysup timestamp")
        ts = time.time() if timestamp is None else float(timestamp)
        if not math.isfinite(ts) or ts < 0:
            raise ValueError("invalid sysup timestamp")
        data = self._read_for_update()
        data["last_sysup_at"] = ts
        self._write_atomic(data)

    @staticmethod
    def _fix_ownership(path: Path) -> None:
        if os.geteuid() == 0:
            sudo_uid = os.environ.get("SUDO_UID")
            sudo_gid = os.environ.get("SUDO_GID")
            if sudo_uid is not None and sudo_gid is not None:
                try:
                    uid = int(sudo_uid)
                    gid = int(sudo_gid)
                    os.chown(path, uid, gid)
                    if path.parent.exists():
                        os.chown(path.parent, uid, gid)
                except (OSError, ValueError):
                    pass


def pacman_log_position() -> os.stat_result | None:
    try:
        return PACMAN_LOG.stat()
    except OSError:
        return None


def completed_upgrades_since(position: os.stat_result | None) -> set[str]:
    """Count only committed upgrades appended to the same pacman log."""
    if position is None:
        return set()
    try:
        with PACMAN_LOG.open("rb") as stream:
            current = os.fstat(stream.fileno())
            if not os.path.samestat(position, current) or current.st_size < position.st_size:
                return set()
            stream.seek(position.st_size)
            data = stream.read(_PACMAN_LOG_TAIL + 1)
    except OSError:
        return set()
    if len(data) > _PACMAN_LOG_TAIL:
        return set()

    upgraded: set[str] = set()
    pending: set[str] | None = None
    for line in data.decode(errors="replace").splitlines():
        match = re.match(r"^\[[^\]]+\] \[ALPM\] (.*)$", line)
        if not match:
            continue
        event = match[1]
        if event == "transaction started":
            pending = set()
        elif pending is not None:
            if event == "transaction completed":
                upgraded.update(pending)
                pending = None
            elif event.startswith("transaction "):
                pending = None
            elif event.startswith("upgraded ") and len(parts := event.split()) >= 3:
                pending.add(parts[1])
    return upgraded
