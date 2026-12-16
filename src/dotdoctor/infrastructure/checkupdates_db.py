"""A private database for checkupdates, synced by one audit at a time.

By default every checkupdates run shares one temporary database. A second run that
starts while the first is syncing fails with "Cannot fetch updates", and its exit
trap removes the lock the first run still holds. DotDoctor keeps its own copy in
the user's runtime directory instead and serializes access to it, so concurrent
audits wait for each other rather than reporting a failure that did not happen.
"""

import fcntl
import os
import stat
import subprocess
import time
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from pathlib import Path

from dotdoctor.infrastructure.audit_processes import capture, check_cancelled

_POLL_SECONDS = 0.1


class CheckupdatesBusy(Exception):
    """Another audit held the database for the whole time budget."""


def _is_private_dir(path: Path, info: os.stat_result) -> bool:
    return (
        stat.S_ISDIR(info.st_mode)
        and info.st_uid == os.geteuid()
        and not info.st_mode & (stat.S_IRWXG | stat.S_IRWXO)
    )


def _private_base() -> Path | None:
    runtime = os.environ.get("XDG_RUNTIME_DIR", "")
    if not os.path.isabs(runtime):
        return None
    base = Path(runtime) / "dotdoctor"
    try:
        if not _is_private_dir(Path(runtime), os.stat(runtime)):
            return None
        base.mkdir(mode=0o700, exist_ok=True)
        if not _is_private_dir(base, os.lstat(base)):
            return None
    except OSError:
        return None
    return base


@contextmanager
def checkupdates_database(deadline: float) -> Iterator[Path | None]:
    """Hold the private database until the block exits.

    Yields None when no private runtime directory is available; checkupdates then
    uses its default shared database. Raises CheckupdatesBusy at the monotonic
    deadline and AuditCancelled when the audit is cancelled while waiting.
    """
    base = _private_base()
    if base is None:
        yield None
        return
    try:
        fd = os.open(
            base / "checkup-db.lock",
            os.O_RDWR | os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW,
            0o600,
        )
    except OSError:
        yield None
        return
    try:
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                check_cancelled()
                if time.monotonic() >= deadline:
                    raise CheckupdatesBusy() from None
                time.sleep(_POLL_SECONDS)
        database = base / "checkup-db"
        # Only DotDoctor syncs here and it now holds the lock, so a db.lck left by
        # a killed run is stale and would fail this sync.
        with suppress(FileNotFoundError):
            (database / "db.lck").unlink()
        yield database
    finally:
        os.close(fd)


def pending_download_bytes(wait_seconds: float = 5.0) -> int | None:
    """Bytes pacman would download for the pending official updates, or None.

    Reads the private database the audit's checkupdates just synced, so it needs no
    root and no network; packages already in the cache count as 0, as pacman's own
    "Total Download Size" does. AUR builds and Flatpak are not included.
    """
    try:
        with checkupdates_database(time.monotonic() + wait_seconds) as database:
            if database is None or not (database / "sync").is_dir():
                return None
            result = capture(
                [
                    "pacman",
                    "-Sup",
                    "--dbpath",
                    str(database),
                    "--logfile",
                    "/dev/null",
                    "--print-format",
                    "%s",
                ],
                10,
                env={**os.environ, "LC_ALL": "C"},
            )
    except (CheckupdatesBusy, OSError, subprocess.SubprocessError):
        return None
    if result.returncode:
        return None
    sizes = [line.strip() for line in result.stdout.splitlines() if line.strip()]
    if not all(size.isdigit() for size in sizes):
        return None
    return sum(int(size) for size in sizes)
