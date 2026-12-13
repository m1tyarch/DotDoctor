"""Cancellation shared by command readers within one read-only audit."""

import os
import signal
import subprocess
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from contextvars import ContextVar


class AuditCancelled(BaseException):
    """Stop a worker without converting cancellation into a check finding."""


class ScopeCancelled(BaseException):
    """Stop the commands of one cancel scope while the rest of the audit continues."""


_session: ContextVar["AuditSession | None"] = ContextVar("audit_session", default=None)
_scope: ContextVar[threading.Event | None] = ContextVar("audit_scope", default=None)


def check_cancelled() -> None:
    session = _session.get()
    if session is not None and session.cancelled.is_set():
        raise AuditCancelled()
    scope = _scope.get()
    if scope is not None and scope.is_set():
        raise ScopeCancelled()


@contextmanager
def cancel_scope(cancelled: threading.Event) -> Iterator[None]:
    """Stop commands started in this block once cancelled is set.

    Their reader raises ScopeCancelled for the block to handle. Cancelling the
    whole audit still takes precedence and raises AuditCancelled.
    """
    token = _scope.set(cancelled)
    try:
        check_cancelled()
        yield
    finally:
        _scope.reset(token)


def current_session() -> "AuditSession | None":
    return _session.get()


class AuditSession:
    def __init__(self) -> None:
        self.cancelled = threading.Event()
        self._lock = threading.Lock()
        self._processes: set[subprocess.Popen[str]] = set()

    @contextmanager
    def bind(self) -> Iterator[None]:
        token = _session.set(self)
        try:
            check_cancelled()
            yield
        finally:
            _session.reset(token)

    def _check_cancelled(self) -> None:
        if self.cancelled.is_set():
            raise AuditCancelled()
        scope = _scope.get()
        if scope is not None and scope.is_set():
            raise ScopeCancelled()

    @staticmethod
    def _signal(process: subprocess.Popen[str], sig: signal.Signals) -> None:
        with suppress(ProcessLookupError, PermissionError):
            os.killpg(process.pid, sig)

    def cancel(self) -> None:
        self.cancelled.set()
        main_thread = threading.current_thread() is threading.main_thread()
        previous_handler = signal.getsignal(signal.SIGINT) if main_thread else None
        if main_thread:
            signal.signal(signal.SIGINT, signal.SIG_IGN)
        try:
            self._cancel_processes()
        finally:
            if main_thread:
                signal.signal(
                    signal.SIGINT,
                    previous_handler if previous_handler is not None else signal.SIG_DFL,
                )

    def _cancel_processes(self) -> None:
        # Starting and registering a process is atomic with respect to cancellation.
        with self._lock:
            processes = tuple(self._processes)
        for process in processes:
            self._signal(process, signal.SIGTERM)
        if processes:
            time.sleep(0.15)
        # Retain the snapshot: a leader can exit while its descendants ignore TERM.
        for process in processes:
            self._signal(process, signal.SIGKILL)

    def capture(
        self,
        command: list[str],
        timeout: float,
        input_str: str | None = None,
        env: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        with self._lock:
            self._check_cancelled()
            process = subprocess.Popen(
                command,
                stdin=subprocess.PIPE if input_str is not None else subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=env,
                start_new_session=True,
            )
            self._processes.add(process)
        deadline = time.monotonic() + timeout
        first = True
        try:
            while True:
                self._check_cancelled()
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(command, timeout)
                try:
                    stdout, stderr = process.communicate(
                        input=input_str if first else None, timeout=min(0.1, remaining)
                    )
                    self._check_cancelled()
                    return subprocess.CompletedProcess(command, process.returncode, stdout, stderr)
                except subprocess.TimeoutExpired:
                    first = False
        finally:
            try:
                if process.poll() is None:
                    self._signal(process, signal.SIGTERM)
                    with suppress(subprocess.TimeoutExpired):
                        process.wait(timeout=0.15)
                if process.poll() is None:
                    self._signal(process, signal.SIGKILL)
                if process.stdout:
                    with suppress(Exception):
                        process.stdout.close()
                if process.stderr:
                    with suppress(Exception):
                        process.stderr.close()
                if process.stdin:
                    with suppress(Exception):
                        process.stdin.close()
                with suppress(subprocess.TimeoutExpired):
                    process.wait(timeout=0.2)
            finally:
                with self._lock:
                    self._processes.discard(process)


def capture(
    command: list[str],
    timeout: float,
    input_str: str | None = None,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    session = current_session()
    if session is not None:
        return session.capture(command, timeout, input_str, env)
    return subprocess.run(
        command,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        timeout=timeout,
        input=input_str,
        stdin=subprocess.DEVNULL if input_str is None else None,
        env=env,
    )
