"""Opt-in local builds. Audits never execute commands from recipes."""

import fcntl
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import tempfile
import tomllib
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator
from rich.console import Console
from rich.live import Live
from rich.spinner import Spinner
from rich.table import Table
from rich.text import Text

from dotdoctor.cli.theme import GAP, INDENT, STATUS_WIDTH, format_status_line, supports_osc_progress
from dotdoctor.domain.models import CheckResult, Severity
from dotdoctor.infrastructure.audit_processes import capture

CHECK_ID = "sys.local-rebuild"
Command = Annotated[list[str], Field(min_length=1)]
ERRORS = (OSError, ValueError, RuntimeError, subprocess.SubprocessError)


class Recipe(BaseModel):
    model_config = ConfigDict(extra="forbid")
    directory: Path
    trigger: Literal["hyprland-abi", "files"]
    files: list[Path] = []
    build: list[Command] = Field(min_length=1)
    install: Command | None = None
    artifact: Path | None = None
    target: Path | None = None
    verify: Command | None = None
    post_install: Command | None = None
    timeout: int = Field(default=1800, gt=0)

    @model_validator(mode="after")
    def validate_recipe(self) -> "Recipe":
        if self.trigger == "files" and not self.files:
            raise ValueError("files trigger requires at least one file")
        if (self.artifact is None) != (self.target is None) or (self.install and self.target):
            raise ValueError("use artifact and target together, or install")
        self.directory = self.directory.expanduser()
        if not self.directory.is_absolute():
            raise ValueError("directory must be absolute or start with ~/")
        if self.target:
            self.target = self.target.expanduser()
            if not self.target.is_absolute():
                raise ValueError("target must be absolute or start with ~/")
        return self


def _xdg(kind: str, default: str) -> Path:
    root = Path(os.environ.get(f"XDG_{kind}_HOME") or Path.home() / default)
    if not root.is_absolute():
        root = Path.home() / default
    return root / "dotdoctor"


def recipes() -> list[Path]:
    return sorted((_xdg("CONFIG", ".config") / "rebuild.d").glob("*.toml"))


def _state() -> Path:
    return _xdg("STATE", ".local/state") / "rebuild"


def _digest(path: Path) -> str:
    if not path.is_file():
        raise ValueError(f"missing file {path}")
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _installed_abi() -> str:
    result = capture(["/usr/bin/Hyprland", "--version-json"], timeout=5)
    result.check_returncode()
    data = json.loads(result.stdout)
    abi = data.get("abiHash") if isinstance(data, dict) else None
    if not isinstance(abi, str) or not abi.strip():
        raise ValueError("missing installed Hyprland ABI")
    return abi


def _fingerprint(recipe: Recipe, *, abi: str = "") -> str:
    # Preserve existing stamps for projects without hooks.
    inputs = [
        recipe.model_dump_json(exclude={"post_install"} if not recipe.post_install else set())
    ]
    if recipe.trigger == "hyprland-abi":
        inputs.append(abi or _installed_abi())
    inputs.extend(_digest(recipe.directory / path.expanduser()) for path in recipe.files)
    return hashlib.sha256(json.dumps(inputs).encode()).hexdigest()


def _validate_name(path: Path) -> None:
    if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]*", path.stem):
        raise ValueError("invalid component name")


def _inspect(path: Path) -> tuple[Recipe, str, bool]:
    _validate_name(path)
    if not path.is_file():
        raise ValueError("expected a regular TOML file")
    with path.open("rb") as stream:
        recipe = Recipe.model_validate(tomllib.load(stream))
    if not recipe.directory.is_dir():
        raise ValueError(f"missing project directory {recipe.directory}")
    fingerprint = _fingerprint(recipe)
    stamp = _state() / path.stem / "stamp"
    current = stamp.is_file() and stamp.read_text() == fingerprint
    if recipe.target:
        current = current and recipe.target.is_file() and recipe.target.stat().st_size > 0
    return recipe, fingerprint, current


def audit() -> CheckResult:
    pending, errors = [], []
    for path in recipes():
        try:
            if not _inspect(path)[2]:
                pending.append(path.stem)
        except ERRORS as exc:
            errors.append(f"{path.stem}: {exc}")
    return CheckResult(
        check_id=CHECK_ID,
        severity=Severity.WARN if errors else Severity.OUTD if pending else Severity.PASS,
        message="; ".join(
            errors + ([f"Rebuild needed for {', '.join(pending)}"] if pending else [])
        )
        or "Local components up to date",
        details={"pending": pending, "errors": errors},
        remediation="dotdoctor --rebuild" if pending else None,
    )


def _run(
    recipe: Recipe, command: list[str], log: Path, *, env: dict[str, str] | None = None
) -> None:
    with (
        log.open("ab") as output,
        subprocess.Popen(
            command,
            cwd=recipe.directory,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=output,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        ) as process,
    ):
        try:
            code = process.wait(timeout=recipe.timeout)
        except BaseException:
            with suppress(ProcessLookupError):
                os.killpg(process.pid, signal.SIGKILL)
            raise
        if code:
            raise ValueError(f"{command[0]} exited {code}, see {log}")


def _replace(source: Path, target: Path) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=target.parent) as folder:
        staged = Path(folder) / "new"
        shutil.copy2(source, staged)
        staged.replace(target)


@contextmanager
def _publish(recipe: Recipe, state: Path) -> Iterator[None]:
    target = recipe.target
    if target is None or recipe.artifact is None:
        yield
        return
    source = recipe.directory / recipe.artifact
    if not source.is_file() or not source.stat().st_size:
        raise ValueError(f"missing or empty artifact {source}")
    if target.is_symlink() or source.resolve() == target.resolve():
        raise ValueError("target must be a separate regular file")
    backup = state / "previous"
    existed = target.exists()
    if existed:
        _replace(target, backup)
    _replace(source, target)
    try:
        yield
    except BaseException:
        if existed:
            _replace(backup, target)
        else:
            target.unlink(missing_ok=True)
        raise


def _post_install(recipe: Recipe, fingerprint: str, log: Path) -> None:
    abi = _installed_abi() if recipe.trigger == "hyprland-abi" else ""
    if _fingerprint(recipe, abi=abi) != fingerprint:
        raise ValueError("inputs changed during build, retry")
    if not recipe.post_install:
        return
    env = os.environ.copy()
    env["DOTDOCTOR_TARGET"] = str(recipe.target or "")
    env["DOTDOCTOR_TARGET_SHA256"] = ""
    env["DOTDOCTOR_HYPRLAND_ABI"] = abi
    if recipe.target and recipe.artifact:
        digest = _digest(recipe.directory / recipe.artifact)
        if digest != _digest(recipe.target):
            raise ValueError("installed target differs from build artifact")
        env["DOTDOCTOR_TARGET_SHA256"] = digest
    command = [os.path.expanduser(recipe.post_install[0]), *recipe.post_install[1:]]
    _run(recipe, command, log, env=env)


def _build(path: Path, force: bool) -> bool:
    if os.geteuid() == 0:
        raise ValueError("run local builds as a regular user")
    _validate_name(path)
    state = _state() / path.stem
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    with (state / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)

        recipe, fingerprint, current = _inspect(path)
        if current and not force:
            return False
        log = state / "build.log"
        log.write_text("")
        stamp = state / "stamp"
        stamp.unlink(missing_ok=True)
        for command in recipe.build:
            _run(recipe, command, log)
        if recipe.install:
            _run(recipe, recipe.install, log)
        with _publish(recipe, state):
            if recipe.verify:
                _run(recipe, recipe.verify, log)
            _post_install(recipe, fingerprint, log)
            tmp = state / "stamp.tmp"
            tmp.write_text(fingerprint)
            tmp.replace(stamp)
        return True


@contextmanager
def _progress(console: Console, name: str) -> Iterator[None]:
    if not supports_osc_progress(console):
        yield
        return
    row = Table.grid()
    row.add_column()
    row.add_column(width=STATUS_WIDTH)
    row.add_row(INDENT, Spinner("dots"), GAP, Text(name))
    with Live(row, console=console, transient=True):
        yield


def run_builds(
    console: Console,
    name: str = "",
    force: bool = False,
    *,
    planned: tuple[Path, ...] | None = None,
) -> list[str]:
    paths = [p for p in (recipes() if planned is None else planned) if not name or p.stem == name]
    statuses = []
    if not paths:
        for line in format_status_line(
            "FAIL" if name else "SKIP",
            f"Unknown component {name}" if name else "No local components registered",
        ):
            console.print(line)
        return ["fail"] if name else []
    for path in paths:
        try:
            with _progress(console, path.stem):
                changed = _build(path, force or bool(name))
            if changed:
                status, detail = "done", "rebuilt"
            else:
                status, detail = "skip", "up to date"
        except ERRORS as exc:
            status, detail = "fail", " ".join(str(exc).split())
        statuses.append(status)
        for line in format_status_line(status.upper(), path.stem, detail):
            console.print(line)
    return statuses
