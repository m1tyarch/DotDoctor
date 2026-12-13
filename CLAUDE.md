# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

@AGENTS.md

AGENTS.md (imported above) is the primary rulebook: output design system, status
tokens, safety constraints (never run real `pacman`/`paru`/`yay`/`flatpak`/`fwupdmgr`/
`paccache` or `dotdoctor --sysup`), exit codes, config precedence and quality gates.
The notes below add what it lacks. If AGENTS.md and the code disagree, trust the code
(`ScanReport.exit_code`, `config_loader.load_config`) and fix AGENTS.md.

## Commands

```bash
python -m venv .venv && .venv/bin/python -m pip install -e '.[dev]'   # setup

.venv/bin/pytest -v                                   # all tests
.venv/bin/pytest tests/unit/test_auto_fix.py -v       # one file
.venv/bin/pytest tests/unit/test_render.py::test_name # one test
.venv/bin/pytest -k "pacnew"                          # by keyword
.venv/bin/ruff check . && .venv/bin/ruff format --check . && .venv/bin/mypy src
```

CI (`.github/workflows/ci.yml`) also runs, and you can run locally:
`bandit -c pyproject.toml -r src`, `pytest --cov=src/dotdoctor --cov-fail-under=75`
(on Python 3.11–3.13), and `python -m build` followed by
`python scripts/verify_distributions.py dist/*.whl dist/*.tar.gz`.

mypy runs in `strict` mode, and the ruff line length is 100.

## Architecture: the parts that span several files

- **`application/system_update.py` is a facade.** It re-exports names from
  `checks.py`, `upgrade.py`, `parsers.py`, `disk.py`, `maintenance.py`,
  `reboot.py`, and also `subprocess`/`shutil`. Implementation modules look up
  patchable dependencies at call time through `check_common._su()`, for example
  `getattr(_su(), "shutil", shutil).which`. Tests monkeypatch
  `dotdoctor.application.system_update.<name>`. When you add a helper that tests
  need to mock, export it from the facade and resolve it through `_su()`. Otherwise
  existing tests silently stop intercepting it. Keep the lazy import inside `_su()`
  to avoid circular imports.
- **Audit pipeline**: `SystemDryRunService` (`checks.py`) combines check mixins
  from `application/check_mixins/` (`updates`, `hygiene`, `runtime`). Its
  `build_tasks()` method creates a `SystemCheckTask` for each check:
  `check_id`, `label`, and a runner that returns `CheckResult | None`. Tasks are
  added only when the required tool is installed. Network checks share one lazy,
  thread-safe online probe. `sys.network` appears only when that probe fails.
  Maintenance checks (preflight/postflight, timers, trim, backup, and others) come
  from `MaintenanceChecks.registrations()` in `application/maintenance.py`.
- **Check ID registry** (`check_common.py`): every `check_id` must be in
  `ALL_CHECK_IDS`. `_add_task` raises an error for unregistered IDs. To add a check,
  register it in `UPDATE_CHECK_IDS` or `FIX_CHECK_IDS`, add it to a
  `CHECK_CATEGORIES` entry (used by `--only`), and update `dotdoctor.example.yml`
  and `docs/reference.md`. IDs accept either `.` or `:` as the separator
  (`normalize_check_id`).
- **Unverified results**: `_unverified(...)` returns a WARN with
  `details["verified"] = False`, for use when a checker tool fails. For a neutral
  "no conclusion" (for example, missing history), return a SKIP `CheckResult`
  instead, as AGENTS.md requires. Never report PASS by default.
- **Process control**: every subprocess in an audit goes through
  `infrastructure/audit_processes.AuditSession.capture`, which handles process
  groups and Ctrl+C cancellation. HTTP and DNS run in a separate worker process
  (`network_worker.py`, `news_worker.py`).
- **Upgrade**: `SystemUpgradeService` (`upgrade.py`) runs the sequential `--sysup`
  steps and tracks their results with `_UpgradeLedger`. `InteractiveAutoFixer`
  (`auto_fix.py`) re-runs checks after each fix to verify it.
- **Config**: under `sudo`, `config_loader` resolves the home directory from
  `SUDO_USER`, so the invoking user's config is used.
- **CLI**: `cli/app.py` (Typer) handles flags, the live display, and prompts.
  `cli/theme.py` holds design tokens and status-line formatting. `cli/render.py`
  renders the final report. `main.py` wraps the CLI and maps SIGINT to exit code 130.

## Testing conventions

- `tests/conftest.py` has an autouse fixture that points every `XDG_*` directory
  at `tmp_path`. For `test_system_update.py` and `test_cli.py` only, it also removes
  maintenance registrations, routes `AuditSession.capture` through
  `subprocess.run` (which those tests must mock; an assertion enforces this), and
  forces `is_online_fn=lambda: True`.
- Maintenance behavior is tested separately in `test_maintenance*.py`, with explicit
  command readers.

## Docs to update when behavior changes

`README.md`, `docs/reference.md`, `dotdoctor.example.yml`, and the Unreleased section
of `CHANGELOG.md` (see CONTRIBUTING.md).
