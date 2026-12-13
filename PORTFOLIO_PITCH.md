# DotDoctor Pitch

## 30-second pitch

DotDoctor brings regular Arch Linux maintenance into three commands: a parallel
system audit, a sequential update workflow, and confirmed hygiene fixes. It checks
available updates, package/cache/configuration issues, scheduled maintenance,
storage health, backup freshness, and known package vulnerabilities when the
required tools are available. Results appear as each check finishes, with clear
statuses, suggested actions, and JSON export for audit/fix reports.

## Problems solved

- Repeating separate commands to check updates, disk space, failed services, and cache.
- Pending `.pacnew` merges, stale maintenance jobs, or an overdue configured backup.
- Starting updates without reviewing Arch notices or detecting blocking findings.
- Waiting for the slowest check before seeing any useful result.

## Engineering highlights

- Layered architecture (CLI/application/domain/infrastructure).
- One prepared audit plan for progress and parallel execution; results retain plan order.
- Scoped subprocess groups that allow Ctrl+C to cancel audit readers, including news fetching.
- Fixed status rows: pending spinner becomes PASS/WARN/FAIL/OLD or neutral SKIP.
- Pre/post-update checks, conditional snapshots, keyring preparation, and bounded recovery attempts.
- Interactive fixes with verification afterward; command success alone does not imply health.
- YAML configuration, XDG state, JSON reports, and CI with a 75% coverage gate.

## Admission-friendly talking points

- Demonstrates systems thinking: diagnosis, upgrade gates, confirmed actions, and rechecks.
- Demonstrates reliability focus: edge-case handling and explicit remediation.
- Demonstrates software engineering maturity: typing, linting, tests, CI, changelog, release checklist.
- Demonstrates evidence-driven engineering: every change below is backed by a measurement,
  and optimizations that did not pay off were rejected rather than shipped.

## Case study: performance and reliability audit (December 2026)

A structured audit of DotDoctor's internals, with one rule: external behavior and
output stay the same unless a change is explicitly approved. Nothing that modifies
the system was run: `sudo` was replaced by a stub that behaves like `sudo -n` without
cached credentials, and offline scenarios ran in unprivileged network namespaces.

**Method.** `hyperfine` (10+ runs with warmup), `python -X importtime`, `cProfile`
across all threads, and a tracer that timed every subprocess and HTTP call. Each
fix started with tests pinning current behavior, landed as one commit, and was
re-measured. A change was to be reverted if it gained less than 5%.

**Baseline.** The full audit took a median 1.49 s. DotDoctor's own process used
0.24 s of CPU and 50 MiB; nearly all wall time was spent waiting on `pacman`,
`flatpak` and the network. Lazy imports would have saved 26 ms (1.7%) and were
rejected as not worth the added complexity.

| Finding | Evidence | Fix | Result |
|---|---|---|---|
| Two overlapping audits (a timer run and a manual one) reported a false FAIL | Reproduced 3/3: `checkupdates` shares one temporary database, and the second run fails | Private `checkupdates` database in `$XDG_RUNTIME_DIR`, serialized with `flock`, within the existing 60 s budget | 3/3 false FAILs → 0/3 |
| A "database is locked" diagnosis could never trigger, and advised removing the system lock | `checkupdates` sends pacman's output to `/dev/null`; a test mocked output it cannot produce | Report the real failure: "could not sync package databases" | Accurate message, verified against real `checkupdates` |
| About one audit in 10–30 took ~11 s | Trace: the news fetch hit its 10 s timeout on a TLS handshake that never completed | Per-operation timeout 10 s → 3 s, no retries | Stalled fetch 10.0 s → 3.0 s; worst of 10 runs 10.7 s → 4.6 s |
| Every network check waited for the connectivity probe | All network commands started at 0.5 s, right after the probe | Start them with the probe in a cancel scope; offline, stop them and discard their results | Online median 1.79 s → 1.52 s (−15%); report unchanged offline and with silent DNS |
| Offline, three lines reported the same cause | `sys.news` and `sys.security` repeated `sys.network`'s FAIL | Report the cause once; keep "blocked" only when `sys.network` is disabled | One line instead of three, without ever looking clean offline |

**Lessons.**

- *Compare versions side by side.* A before/after measured half an hour apart showed
  the probe change as 10% slower. Background load had slowed the whole machine;
  interleaved A/B runs showed it 15% faster.
- *Check what a tool really prints.* The dead lock branch survived because its test
  encoded an assumption instead of real `checkupdates` output.
- *Benchmarks can disturb what they measure.* Over a hundred audits in one session
  made archlinux.org rate-limit requests (HTTP 429), which skewed news timings.

Test suite: 605 → 627 tests; `ruff`, strict `mypy` and `bandit` clean throughout.

## Suggested demo flow (2-4 minutes)

Use mocked command readers for development demos; do not run package updates or
repairs on the host. See [CONTRIBUTING.md](CONTRIBUTING.md).

1. Show `dotdoctor --help` and explain the default, `--sysup`, and `--fix` modes.
2. Show a mocked audit with mixed statuses and one slow check; explain immediate results and cancellation.
3. Show [the illustrative JSON report](artifacts/example-report.json): OUTD maps to terminal OLD.
4. Explain a blocked update and a confirmed fix that is checked again afterward.

## Scope and evidence

The former dev-environment profiles and `scan` command are no longer available.
Audit/fix mode exits 1 for WARN/OUTD and 2 for FAIL; automation can inspect JSON
findings when it needs a finer policy. Missing optional tools can omit checks, and security
coverage is limited to Arch Security Tracker. Snapshots depend on configuration;
backups are not created automatically. Automated tests use mocks for system tools
and harmless helper processes for cancellation. They do not certify every real
Arch installation or guarantee recovery. See [README.md](README.md) for exact behavior.
