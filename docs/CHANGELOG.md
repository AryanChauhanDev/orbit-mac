# Changelog

## 3.0.0 development preview · 26 December 2026

Added one-second live telemetry, adaptive sensor sampling, safer file-use checks and staged rollback. Repairs now require accessible audit history and report unconfirmed outcomes separately. Missing CPU and swap observations stay unavailable. [Source verification](evidence/34f3902/) covers the local preview.

## v2.5.5 (2026-12-19) round-2 gap closure
- Dashboard regeneration wired into normal cycle (throttled 900s, atomic, stale/PAUSED labels, emergency stop skips write); screenshots synthetic VM
- Plugin sandbox real OS confinement: sandbox-exec deny-by-default (network/fork/write), capability manifest, fail-closed if unavailable; SBPL untested on real Mac yet
- Approvals auto-expire stale pending >7d (never executes)
- Installer precompiles bytecode for -B launcher
- Tests: 453 pass / 0 fail / 0 skip VM; rating stays 82/100

## Round 2 notes (2026-12-19)
- 18 VM-synthetic hardware-exercise tests (sentinel/gate/quarantine/rollback/dedup sequences, temp dirs; not Mac hardware evidence); 419 pass isolated
- Benchmarks: Dec 19 live Mac evidence recorded; VM import RSS/time warm vs cold no-pycache; -B/no-precompile installed-like run-cycle ~32.0MB vs ~20.2MB warm (open partial)
- Docs audit: module counts corrected (28 .py / 26 feature), SCHEMA_VERSION 4, stale status lines updated; master counts re-generated 44 = Implemented 21, Tested 15, In Progress 5, Blocked 3

## v2.5.4 (2026-12-18) gap closure: UI honesty, efficiency, autonomy, security
- UI fake/stale metrics removed (unavailable labels), buttons wired or disabled-with-reason, orbit-ui Host/Origin check
- Efficiency measured: run-cycle RSS 21.55->20.59MB, modules 164->142, fewer subprocesses
- Autonomy: heavy-scan deferral (thermal/battery/charging/wake), intelligence notifications, storage-prediction early Tier-A clean
- Docs/checklist counts generated from rows; signing-key path removed from docs; quick-install delete guard

## v2.5.3 (2026-12-18) version-binding fix + gap closure
- Signed manifest version bound three ways: installer EXPECTED_VERSION (hash-bound in manifest) == signed manifest version == ORBIT_VERSION env if set; mislabel/downgrade/replay/tampered/unsigned abort before any write
- Audio/video/document similarity wired into weekly duplicate cycle, report-only, never auto-delete
- Dedicated tests for apps_compat, copilot, hardware_env, incidents, plugins, timeline, twin
- Docs corrected: CI workflow is macOS-only (no Ubuntu job)

## v2.5.2 (2026-12-18) fail-closed safety + signed installer
- Emergency-stop/safe-mode/journal/cross-check checks fail CLOSED for destructive operations: unreadable/corrupt/unknown safety state blocks removal/quarantine/termination; report/notify continue
- Each destructive subsystem checks the gate itself (RAM/security/dup/auto-clean/orphan/Colima), not only the CLI caller
- Cross-check: unavailable lsof (with /proc fallback), hash failure, unreadable project dir all block removal
- Installer + quick-install enforce Ed25519 + SHA-256 signed payload manifest (orbit-manifest.json, per-file hashes) before overwriting; tampered/unsigned aborts with no partial install; quick-install pinned to signed tag
- CI: macOS-only workflow; release workflow uploads CI DMG (removed from published releases, one authoritative signed DMG)
- Tests: 363 pass / 0 fail / 0 skip VM
## v2.5.1 (2026-12-18) final verification patch
- DMG rebuilt to include emergency-disable sentinel fix (9f669a3) missing from v2.5.0 asset
- UI placeholder defaults removed: missing data shows unavailable, never fabricated values
- Docs/test/benchmark numbers updated; CI queue-cancellation root cause documented

## v2.5.0 (2026-12-18) targeted safety+efficiency hardening
- Cross-check gate into storage/self_heal/resources/dev_env/backup removal paths; unsafe auto actions report-only
- Security confidence enforced per-item: single hard signal = notify/approval only, verified = quarantine; kill after gate + PID identity check; credential files never quarantine targets; dev-tool false-positive narrowing
- Memory: lazy urllib/sqlite/statistics, cli import RSS 21.1->14.3MB VM measured
- Charging/sleep/battery parsers + wake defer; audio/video/document similarity report-only (never auto-delete)
- Install/rollback/uninstall integrity synthetic tests; tests 345 pass/0 fail/0 skip


## 2.3.0 — S+ Intelligence milestone (2026-12-18)
- New intelligence module: lifecycle records, RAM leak trend, runaway CPU,
  battery drain anomaly, storage growth prediction, network jitter/loss
  diagnostics, self-healing checks, security confidence tiers, duplicate
  incremental index, labelled dashboard data.
- Emergency stop: PERF_PLUS_EMERGENCY_STOP=1 pauses all automatic actions.
- Master requirements tracking docs (32 requirements, honest statuses).
- Tests: 98/98 VM (75 existing perf_plus + 23 intelligence).

## 2.2.2 — Security Guard + cross-check gate + incident restore
## 2.2.1 — RAM Guard + SSD clean + duplicates
## 2.2.0 — Perf-Plus

## 2.4.0 (2026-12-18)
- Integration wiring: emergency stop/safe mode early gate, journal recovery first, quarantine vault, notification dedup/severity, security tiers, lifecycle every cycle.
- App protection pre-quit probe (unsaved/child/network/download/build/agent), uncertain=notify.
- Adaptive intelligence: learned baselines, clamped thresholds, workload classification, predictive RAM/storage/battery labelled.
- UI: adaptive/protection/security/duplicates/undo/modules cards, history graphs, dark/light, de-fabricated metrics.
- Fixed 5 long-standing test failures (root causes in TEST_RESULTS.md). 251 pass/0 fail/0 skip.
