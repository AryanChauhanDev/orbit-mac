# Orbit verification

[Source 34f3902](evidence/34f3902/) passed 851 source tests on macOS 27.3.1 arm64 with Python 3.12.16. There were zero failures, errors or skips. The inventory excludes 23 distribution tests.

## Earlier results

v2.5.5 (2026-12-19): 453 pass / 0 fail / 0 skip VM (full suite).
v2.5.4 + round-2 synthetic hardware-exercise (2026-12-19): 419 pass /
0 fail / 0 skip in an isolated `git archive` of committed v2.5.4
(401 baseline) plus tests/test_hardware_exercise_synthetic_round2.py
(18 tests: emergency sentinel mid-sequence, removal gate
trash/post-check/second-scan, quarantine vault + undo-manifest
restore, journal partial recovery, backup dry-run/rollback/tamper,
notification dedup burst + persisted across one-shot processes).
VM SYNTHETIC ONLY (temp dirs, Linux) -- not Mac hardware evidence.
Working-tree note: signed-manifest verification tests fail while
round-2 src edits are unsigned; manifest must be regenerated/signed
before publish. Skips never counted as pass.
v2.5.2 (2026-12-18): 363 pass / 0 fail / 0 skip VM unittest discover. Critical fail-closed + signed-installer suite tests/test_safety_failclosed_v252.py. macOS CI status recorded in SAFETY_GAPS_REPORT (workspace). Skips never counted as pass.
v2.5.1 final verification (2026-12-18): 345 pass / 0 fail / 0 skip VM unittest discover 12.7s. macOS CI: v2.4.0/v2.3.0-release/v2.2.2-release jobs cancelled in runner queue after 15m with 0 steps executed (infrastructure queue starvation, not test failure); latest runs queued at verification time. Skips never counted as pass.
# TEST RESULTS

v2.4.0 VM (Linux, uid 0): 251 pass / 0 fail / 0 skip (unittest discover, 2.26s). Skips are never counted as pass; there were none.
Prior 5 failures root-caused + fixed: (1) m4 network gate-order bug (binary check masked confirmation contract) + env; (2) m5 ownership uid-0 env + root-lookalike invariant; (3) m5 advisories uid-0 env; (4) m6 Safari count uid-0 env; (5) m6 is_orbit_managed_pid uid-0 safety invariant. Fixes: injectable my_uid, uid-0 never user/orbit-managed, gate order config>governor>confirmation>binary. No skip guards added.
New: integration wiring 11, app protection 20, adaptive/UI 37. Incident regression included. py_compile clean. macOS CI runs on push; real-Mac suite by Jarvis unverified (no shell).
