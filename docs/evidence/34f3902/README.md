# Orbit local verification

2026-12-26 03:14 UTC

Source commit `34f3902109555f74bebac27814f0758cfddbf1bf` compared with `af53a2b970257aad00b305a117e6d392e068a3b6`. Daily Orbit remains separate.

## Preliminary performance checks

Only three pairs and one reversed-order block were available at capture time. CPU time was higher. The response time moved in opposite directions in the two analyses. The sample is too small to establish a performance or energy improvement.

**3 / 2,016 pairs** with 2,013 remaining. 0 missed intervals, 0 rejected attempts and 1 observed boot sessions. Earlier results include 476 valid pairs for d06fc1d and are excluded here.

Each pair runs the read-only status workload in alternating order on the same Mac, with matching history, launcher and configuration hashes. Power source, thermal state and low-power mode must agree across the pair. Other activity on the Mac varies. Adjacent reversed-order blocks help expose order effects. Positive changes indicate higher cost. Estimated energy can miss short-lived child processes. These results cannot establish whole-device savings.

| Metric | Baseline median | Current median | Median paired change | Balanced change |
|---|---:|---:|---:|---:|
| CPU time (ms) | 1425.58 | 1480.71 | +3.87% | +6.51% |
| Response (ms) | 2084.99 | 2002.97 | -3.93% | +4.55% |
| Peak RSS (MiB) | 26.84 | 26.84 | +0.00% | +0.35% |
| Sampled group RSS (MiB) | 30.11 | 30.20 | +0.21% | +0.31% |
| Estimated group energy (mJ) | 91.52 | 74.24 | -14.18% | -12.59% |

Balanced blocks measured so far — 1. [Paired results](paired-34f3902.json) · [Energy details](energy-34f3902.json)

## Background worker

Fresh sample and healthy journal at report time.

| Natural use | Minutes | Mean CPU (% of one core) | Peak sampled RSS (MiB) | Estimated worker power (mW) |
|---|---:|---:|---:|---:|
| battery active | 7 | 0.483 | 16.11 | 0.583 |
| battery transition | 1 | 0.465 | 14.75 | 0.428 |

The background observations include 2 excluded intervals. Idle requires two minutes without input at both ends of the sample.

## Source and safety checks

Run `tools/verification/check-source.sh` from a checkout on an Apple Silicon Mac with Python 3.12. It runs the local source inventory against a disposable archive of HEAD. The separate hardware fixtures, [browser checks](gui.txt) and performance observations require a running Mac environment.

- [851 source tests passed](source-34f3902.json) with zero failures, errors or skips. 23 distribution checks are excluded.
- [Function coverage](Orbit-function-coverage-34f3902.json) recorded calls to 575 of 764 functions in 35 Python modules. Child processes are excluded. Entry does not establish branch coverage.
- [Disposable fixtures](fixture-34f3902.txt) covered open files, keeper preservation, undo, conflicts, interruption on each side of a move, configuration restore and disk accounting. Staging a duplicate freed zero bytes. Removing an expired 1 MiB file coincided with 1,130,496 additional free bytes across the volume. Other writes and deletions prevent exact attribution.
- The isolated dashboard passed the GPU display check, 61 distinct readings, four history ranges, 50 tab activations across ten widths, access control and missing sample recovery. [Dark](Orbit-34f3902-live.png) · [Light](Orbit-34f3902-light.png) · [Compact](Orbit-34f3902-compact.png)
- Interrupted configuration replacement retains original files and blocks a retry. Reconciliation can require manual review.
- Latest sensor scheduling trial was kept. Worker CPU moved from 0.544% to 0.454% of one core during consecutive 60-sample windows. Target is below 0.1%. Other workloads can influence these observations.
- [Isolated worker recovery](worker-recovery-34f3902.json) is separate from a real Mac reboot.

## Open evidence

A perfect score requires demonstrated resource budgets, reproducible benefits, sustained battery and workload observations, natural sleep and login recovery, and safe real-world outcomes. Unsupported sensors remain unavailable. The 1,000-round target was withdrawn. Distribution and signing are deferred. No publication or daily migration is included.
