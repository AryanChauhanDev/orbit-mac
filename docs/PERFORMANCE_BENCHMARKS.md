v2.5.1 verification (2026-12-18 20:50 IST Mac): cycle state updated 15:20:56-58Z, history.db 3,469,312B, security_baseline 60,301B, lifecycle 5,199B, intelligence_state 2,031B; battery samples 53%->46% over ~51min active use; cycle interval ~306s; cli import RSS 14.3MB VM measured v2.5.0. Mac idle CPU/RAM/battery-drain/SSD/network per-app still unverified (no shell/entitlements). 7-day evaluation to ~2026-12-25.

## Development preview · 26 December 2026

[Three matched status comparisons](evidence/34f3902/) showed a median paired CPU time increase of 3.87%. Response time fell 3.93% across individual pairs and rose 4.55% in the single reversed-order block. These preliminary results cannot establish a speedup. Sensor scheduling lowered observed monitor CPU from 0.544% to 0.454% of one core in one trial. The target is below 0.1%.

## Historical measurements

# PERFORMANCE BENCHMARKS

Baseline 2026-12-18 19:53 IST: RAM 13.5/16GB, swap 950MB, p=1, disk 340.5G free, battery 80→74% day trend, history.db 3.285MiB, modules 25 files 1,026,041B, VM tests 75/75 in 0.749s, perf_plus import 0.034s RSS +~7MB over bare Python. Mac idle CPU/RAM/battery-drain unverified (no shell). Targets: CPU<0.1%, RAM<25MB, zero bg internet, <0.5pp battery/day — verdict after 7-day data.

v2.4.0 (2026-12-18 20:10-20:20 IST): Mac cycle state files updated within ~2s window (20:10:07-09 IST), history.db 3.45MB, security_baseline 60KB, lifecycle records present. VM import perf_plus+intelligence+hardening 0.093s RSS 18.9MB; +cli 0.104s RSS 22.5MB (vs v2.3.0 perf_plus import 0.034s/+7MB — more modules loaded, not a regression claim). Tests 251 in 2.26s vs 183 in 2.26s (more coverage, same wall time). Mac idle CPU/RAM/battery still unverified (no shell); 7-day evaluation continues to ~2026-12-25. No fabricated improvement %.

Gap-closure perf/autonomy (2026-12-18, VM synthetic, median of 7 fresh
processes; VM CPU contended so treat ms as indicative, module/RSS and
subprocess counts are exact): run-cycle import set 164 modules /
21.55MB RSS / ~173ms wall -> 142 modules / 20.59MB / ~116ms after
threading.Thread instead of concurrent.futures in build_snapshot and
lazy gzip/socket/struct (perf_plus) + lazy socket (dev_env); no
concurrent.futures/gzip/socket loaded on the cycle path. Run cycle
also skips `pmset -g assertions` (3->2 power subprocesses when
uncached), negative-caches unavailable system_profiler SPPower for
3600s (was retried every cycle; --battery/--health still force live),
and reads 2200 log lines only when the weekly summary is due
(0.05ms at the 200-line cap, 1.63ms at 10k lines, saved on ~2015 of
2016 cycles/week). Intelligence cycle at max state (46KB, 2016
storage samples) ~9-12ms VM, unchanged. Mac idle CPU/RAM/battery
still unverified (no shell); 7-day evaluation to ~2026-12-25.

Autonomy conversions (same pass): charging-profile + sleep/wake
recommendations now actually defer heavy scans (housekeeping, heavy
cleanup, Tier-A auto-clean, duplicate hashing, daily latency) when
thermal-unhealthy / low-battery / LPM / charging<80% / unknown
charging (fail-closed) / <10min post-wake / battery-drain anomaly on
battery; manual --clean and critical-disk override, kill switch
PERF_PLUS_HEAVY_DEFER=0, token defer_heavy_scans:<reason>.
Intelligence runaway-CPU/RAM-leak/battery-drain findings now actually
notify via the deduper (previously notify_fn was never passed and
only leak attempted it); still notify-only, never quit/kill.
Storage prediction <=7 days to full runs Tier-A auto-clean early
(force_due bypasses only the 6h clock; config/report/blocked gates,
budget, Trash+undo unchanged). Sleep/wake now receives the real
previous-cycle epoch (was always None/unavailable); drain samples
only recorded on battery, judged on the last 6h.

## v2.5.4 live Mac evidence + round-2 VM benchmarks (2026-12-19)

Live Mac (from GAP_CLOSURE_ROUND2_REPORT.md, state files updated
2026-12-19 09:45 IST): Orbit cycles completing on Dec 19 (history.db
3,584,000 B, lifecycle.jsonl 26,444 B); battery samples 53% (Dec 18
evening) -> 37% (Dec 19 09:45 IST) under active use with charging
episodes in samples -- NOT an idle-drain verdict; storage samples
~118.7 -> 119.9 (units as recorded), prediction +1.579 GB/day,
~215 days to full (labelled estimate); top RAM Safari ~2.29 GB,
ChatGPT ~1.82 GB, Muse ~1.70 GB, protected apps untouched;
dashboard.html still stale (2026-12-10) at that check. Mac idle
CPU/RAM/battery verdict still unverified (no Mac shell); 7-day
evaluation to ~2026-12-25, version-separated (v2.5.4 live Dec 19).

VM synthetic import benchmarks (2026-12-19, Linux x86_64 VM,
Python 3.12.3, committed v2.5.4 tree via `git archive`, median of 7
fresh `python3 -B -s` processes per set, RSS = ru_maxrss; VM wall
times contended/indicative, module counts and RSS stable across
repeat trials). Run-cycle set = cli + dev_env, power, predict,
resources, security, storage, telemetry, governor, self_heal,
perf_plus, intelligence, hardening (enumerated here so the number is
reproducible; the earlier 142-module figure used an unenumerated set,
so 139 vs 142 is a set-definition difference, not an improvement or
regression claim):

| Import set | Modules | RSS warm pycache | Import warm | RSS cold no-pycache | Import cold |
|---|---|---|---|---|---|
| bare python | 68 | 12.3 MB | -- | 12.4 MB | -- |
| cli | 107 | 14.4 MB | ~22 ms | 23.3 MB | ~123 ms |
| perf_plus+intelligence+hardening | 100 | 16.9 MB | ~29 ms | 26.3 MB | ~136 ms |
| cli+perf_plus+intelligence+hardening | 114 | 18.7 MB | ~32 ms | 29.2 MB | ~216 ms |
| run-cycle set (above) | 139 | 20.2 MB | ~46 ms (wall ~86 ms) | 32.0 MB | ~375 ms (wall ~425 ms) |

Comparison with earlier numbers, no fabricated improvement %: cli
14.4 MB warm matches the v2.5.0 14.3 MB claim; run-cycle 20.2 MB warm
is consistent with the v2.5.4 20.59 MB figure. NEW FINDING: the
launcher always runs `python3 -B -s` (bin/sys-auto-optimize) and the
installer copies only `*.py` with no precompile step, so an installed
tree without a pre-existing `__pycache__` recompiles source on every
cycle -- the cold column (run-cycle ~32.0 MB RSS, ~375 ms import on
this VM) is the installed-like cost, and warm-cache numbers understate
it. Mac arm64/Python 3.9.6 figures will differ; installer precompile
(or equivalent) is an open partial, not yet implemented.

VM synthetic cycle timings (same VM, in-process medians, temp dirs):
intelligence_cycle at max state (2016 storage samples, 48,209 B state)
~4.7 ms (docs earlier ~9-12 ms; different load, not an improvement
claim); crosscheck_removal on a 1 MiB duplicate pair ~3.8 ms;
quarantine+restore of 1 MiB ~2.8 ms. Synthetic only -- not Mac
hardware, battery, thermal, or LaunchAgent evidence.
