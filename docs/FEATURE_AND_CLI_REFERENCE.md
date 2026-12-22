# ORBIT Feature & CLI Reference

## Module Capabilities (26 feature modules; 28 .py files incl. __init__/__main__)
1. `core.py` — Config loading (`sys-optimizer.conf` / `sys-optimizer.runtime`), protected path constants, atomic writes, SQLite v3 WAL & `immutable=1` readers, `ro_query`, `kv_cache`, bounded retention.
2. `telemetry.py` — Mach `ctypes` host/per-core CPU ticks and `proc_pid_rusage` (`RUSAGE_INFO_V4`), `sysctl`, `vm_stat`, APFS `df -P -k ~`, `pmset -g sysload/batt`, non-blocking `ioreg IOBlockStorageDriver` disk I/O deltas.
3. `resources.py` — `lsappinfo` + `ps` process coalition grouping, Mach `phys_footprint` ranking, logical write & billed energy attribution, runaway CPU detection, `ppid=1` orphan sweep, cooldown-guarded memory alerts.
4. `storage.py` — APFS block-accurate (`st_blocks * 512`) cache scan excluding protected Antigravity/Cursor logs, Xcode DerivedData/Yarn/Homebrew inventory, APFS snapshots, batched `lsof` safe cleanup, report-only SHA-256 duplicate finder.
5. `power.py` — `AppleSmartBattery` `ioreg`, cached `SPPowerDataType` health, `pmset -g assertions`, adaptive schedule synced with `governor.py`.
6. `security.py` — SIP/Gatekeeper/Firewall/FileVault posture, SHA-256 binary/script baseline drift, `netstat -anv` listeners, LaunchAgents/Daemons persistence, plus `--privacy` (SSH/dotfile perms, stealth mode, AirDrop/sharing, TCC boundary checks, symlink targets, outbound flows).
7. `dev_env.py` — Toolchain audit, PATH shadow detection, clean `env -i` zsh PATH verification, `multi-ap` read-only Git health, `--docker` (zero cold-start when Colima stopped), `--postgres` (Postgres 19 cluster & `psql` when listening), `--doctor` (28 checks).
8. `backup.py` — SHA-256 manifest snapshots (`create_backup`, `rollback_backup`, `verify_backup_snapshot`) and `--backups` combining config snapshots with `tmutil`.
9. `network.py` — `netstat -ibn` (`<Link#N>`), `ifconfig` vs `networksetup` private MAC comparison, `route -n get default`, `scutil --dns/--nwi/--proxy`, `ipconfig getsummary en0` (preserving `<redacted>`), `netstat -anv` flows, zero packet capture.
10. `apps_compat.py` — Depth-bounded `.app` inventory, `Info.plist` + pure-Python Mach-O FAT/thin architecture parser, optional batched `mdls`, non-triggering Rosetta 2 status.
11. `hardware_env.py` — Cached `system_profiler` displays/GPU/USB/Bluetooth/Audio, `diskutil info -plist disk0` SSD SMART, `pmset` Sleep/DarkWake/UserWake & drain analysis, `kern.boottime` + `last -10 reboot`.
12. `incidents.py` — Parses `.ips` v2 two-part JSON, `.diag`, `.crash`, `.shutdownStall`, detects boot anomalies, separates observed evidence vs hypotheses, manages Smart Alert Center lifecycle.
13. `timeline.py` — Unified chronological view across `timeline_events`, `cleanup_events`, `alerts`, `incidents`, `approvals`, `backups`, and `last -10 reboot`.
14. `predict.py` — 0–100 Health Score (`30+20+20+15+15`), OLS linear trends (`>=6` samples over `>=25m`), 5-resource `collect_forecast`, and 4-pair Cross-Resource Correlation engine (`correlation != causation`).
15. `twin.py` — Learned `p50`/`p90`/`min`/`max` `twin_baselines`, subsystem dependency graph, and deterministic zero-side-effect `--what-if` simulator.
16. `governor.py` — 7 profiles (`eco`, `balanced`, `performance`, `heavy_dev`, `maintenance`, `diagnostic`, `silent`), persisted to `governor_state` and `~/.config/sys-optimizer.runtime`.
17. `approvals.py` — Class A/B/C policy guard and SQLite approval queue transitions.
18. `self_heal.py` — Class A execution, Class B queuing, Class C blocking, pre/post metrics to `effectiveness_log`.
19. `plugins.py` — `READ_ONLY` plugin discovery, symlink/UID/`0o022` validation, declarative probes & `env -i python3 -B -s -I` isolation.
20. `copilot.py` — Deterministic local-first Q&A with evidence citations (`mode="local_deterministic"`, `external_calls=0`).
21. `dashboard.py` — Dark ANSI TUI, 18-section self-contained offline HTML GUI, and read-only `127.0.0.1:0` HTTP server.
22. `cli.py` + `sys-auto-optimize` — Unified CLI router, lazy loading, and parity pre-parser.
23. `perf_plus.py` — RAM/SSD/duplicate/security guards, cross-check removal gate, Trash+undo (see Perf-Plus Additions below).
24. `intelligence.py` — Lifecycle records, leak/runaway/drain detection (notify-only), confidence tiers, emergency stop.
25. `hardening.py` — Transaction journal recovery, quarantine vault, notification dedup, safe mode, signed-manifest verification.
26. `similarity.py` — Audio/video/document similarity, report-only, never auto-delete.

## 18 Command Center GUI Sections (`dashboard.html` & `--serve`)
1. `overview` · 2. `resources` · 3. `processes` · 4. `storage` · 5. `battery_thermal` · 6. `display_peripherals` · 7. `sleep_wake` · 8. `network` · 9. `security` · 10. `privacy` · 11. `applications` · 12. `developer` (with `/api/section/docker` and `/api/section/postgres` aliases) · 13. `backups` · 14. `incidents` · 15. `timeline` · 16. `forecast_twin` · 17. `governor_autopilot` · 18. `alerts_approvals_plugins_copilot`.

Interactive HTTP read-only endpoints on `sysopt --serve`:
- `GET /`, `GET /api/snapshot`, `GET /api/history`, `GET /api/section/<slug>`
- `GET /api/copilot?q=<question>`, `GET /api/what-if?scenario=<name>`

## Complete CLI Command Reference
Both `sysopt` and `orbit` invoke `sys-auto-optimize` with identical flags (unknown flags exit `2`; `--json` and `--dry-run` compose cleanly):

| Command | Mutates? | Description |
|---|---|---|
| `sysopt` / `orbit` | Yes | Background telemetry, guards, alerts sync, twin update, gated 6h clean |
| `--status` / `--json` | No | Fast summary / JSON snapshot (`<215ms`) |
| `--logs [--lines N]` | No | Tail `sys-optimizer.log` (pure zsh fast-path without `--json`) |
| `--doctor` | No | 28-point syntax, symlink, plist, LaunchAgent, DB & boundary audit |
| `--dashboard` / `--tui [--watch N]` | No | Dark-mode ANSI terminal Command Center |
| `--gui [--no-open]` | Writes HTML | Generate offline 18-section `dashboard.html` (no DB write/lock) |
| `--serve [--no-open]` | No | Read-only `127.0.0.1:0` HTTP server (`600s` idle stop, refuses launchd) |
| `--full-audit [--deep]` | No | Complete 18-domain read-only audit |
| `--health`, `--performance`, `--storage [--dupes [--path D]]`, `--battery`, `--thermal` | No | Core health, CPU/Mach/disk I/O, storage, battery, thermal sections |
| `--display`, `--peripherals`, `--sleep-wake` | No | GPU/displays, USB/BT/Audio/SMART, pmset sleep/darkwake & boot history |
| `--network [--deep]` | No | Interfaces, routing, DNS, proxy, Wi-Fi TCC state, flows (`--deep` pings gateway once) |
| `--security [--verify-hashes]`, `--privacy` | No | Security posture/drift/listeners (`--accept-baseline` mutates), privacy/SSH/TCC bounds |
| `--applications [--deep]`, `--compatibility [--deep]` | No | `.app` inventory, Mach-O archs, Rosetta 2 compatibility |
| `--services`, `--developer`, `--docker`, `--postgres` | No | LaunchAgent, toolchain, Colima/Docker (no cold-start), Postgres 19 |
| `--backups`, `--incidents`, `--timeline [--limit N] [--hours H]`, `--history` | No | SHA-256 + TM backups, DiagnosticReports, unified timeline, DB history |
| `--forecast`, `--recommend`, `--effectiveness [--limit N]` | No | 5-resource OLS horizons + correlations, recommendations, pre/post heal impact |
| `--twin [--what-if SCENARIO]`, `--what-if <scenario>` | No | Learned baselines, dependency graph & zero-side-effect simulator |
| `--profiles` | No | List Governor profiles & active/recommended profile |
| `--profile <name> [--reason TXT]` | Yes | Atomically switch Governor profile (`governor_state` + `.runtime`) |
| `--alerts [--ack ID \| --resolve ID]` | View: No / Ack: Yes | List or ack/resolve Smart Alert Center items |
| `--approvals [--approve ID \| --reject ID]` | View: No / Decide: Yes | List or approve/reject Class B proposals |
| `--plugins [--plugin-id ID] [--verify-plugins]` | No | Validate & run sandboxed `READ_ONLY` plugins |
| `--copilot [--ask "Q"]`, `--ask "Q"` | No | Local deterministic Q&A Copilot with cited evidence |
| `--collect`, `--clean`, `--deep-clean` | Yes | Force telemetry/cache snapshot, safe cleanup, or deep PM cache prune |
| `--self-heal [--rule ID]`, `--backup [--reason TXT]`, `--rollback [ID]` | Yes | Class A/B self-healing, SHA-256 backup, verified atomic rollback |

## Perf-Plus Additions (2026-12-18, `perf_plus.py`)
| Command | Mutates? | Description |
|---|---|---|
| `--culprit` | No | Top memory coalition by phys_footprint; log line gains `culprit=Name:MB,cpu=%` only when pressure>=2, free<30%, or swap grew >=64MB. Never auto-kill. |
| `--dev-cache` | No (dry-run) | Aged (>30d) allowlisted dev-cache manifest: DerivedData/Homebrew/Yarn/npm/uv caches + node_modules in clean git projects. Nothing deleted. |
| `--dev-cache --confirm` | Yes | Move manifest items to Trash + undo manifest JSON in `dev-cache-undo/`. Never unlink. |
| `--watchdog` | Stamp only | Alert once per episode if log silent >15 min; recovery note; log rotation >5MB keep 4 gz. Plist: `com.user.sys-optimizer.watchdog.plist` in share dir (install to ~/Library/LaunchAgents manually). |
| `--perf-audit` | No | Report-only: login items, measured DNS (recommend only if >20% faster, never auto-switch), pmset vs governor profile, APFS free-space floor/snapshots, heavy background processes. |

Auto-clean: Tier A (regenerable aged caches only) runs in the background cycle every 6h, 2GB budget (weekly 10GB, same gates), Trash+undo manifest, `auto_clean_staged:<bytes>bytes` only for confirmed staged files; this is not physical space freed. Tier B (Docker/Colima images, APFS snapshots, duplicates, old Trash) approval/report only. Tier C never: user documents, Photos, project source, protected Antigravity/Cursor logs, git-dirty, recently modified, system files. Config: `PERF_PLUS_AUTO_CLEAN=0` disables, `=report` report-only.

### Scheduled storage cleanup consent

The most restrictive applicable preference wins across the base configuration, the current governor runtime's `AUTO_CLEAN`, and the environment. `AUTO_CLEAN=0` disables automatic housekeeping, heavy cleanup, Tier-A cache staging and exact-duplicate staging. `PERF_PLUS_AUTO_CLEAN` affects Tier-A; `PERF_PLUS_DUP_CLEAN` affects duplicate staging. Their `report` mode may still scan/report on its normal schedule, but cannot stage files. Unreadable or ambiguous consent defers affected work; the app does not repair or rewrite the preference. New scheduled snapshots expose the configured and effective modes, sources, and observation time for all three scopes in `automatic_cleanup_policy`. The read-only dashboard distinguishes eligible, report-only, explicitly off, and blocked (including an unreadable setting or a paused scheduler). Eligibility at that check is not evidence that anything ran.

An explicit `--clean` still invokes its own existing, guarded operation. It is not approval for the other automatic paths. Undo and interrupted recovery are separate. A veto observed partway through work applies to later operations; it does not undo completed work or prove that no concurrent change was possible.

### Self-heal evidence and cooldowns

Class A repairs require readable cooldown history and write access to both the cleanup and effectiveness logs. If either check fails, the rule returns `history_unavailable` before attempting a change. A preview can use read-only history. Three applied, partial or unverified event records for the same rule in the last hour open its circuit. A batch can produce multiple records.

A refusal alone is `skipped`. A signal without confirmed process exit or an unconfirmed Colima stop is `unverified`. Partial symlink quarantine records only the verified count in the effectiveness log. Check the cleanup history for individual unverified destinations before intervening. A missing endpoint makes a metric change unavailable. Logical removal and measured free volume space are separate quantities.
