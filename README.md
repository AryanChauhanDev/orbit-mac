# Orbit 3.0.0 · Mac development preview

Orbit monitors CPU, memory, storage, network and power on macOS. Its local console updates each second while visible. A separate background worker adjusts the cost of device probes and records the result.

**Source verification** · [851 tests passed](docs/evidence/34f3902/source-34f3902.json) on Apple Silicon · [Measurements and limitations](docs/evidence/34f3902/) · [Change log](docs/CHANGELOG.md)

![Orbit showing live CPU, memory pressure, disk activity and GPU utilization](docs/evidence/34f3902/Orbit-34f3902-live.png)

[Light dashboard](docs/evidence/34f3902/Orbit-34f3902-light.png) · [Compact layout](docs/evidence/34f3902/Orbit-34f3902-compact.png) · [Audit and effectiveness panel](docs/evidence/34f3902/audit.png)

These screenshots show the isolated development instance on macOS 27.3.1. Its scheduled installation is unverified. Empty history and unavailable sensors are shown as observed.

## What changed

- **[Live monitoring](docs/LIVE_MONITOR.md)** shows fresh readings, distinguishes estimates and clears stale results. Supported GPUs report utilization in Live Activity.
- **[Repair safeguards](docs/FEATURE_AND_CLI_REFERENCE.md)** check cooldown and audit history before Class A actions. Partial or unconfirmed outcomes remain visible.
- **[Rollback](docs/BACKUP_ROLLBACK_AND_PLUGINS.md)** checks the snapshot before replacement and keeps originals available for recovery. Conflicting later edits block automatic retries.
- **Storage** checks file use, keeps a verified original and distinguishes reversible staging from reclaimed space.

## Verify this branch

Run `tools/verification/check-source.sh` with Python 3.12 on macOS. See the [test record](docs/evidence/34f3902/) for scope and exclusions. The worker still exceeded its CPU target. Performance testing is in progress.

This branch is a development snapshot. The following release documentation describes an earlier version. Its packaging, installation and performance claims do not certify this preview.

---

## Legacy documentation · Orbit 2.5.5

[![macOS](https://img.shields.io/badge/macOS-13%2B%20Apple%20Silicon%20%26%20Intel-000000?logo=apple)](https://www.apple.com/macos/)
[![Python](https://img.shields.io/badge/Python-3.9%E2%80%933.14%20(stdlib%20only)-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Zero Sudo](https://img.shields.io/badge/Privileges-Zero%20Sudo-brightgreen.svg)](#honest-scope)
[![Zero Daemon](https://img.shields.io/badge/UI%20Architecture-Zero%20Daemon%20(0%20MB%20Idle)-blue.svg)](#architecture)

ORBIT is a lightweight, local-first, zero-sudo macOS maintenance, adaptive resource governance, network diagnostics, and telemetry platform built with Python's standard library and SQLite WAL.

It runs a closed, verifiable autonomous loop inside a single macOS user LaunchAgent (`StartInterval = 300s`, `Nice = 15`, `ProcessType = Background`):

```text
MONITOR ──▶ DIAGNOSE ──▶ DECIDE ──▶ ACT ──▶ MEASURE ──▶ VERIFY ──▶ RECOVER
```

---

## Verify a local macOS build

From the repository root, [build the disk image](scripts/build-release.sh) and check its SHA-256 digest before distributing it.

```bash
bash scripts/build-release.sh
(cd dist && shasum -a 256 -c SHA256SUMS.txt)
```

The build writes `ORBIT-<version>-macOS.dmg` and its checksum into `dist/`. After installation, run `sysopt --daily-selftest` for a read-only check. See [Contributing](CONTRIBUTING.md) for isolated tests with a temporary home directory.

## Honest Scope

ORBIT is engineered for **real, measurable, Apple-Silicon-safe reliability** — never placebo tweaks or destructive "cleaner" tricks.

| What ORBIT Does | What ORBIT Intentionally Never Does |
|---|---|
| **6-State Smoothness-First Governor** (`NORMAL`, `CONSERVE`, `LOW_POWER`, `THERMAL_PROTECT`, `MEMORY_PROTECT`, `RECOVERY`) with hysteresis, debounce, and observation-based recovery | Never force-kills, suspends, or signals Safari, WebKit, or any user application (`advisory_only=True` is absolute) |
| **Tiered Safe Cache Housekeeping** on strictly allowlisted ORBIT + regenerable dev caches (`pip`, `Homebrew/downloads`, `npm/_cacache`, aged user `DiagnosticReports`) with symlink/traversal/TOCTOU/open-handle guards | Never touches `~/Documents`, `~/Desktop`, `~/Downloads`, `~/.colima`, `Postgres.app`, `~/.local/pgdata`, `ms-playwright`, `~/Library/Safari`, `~/Library/Keychains`, `.git`, `.zshrc`, or `.zshenv` |
| **Non-Root DNS Self-Healing** via `/usr/bin/dscacheutil -flushcache` only when VPN is confirmed inactive, gateway RTT `< 25 ms`, and DNS degrades for 2 consecutive ticks | Never runs `sudo`, never disables SIP/Gatekeeper/TCC/FileVault, never modifies system DNS/Wi-Fi settings, and never disconnects VPN |
| **Automated 24h Latency Baseline** (`networkQuality -c`, skipped on VPN / low battery / thermal pressure) + **Daily 8-Point Working Self-Test** | Never runs a permanent background UI daemon or polling loop; never runs fake "RAM purgers" against macOS unified memory compression |
| **On-Demand Read-Only Local Web UI (`orbit-ui`)** bound strictly to `127.0.0.1` with SWR caching, gzip, and `X-Orbit-Token` CSRF protection | Never uploads telemetry, never opens external ports, and never writes to SQLite from the UI (`mode=ro`, `PRAGMA query_only = ON`) |

---

## Architecture

```text
┌─────────────────────────────────────────────────────────────────────────┐
│  macOS LaunchAgent: com.user.sys-optimizer (Every 300s, Nice 15, BG)    │
└───────────────────────────────┬─────────────────────────────────────────┘
                                │
                                ▼
┌─────────────────────────────────────────────────────────────────────────┐
│  M3 Smoothness-First Governor (6 states, hysteresis, 128 MiB RSS cap)   │
│  ├─ Tiered Housekeeping: micro (≤25f/15MiB) & deep (≤300f/250MiB)       │
│  ├─ Network Intelligence: passive DNS/GW/VPN + non-root DNS self-heal   │
│  ├─ 24h Daily Latency Baseline (networkQuality -c) & 8-pt Self-Test     │
│  └─ App Policies: Safari + WebKit coalition advisories (advisory-only)  │
└───────────────────────────────┬─────────────────────────────────────────┘
                                │ WAL Writer (Schema V4)
                                ▼
┌─────────────────────────────────────────────────────────────────────────┐
│  SQLite Schema V4 (~/.local/share/sys-optimizer/history.db)             │
│  telemetry_samples • network_samples • governor_transitions • kv_cache  │
│  cleanup_events • effectiveness_log • benchmark_runs                    │
└───────────────────────────────┬─────────────────────────────────────────┘
                                │ Strict mode=ro + PRAGMA query_only=ON
                                ▼
┌─────────────────────────────────────────────────────────────────────────┐
│  On-Demand Local Web UI: orbit-ui (127.0.0.1, SWR cache, gzip, CSRF)    │
│  0 MB RAM when closed • Closes cleanly via "Stop UI Server" or Ctrl+C   │
└─────────────────────────────────────────────────────────────────────────┘
```

---

## Measured Performance (MacBook Air M3, 16 GB Unified Memory, Python 3.14.11)

| Metric / Endpoint | Real Measured Value |
|---|---|
| Active ORBIT Self-RSS | **~29 MiB** (hard cap: `128 MiB`) |
| Idle RAM when UI closed | **0 MB** (zero-daemon architecture) |
| `sysopt --network-diagnose --json` | **~70 ms** (parallelized probes) |
| `sysopt --governor --json` | **~99 ms** (lock-free read-only fast path) |
| `sysopt --app-policies --json` | **~146 ms** |
| `sysopt --status --json` | **~151 ms** |
| `orbit-ui GET /api/snapshot` (warm SWR + gzip) | **~3.1 ms** |
| `orbit-ui GET /api/history` (warm SWR + gzip) | **~1.9 ms** |

---

## Quick Start

### Option 1 — One-Click macOS App (`.dmg`)

1. Download the version-matched **`ORBIT-<version>-macOS.dmg`** from [Releases](https://github.com/AryanChauhan4547/orbit-mac/releases/latest).
2. Open the DMG and drag **`ORBIT.app`** to **Applications** (or double-click it directly — right-click → **Open** once if Gatekeeper prompts for an unsigned open-source app).
3. `ORBIT.app` automatically sets up `~/.local/bin/sysopt`, the 300s LaunchAgent, and opens your live **ORBIT 2.1 Web Dashboard**.

### Option 2 — One-Line Terminal Install

```bash
curl -fsSL https://raw.githubusercontent.com/AryanChauhan4547/orbit-mac/main/scripts/quick-install.sh | bash
```

### Option 3 — Clone & Install Manually

```bash
git clone https://github.com/AryanChauhan4547/orbit-mac.git
cd orbit-mac

# Preview installation without modifying your system
./scripts/install.sh --dry-run

# Install (zero sudo, creates ~/.local/share/sys-optimizer/venv & 300s LaunchAgent)
./scripts/install.sh
```

Ensure `~/.local/bin` is in your `PATH`, then verify:

```bash
sysopt --status
sysopt --dry-run-optimize
sysopt --daily-selftest
```

---

## CLI Cheatsheet

| Command | Description |
|---|---|
| `sysopt --status [--json]` | Live system health, governor state, memory, disk, and power summary |
| `sysopt --dry-run-optimize [--json]` | Read-only preview of eligible dev-cache files, DNS self-heal, and notification status |
| `sysopt --daily-selftest [--json]` | Run the 8-point live working self-test (strictly read-only) |
| `sysopt --governor [--json]` | Inspect M3 governor state, hysteresis signals, and recent transitions |
| `sysopt --network-diagnose [--json]` | Parallel DNS latency, gateway RTT, link speed, and VPN posture |
| `sysopt --network-quality --confirm` | Run an explicit on-demand Apple `networkQuality` benchmark |
| `sysopt --doctor` | Run comprehensive environment and integrity diagnostics |
| `orbit-ui` | Launch the on-demand local-only (`127.0.0.1`) web dashboard |
| `orbit-verify-gates --pre-reboot` | Capture a pre-reboot baseline (`--post-reboot` and `--burnin` verify survival) |

---

## Emergency Pause & Uninstall

Pause all automatic optimizations immediately without uninstalling ORBIT or editing config:

```bash
touch ~/.config/sys-optimizer.emergency-disable
# Resume anytime:
rm -f ~/.config/sys-optimizer.emergency-disable
```

Uninstall cleanly (preserves `history.db` and backups by default; pass `--purge` to delete everything):

```bash
./scripts/uninstall.sh
# Or full removal:
./scripts/uninstall.sh --purge
```

---

## Contributing & Security

- See [CONTRIBUTING.md](CONTRIBUTING.md) for local development, isolated testing, and architecture guardrails.
- See [SECURITY.md](SECURITY.md) for ORBIT's safety boundaries, denylist design, and vulnerability reporting.
- Licensed under the [MIT License](LICENSE).

---

## ORBIT 2.5.4 — Perf-Plus (fully automatic, zero manual work)

Strictly additive release: nothing existing removed or changed in meaning; log format preserved, new data only appended.

1. **Culprit naming** — when memory pressure ≥2, free RAM <30%, or swap grows ≥64 MB, the 5-minute log line appends `culprit=Name:MB,cpu=%` (top coalition by phys_footprint). Never auto-kills. `orbit --culprit`
2. **Dev-cache cleaner** — `orbit --dev-cache` dry-run manifest (DerivedData, Homebrew/Yarn/npm/uv caches, node_modules >30 days in clean git projects; allowlist + age + git-dirty gates + budget). `--confirm` moves to Trash with an undo manifest. Never unlinks. If a previous transaction is still awaiting recovery, confirmed dev-cache cleanup stops before staging. Startup and later-cycle recovery retain the original legacy journal while emergency/safe mode is active or supported-platform/safety evidence is unavailable. This admission check does not prove the identity of files in historical journals.
3. **Tier-A auto-clean** — regenerable junk auto-removed every 6h (2 GB budget, weekly 10 GB), Trash + undo, logged as `actions=auto_clean:<size>`. Tier B (Docker/Colima images, APFS snapshots, duplicates, old Trash) is approval-only. Tier C never: documents, Photos, project source, protected logs, git-dirty, recent, system files.
4. **Watchdog** — independent LaunchAgent alerts once per episode if the Orbit log is silent >15 min. `orbit --watchdog`
5. **Log rotation** — rotates >5 MB, keeps 4 gz.
6. **Perf audit** — `orbit --perf-audit`: login items, measured DNS (switch recommended only if >20% faster, never auto-applied), pmset vs governor profile, APFS free-space floor (15%) + snapshots, heavy background processes. Report-only.
7. **Governor auto-switch** — profile recommendation auto-applied with 2-tick hysteresis + 30-min cooldown (eco/maintenance immediate; a manual choice is respected for 24h), logged as `profile:old->new`.
8. **Weekly auto-summary** — JSON + notification: space freed, top culprits, RAM/battery trend, pending Tier-B approvals.

**Autonomy:** everything above runs in the existing 5-minute loop / gated cycles — no CLI use, no log checking, no routine approvals. The only manual touchpoints are Tier-B destructive approvals and security-baseline acceptance. Installer backs up any existing install first and installs the watchdog LaunchAgent automatically.

**Safety:** no sudo, no RAM purgers, no SIP/Gatekeeper changes, no wholesale cache wiping, no TCP sysctl tweaks, no killing Spotlight. Every auto-action has a budget, cooldown, Trash+undo manifest, and fail-open behaviour (new code can never crash the 5-minute loop).

**Install:** download the version-matched DMG from Releases, open it, run `install.sh` (or drag ORBIT.app to Applications). Check the release notes for Apple signing and notarization status. Do not override macOS security warnings. Verify the installation afterwards with `orbit --status`.

## ORBIT 2.5.4.1 — Aggressive RAM Guard

Additive update on top of Perf-Plus; existing alerts/thresholds unchanged.

- **Sensitive RAM alert** — free RAM <30%, memory pressure ≥2, or swap growth ≥128 MB in one 5-minute cycle sends a macOS notification naming the top culprit app + MB (10-minute cooldown, `QUIET_ALERTS` respected), logged as `ram_guard_alert:<free>%`.
- **Idle app auto-band (graceful quit)** — an allowlisted app idle ≥15 min, using >500 MB, not frontmost, and only while RAM is tight (free <35% or pressure ≥2) is gracefully quit (`tell application "X" to quit`, never force-kill; if it prompts/fails, logged as `ram_guard_quit_failed:<App>` and backed off). Max 1 app per cycle, 30-minute cooldown between quits, quit verified next cycle.
- **Notify-only, NEVER auto-closed:** **Codex, ChatGPT** (notification with name+MB only), plus Cursor, Antigravity, Muse. **Apple system processes never closed:** WindowServer, kernel_task, Finder, Dock, Control Centre, loginwindow, coreaudiod, launchd, XprotectService, distnoted, cfprefsd, assistantd and all daemons.
- **Auto-quit allowlist (default, safe apps only):** Xcode, Terminal, Safari, Siri, Music, TV, Podcasts, Stremio, Google Chrome, Spotify, GameOverlayUI. Siri uses a 100 MB minimum (others 500 MB); macOS may relaunch Siri itself — expected and safe; Siri is never disabled in Settings and assistantd/system daemons are never touched. Edit `~/.local/share/sys-optimizer/ram_guard_allowlist.json` (empty list disables auto-quit; changes apply next cycle).
- **Kill-switch:** config/env `PERF_PLUS_RAM_GUARD=0` disables everything, `=notify` is notification-only.

**Install:** download `Orbit-v2.2.1.dmg` from Releases, open it, run `install.sh`. Unsigned DMG — first launch: right-click → Open. Verify with `orbit --status`.

### SSD auto-clean + exact duplicate removal (2.2.1)

- **Tier-A SSD auto-clean** every 6h (2 GB budget, weekly 10 GB): aged (>30d) regenerable caches only — Xcode DerivedData, Homebrew/Yarn/npm/uv/pip caches, old logs, node_modules in clean git projects. Trash + undo manifest. A confirmed move is logged as `auto_clean_staged:<bytes>bytes`; it is not freed disk space. Tier B (Docker images, APFS snapshots, old Trash) approval-only. Tier C never: documents, Photos, source, git-dirty, recent, system.
- **Exact duplicates:** all file types in all non-hidden user folders (Downloads/Desktop/Documents/Pictures/Movies/Music/others), same size + same SHA-256, no minimum size — KB files included. Keep one (Documents > Pictures > Desktop > Movies > Music > Downloads, then oldest), Trash the rest + undo. Weekly deep scan, max 2 GB / 1000 files per run, log `dup_clean:<n>files:<size>`.
- **Visually similar images:** reported as candidates only. A perceptual match never moves either image. If image decoding is unavailable, exact-file matching remains available.
- Never: `~/Library`, system, `.app` bundles, `.git`/source repos, Photos Library internals, hidden folders, symlinks, Orbit's own data.
- `AUTO_CLEAN=0` stops all four scheduled storage-cleanup paths: housekeeping, heavy cleanup, Tier-A caches and exact duplicates. A later governor profile cannot turn them on over that preference. For only one module, use `PERF_PLUS_AUTO_CLEAN=0` or `PERF_PLUS_DUP_CLEAN=0`; use `report` instead of `0` for read-only candidate reports. A report or a reversible Trash move is **not** evidence of disk space reclaimed. Explicit manual cleanup and undo are separate.

## ORBIT 2.5.4.2 — Security Guard (all-category scan)

Baseline + diff watch for things you did not install. First run creates
the baseline and removes **nothing**. Light diff every 5-minute cycle;
heavy scan weekly.

- **Scanned (light, 5-min):** LaunchAgents/Daemons, login items,
  listening ports, unknown outbound connections, reverse-shell /
  curl|sh / base64-exec / crypto-miner process patterns, shell profiles
  (.zshrc/.bash_profile/...), SSH authorized_keys, /etc/hosts, DNS
  servers, proxy config, cron/at jobs, hidden home items, Tor/proxy
  processes, high-CPU unknown processes, credential-path access
  (browser Cookies/Login Data by unknown process), port-scan-like
  connection counts, remote-login / screen-sharing / firewall / SIP /
  Gatekeeper / XProtect status (report-only).
- **Scanned (heavy, weekly):** every file type in Downloads/Desktop/
  Documents/Pictures/Movies/Music, scripts & installers
  (.sh/.py/.js/.command/.workflow/.scpt/.app/.dmg/.pkg/.zip),
  /tmp + /var/tmp executables, Application Support unknowns, browser
  extensions (Chrome/Safari), installed apps (new / unsigned /
  quarantine-xattr / bundle-hash change), system extensions, TCC
  snapshot, exfil-suspect outbound volume (nettop).
- **Notify:** any new/changed item → macOS notification with name/path,
  logged `sec_alert:<category>:<name>`, once per item per day.
- **Auto-remove (quarantine) ONLY very suspicious hard signals:**
  persistence launching from /tmp, hidden folder or Downloads;
  unsigned tmp/hidden process with network; miner/reverse-shell/
  curl-pipe-shell patterns; quarantined persistence; unknown process
  reading browser credential DBs. Process terminated (SIGTERM, SIGKILL
  only if it survives), file/plist moved to **Trash + undo manifest**,
  never unlinked, max 5 per cycle, logged `sec_quarantine:<name>:<reason>`.
- **Never touched:** Codex, ChatGPT (notify only), Cursor, Antigravity,
  Muse, Safari, Xcode, Terminal, Postgres, Apple system/signed
  binaries, user-installed apps in /Applications.
- **Kill-switch:** `PERF_PLUS_SECURITY=0` off, `=notify` notify-only.
- **Honest limits:** no sudo, no kernel firewall, not a full antivirus;
  encrypted traffic content is not inspected. Keep macOS Firewall,
  Gatekeeper and XProtect on — Orbit reports if they change, it does
  not change those settings itself.

**Install:** download `Orbit-v2.2.2.dmg` from Releases, open it, run
`install.sh`. Unsigned DMG — first launch: right-click → Open.
Verify with `orbit --status`.

### Cross-Check Removal Gate + incident restore (2.2.2)

Every removal path (duplicates, SSD Tier-A clean, security quarantine)
now passes a cross-check gate before anything moves to Trash:
identity re-hash, keep-copy exists+hash match (duplicates), protected
scope re-check (project markers/Library/system/.app/Photos/hidden),
in-use check (open by process / modified <10 min), second-scan
re-verify, post-move verification with auto-restore on failure, and an
audit record in the undo manifest. Skips are logged
`crosscheck_skip:<n>` with reasons in the manifest.

Duplicate hardening after the 2026-12-18 incident: first run after
update is report-only; visual, audio and document similarity are always report-only.
Legacy `PERF_PLUS_DUP_VISUAL=1` cannot enable removal. Only a verified,
byte-exact duplicate with a distinct readable retained copy may be staged in Trash.
The original identity and private Trash destination are journaled before any move.
If a batch is interrupted, Orbit checks the pending record before new automatic
work. It never overwrites a recreated original; uncertain entries remain pending.
For a completed batch, copy its `dup_undo_batch:` ID from the activity log.
`orbit --dup-undo --batch <batch-id> --json` previews just that batch without
writing anything. Add `--confirm` only to restore the exact recorded moves.
A path, symlink, changed folder, occupied original, or unsettled staging journal
cannot authorize a restore. This does not undo other batches. The
incident files are auto-restored from Trash by Orbit itself
(`orbit --dup-undo`, also runs in the loop; log `dup_restore:<n>files`)
— no manual Put Back needed.

## ORBIT 2.3.0 — S+ Intelligence milestone

Additive intelligence layer: action lifecycle records
(Observe→Analyze→Predict→Cross-check→Act→Measure→Verify→Rollback),
RAM growth/leak trend with culprit severity + recommendation, runaway
CPU detection, battery drain anomaly, storage growth prediction,
network jitter/packet-loss diagnostics (report-only), self-healing
(config/DB/state/circuit breaker), security confidence tiers, duplicate
incremental index. Emergency stop: `PERF_PLUS_EMERGENCY_STOP=1` pauses
all automatic actions. Requirement tracking: `docs/MASTER_REQUIREMENTS.md`.
DMG unsigned (no Apple Developer credentials): right-click → Open.

### Reading scheduled-cycle evidence

For cycles that reach the reporting step, the UI/CLI keeps the existing single-line
log and appends a separate versioned JSONL record. A readback confirms the record
is visible in the file; it is not proof of durability after a power loss, of faster
performance, or of a successful rollback. Older records are not reinterpreted.

`reported_actions` lists what the cycle reported, including actions before a late
pause. The `measure` field carries only available, scoped observations, such as
two DNS probes or a whole-volume free-space change; neither by itself establishes
that Orbit caused the change. For RAM, a new poll can confirm that all originally
tracked process IDs are gone. It cannot establish how much memory Orbit freed.
When a rollback was not observed, the record says **unverified**, or **not
applicable** if no system action was recorded. A prior journal recovery report
is not proof of rollback for the current cycle.
