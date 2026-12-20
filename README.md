<img src="assets/banner.png" alt="Orbit AI banner" width="100%" />

<div align="center">
<img src="https://skillicons.dev/icons?i=py,apple,sqlite,git,githubactions&theme=dark" alt="Python, macOS, SQLite, Git and GitHub Actions" />
</div>

# ORBIT 2.5.5 — Autonomous, Zero-Sudo macOS Optimization & Telemetry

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

## Orbit console

![Orbit in dark mode showing the governor, storage, network, Safari advisories and two history charts](docs/screenshots/orbit-dark.png)

[Light theme](docs/screenshots/orbit-light.png) · [Compact window](docs/screenshots/orbit-compact.png) · [Audit log and release gates](docs/screenshots/orbit-audit.png)

Captured on Apple Silicon from the [fresh-install candidate](https://github.com/AryanChauhanDev/orbit-mac/commit/fcb747b79f8fc5a21c51ec561c41c2fe92918d95) with an isolated home. The charts show 24 telemetry readings and eight network samples collected over roughly two minutes. The 24h control selects the display window. Empty audit history and pending checks reflect this session.

## Verify a local macOS build

From the repository root, [build the disk image](scripts/build-release.sh) and check its SHA-256 digest before distributing it.

```bash
bash scripts/build-release.sh 2.2.0
(cd dist && shasum -a 256 -c SHA256SUMS.txt)
```

The build writes `ORBIT-2.2.0-macOS.dmg` and its checksum into `dist/`. After installation, run `sysopt --daily-selftest` for a read-only check. See [Contributing](CONTRIBUTING.md) for isolated tests with a temporary home directory.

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

1. Download **`ORBIT-2.2.0-macOS.dmg`** from [Releases](https://github.com/AryanChauhanDev/orbit-mac/releases/latest).
2. Open the DMG and drag **`ORBIT.app`** to **Applications** (or double-click it directly — right-click → **Open** once if Gatekeeper prompts for an unsigned open-source app).
3. `ORBIT.app` automatically sets up `~/.local/bin/sysopt`, the 300s LaunchAgent, and opens your live **ORBIT 2.1 Web Dashboard**.

### Option 2 — One-Line Terminal Install

```bash
curl -fsSL https://raw.githubusercontent.com/AryanChauhanDev/orbit-mac/main/scripts/quick-install.sh | bash
```

### Option 3 — Clone & Install Manually

```bash
git clone https://github.com/AryanChauhanDev/orbit-mac.git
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
2. **Dev-cache cleaner** — `orbit --dev-cache` dry-run manifest (DerivedData, Homebrew/Yarn/npm/uv caches, node_modules >30 days in clean git projects; allowlist + age + git-dirty gates + budget). `--confirm` moves to Trash with an undo manifest. Never unlinks.
3. **Tier-A auto-clean** — regenerable junk auto-removed every 6h (2 GB budget, weekly 10 GB), Trash + undo, logged as `actions=auto_clean:<size>`. Tier B (Docker/Colima images, APFS snapshots, duplicates, old Trash) is approval-only. Tier C never: documents, Photos, project source, protected logs, git-dirty, recent, system files.
4. **Watchdog** — independent LaunchAgent alerts once per episode if the Orbit log is silent >15 min. `orbit --watchdog`
5. **Log rotation** — rotates >5 MB, keeps 4 gz.
6. **Perf audit** — `orbit --perf-audit`: login items, measured DNS (switch recommended only if >20% faster, never auto-applied), pmset vs governor profile, APFS free-space floor (15%) + snapshots, heavy background processes. Report-only.
7. **Governor auto-switch** — profile recommendation auto-applied with 2-tick hysteresis + 30-min cooldown (eco/maintenance immediate; a manual choice is respected for 24h), logged as `profile:old->new`.
8. **Weekly auto-summary** — JSON + notification: space freed, top culprits, RAM/battery trend, pending Tier-B approvals.

**Autonomy:** everything above runs in the existing 5-minute loop / gated cycles — no CLI use, no log checking, no routine approvals. The only manual touchpoints are Tier-B destructive approvals and security-baseline acceptance. Installer backs up any existing install first and installs the watchdog LaunchAgent automatically.

**Safety:** no sudo, no RAM purgers, no SIP/Gatekeeper changes, no wholesale cache wiping, no TCP sysctl tweaks, no killing Spotlight. Every auto-action has a budget, cooldown, Trash+undo manifest, and fail-open behaviour (new code can never crash the 5-minute loop).

**Install:** download `Orbit-v2.2.0.dmg` from Releases, open it, run `install.sh` (or drag ORBIT.app to Applications). The DMG is unsigned (no Apple Developer notarization) — first launch: right-click → Open. Verify afterwards with `orbit --status`.

## ORBIT 2.5.4.1 — Aggressive RAM Guard

Additive update on top of Perf-Plus; existing alerts/thresholds unchanged.

- **Sensitive RAM alert** — free RAM <30%, memory pressure ≥2, or swap growth ≥128 MB in one 5-minute cycle sends a macOS notification naming the top culprit app + MB (10-minute cooldown, `QUIET_ALERTS` respected), logged as `ram_guard_alert:<free>%`.
- **Idle app auto-band (graceful quit)** — an allowlisted app idle ≥15 min, using >500 MB, not frontmost, and only while RAM is tight (free <35% or pressure ≥2) is gracefully quit (`tell application "X" to quit`, never force-kill; if it prompts/fails, logged as `ram_guard_quit_failed:<App>` and backed off). Max 1 app per cycle, 30-minute cooldown between quits, quit verified next cycle.
- **Notify-only, NEVER auto-closed:** **Codex, ChatGPT** (notification with name+MB only), plus Cursor, Antigravity, Muse. **Apple system processes never closed:** WindowServer, kernel_task, Finder, Dock, Control Centre, loginwindow, coreaudiod, launchd, XprotectService, distnoted, cfprefsd, assistantd and all daemons.
- **Auto-quit allowlist (default, safe apps only):** Xcode, Terminal, Safari, Siri, Music, TV, Podcasts, Stremio, Google Chrome, Spotify, GameOverlayUI. Siri uses a 100 MB minimum (others 500 MB); macOS may relaunch Siri itself — expected and safe; Siri is never disabled in Settings and assistantd/system daemons are never touched. Edit `~/.local/share/sys-optimizer/ram_guard_allowlist.json` (empty list disables auto-quit; changes apply next cycle).
- **Kill-switch:** config/env `PERF_PLUS_RAM_GUARD=0` disables everything, `=notify` is notification-only.

**Install:** download `Orbit-v2.2.1.dmg` from Releases, open it, run `install.sh`. Unsigned DMG — first launch: right-click → Open. Verify with `orbit --status`.

### SSD auto-clean + exact duplicate removal (2.2.1)

- **Tier-A SSD auto-clean** every 6h (2 GB budget, weekly 10 GB): aged (>30d) regenerable caches only — Xcode DerivedData, Homebrew/Yarn/npm/uv/pip caches, old logs, node_modules in clean git projects. Trash + undo manifest, logged `auto_clean:<size>`. Tier B (Docker images, APFS snapshots, old Trash) approval-only. Tier C never: documents, Photos, source, git-dirty, recent, system.
- **Exact duplicates:** all file types in all non-hidden user folders (Downloads/Desktop/Documents/Pictures/Movies/Music/others), same size + same SHA-256, no minimum size — KB files included. Keep one (Documents > Pictures > Desktop > Movies > Music > Downloads, then oldest), Trash the rest + undo. Weekly deep scan, max 2 GB / 1000 files per run, log `dup_clean:<n>files:<size>`.
- **Image visual duplicates:** dHash perceptual hash (strict, hamming <=5/64), keep highest resolution then largest. Log `dup_img_clean:<n>:<size>`. If image decode is unavailable, exact-hash only.
- Never: `~/Library`, system, `.app` bundles, `.git`/source repos, Photos Library internals, hidden folders, symlinks, Orbit's own data.
- Kill-switch: `PERF_PLUS_DUP_CLEAN=0` disables, `=report` report-only. Weekly summary reports RAM-guard alerts/quits + SSD/duplicate GB freed for the 1-week measured performance report.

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
update is report-only; image-visual duplicates are report-only unless
`PERF_PLUS_DUP_VISUAL=1` (exact-hash auto-remove unchanged). The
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
