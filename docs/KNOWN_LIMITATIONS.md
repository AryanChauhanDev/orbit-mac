# ORBIT Known Limitations (macOS Apple Silicon Non-Root)

## Development preview · 34f3902

Worker CPU exceeds the 0.1% target. Sustained battery impact, natural reboot recovery and system-wide improvements remain open. A hard interruption during a multi-file restore can require manual reconciliation. Temperature and some process counters are unavailable. Light-mode toolbar contrast needs further review. [Verification evidence](evidence/34f3902/)

## Earlier observations

Observed on Apple M3 (`RELEASE_ARM64_T8122`, macOS `27.2.1` build `26B131`, Python `3.9.6`) running strictly in unprivileged user-space without `sudo` or Full Disk Access (FDA):

1. **Wi-Fi SSID / BSSID / NetworkID Redacted (`<redacted>`)**:
   - Without Location Services entitlement / FDA, `ipconfig getsummary en0` and `system_profiler SPAirPortDataType -json` return `<redacted>` for `SSID`, `BSSID`, and `NetworkID`, while `networksetup -getairportnetwork en0` reports unassociated. ORBIT preserves `<redacted>` explicitly with a TCC notice and never fabricates values.
2. **No Battery Temperature Sensor Reported**:
   - `ioreg -r -a -n AppleSmartBattery` and `SPPowerDataType` do not expose an unprivileged battery temperature field on this M3 host; thermal monitoring uses `pmset -g sysload` and `NSProcessInfo.processInfo.thermalState` (`Nominal`/`Fair`/`Serious`/`Critical`), plus SSD NVMe temperature via `diskutil info -plist disk0` when present.
3. **Root / FDA-Only Subsystems (`TCC.db`, `pfctl`, `wdutil`, `TimeMachine.plist`)**:
   - `/Library/Application Support/com.apple.TCC/TCC.db` raises `PermissionError(1)`.
   - `wdutil info` requires `sudo`; `pfctl -s info` exits `1` (`Permission denied`).
   - `/Library/Preferences/com.apple.TimeMachine.plist` is unreadable non-root; Time Machine state is queried exclusively via `tmutil`.
4. **Non-Root Socket & Process Visibility (`netstat -anv` vs `lsof`)**:
   - Non-root `lsof` only inspects processes owned by the current UID, whereas `netstat -anv -p tcp/udp` enumerates both user and system daemon sockets (`process:pid`) without root and completes in ~6 ms.
5. **Time Machine `tmutil latestbackup` Exit-Code Quirk**:
   - When no Time Machine destination is configured or mounted, `tmutil latestbackup` exits `rc=0` with empty `stdout` and `Code=17 "Failed to mount destination."` on `stderr`. `backup.py` checks `tmutil destinationinfo` first and treats empty stdout or `Code=17` / `"failed to mount"` as unavailable regardless of `rc=0`.
6. **Rosetta 2 Detection Without Triggering GUI Install Prompt**:
   - Although `/usr/libexec/rosetta` (`oahd`, `runtime`, `translate_tool`) exists on the system volume, `pkgutil --pkg-info com.apple.pkg.RosettaUpdateAuto` exits `1` and `pgrep -x oahd` exits `1` when Rosetta 2 has not been installed/activated (`sysctl.proc_translated = 0`). ORBIT never runs `arch -x86_64` to avoid triggering a macOS Rosetta installation prompt.
7. **Apple SSD `IOBlockStorageDriver` Latency Counter**:
   - `Latency Time (Read/Write)` in `ioreg -r -c IOBlockStorageDriver -a` reports `0` on Apple Fabric NVMe; ORBIT derives average read/write latency from `Total Time / Operations` (cumulative and per-sample deltas).
8. **Statistical Correlations Do Not Imply Causation**:
   - Cross-Resource Correlation metrics in `predict.py` (`--forecast`, GUI, TUI) compute observational associations across sampled time series and explicitly note `correlation != causation`.

## S+ milestone additions (2.3.0)
- DMG unsigned/not notarized: no Apple Developer credentials available.
- GPU counters, kernel firewall, per-app bandwidth need entitlements/sudo.
- Mac idle CPU/RAM/battery impact unverified without shell access; 7-day
  measured evaluation in progress.

## Battery / thermal / network supported-capability check (2026-12-18)
- Battery: pmset/ioreg/system_profiler state, health, charging and
  drain anomaly are supported non-root and now drive heavy-scan
  deferral + notifications. Changing charge limits or Low Power Mode
  needs sudo/pmset privileges Orbit does not have: recommendation
  only, never attempted.
- Thermal: pmset sysload + NSProcessInfo thermalState supported and
  drive deferral. Fan control / thermal limits need privileged
  helpers: not supported, never attempted. GPU counters still need
  sudo/powermetrics (labelled unavailable).
- Network: DNS cache flush (dscacheutil, non-root) is the supported
  auto-heal and already runs gated/cooldown. Changing DNS servers,
  Wi-Fi association or proxy settings is not authorised/supported
  non-root: recommendation/approval only. Per-app bandwidth still
  needs NetworkExtension entitlement (hint only).

## Round-2 additions (2026-12-19)
- Installed-cycle import cost: launcher always uses `python3 -B -s`
  and the installer does not precompile, so without a pre-existing
  `__pycache__` every cycle recompiles source (VM synthetic run-cycle
  RSS ~32.0 MB cold vs ~20.2 MB warm-cache). Installer precompile is
  an open partial; Mac figures unverified (no shell).
- Synthetic hardware-exercise tests (round 2) run on the Linux VM in
  temp dirs only; they do not prove Mac battery/thermal/GPU/
  LaunchAgent/Trash/notification behaviour. Hardware partials and
  the 7-day evaluation (~2026-12-25) remain open.
- dashboard.html was still stale (2026-12-10) at the Dec 19 morning
  live check; regeneration gap tracked separately.


### Weekly approval-count evidence
A new weekly report can show a current database count for all pending approvals (all risk classes), including an observed zero. The notification names this database queue; independent Security Guard review records are not included. If that read fails, it shows the count as unavailable. Neither the queue count nor even complete seven-day activity-log coverage measures all work or permission prompts handled by the user. `manual_work_for_user` remains `unknown`; historical reports are not rewritten.
