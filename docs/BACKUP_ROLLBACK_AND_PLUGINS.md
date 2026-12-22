# ORBIT Backup, Rollback & Plugins Guide

## Installation & Upgrade Layout
- Main CLI & module package: `~/.local/bin/sys-auto-optimize`, symlinks `sysopt` & `orbit`, wrapper `~/.local/bin/docker`, modules in `~/.local/lib/sys_optimizer/*.py`.
- LaunchAgent: `~/Library/LaunchAgents/com.user.sys-optimizer.plist`.
- Data directory: `~/.local/share/sys-optimizer/` (`history.db`, `dashboard.html`, `backups/`, `quarantine/`, `docs/`, `plugins/`).
- Configuration:
  - User overrides: `~/.config/sys-optimizer.conf` (optional key=int pairs such as `IDLE_SECONDS`, `LOW_BATT_IDLE_SECONDS`, `HEAVY_INTERVAL`).
  - Governor atomic runtime state: `~/.config/sys-optimizer.runtime` (`GOVERNOR_PROFILE`, `IDLE_SECONDS`, `HEAVY_INTERVAL`, `QUIET_ALERTS`, `AUTO_CLEAN`).

## SHA-256 Backup & Rollback Procedure
Backups are stored under `~/.local/share/sys-optimizer/backups/<backup_id>/` with a `manifest.json` recording `sha256`, `size`, `mode`, `mtime_ns`, and symlink targets for:
- `~/.local/bin/sys-auto-optimize`, `sysopt`, `orbit`, `docker`
- `~/.local/lib/sys_optimizer/*.py`
- `~/Library/LaunchAgents/com.user.sys-optimizer.plist`
- `~/.zshenv`, `~/.zshrc`, `~/.config/sys-optimizer.conf`, `~/.config/sys-optimizer.runtime`, `~/.local/share/sys-optimizer.log`

### Commands
1. **Create verified snapshot**:
   ```zsh
   sysopt --backup --reason "pre-change"
   ```
   Retention keeps the newest `MAX_BACKUPS` (`10`) snapshots.
2. **Inspect backups & Time Machine (`--backups`)**:
   ```zsh
   sysopt --backups
   ```
   Re-verifies SHA-256 digests on every stored snapshot and reports Time Machine destination/local snapshot status.
3. **Dry-run rollback preview**:
   ```zsh
   sysopt --rollback [backup_id] --dry-run
   ```
   Checks file hashes, target types, permissions and shell or property list syntax without changing the targets. Conflicting destinations and unresolved staging directories block the operation.
4. **Restore the selected snapshot**
   ```zsh
   sysopt --rollback [backup_id]
   ```
   Orbit stages all replacements before committing any of them. Each replacement is atomic. On a handled failure Orbit reverses earlier replacements in reverse order if their identities still match. It preserves conflicting edits and reports any unresolved originals in `recovery_pending`. An isolated home cannot reload the daily LaunchAgent.

   A crash can interrupt a multi-file restore. Hidden `.orbit-rollback-*` directories beside the targets may contain the original files and a `recovery.json` record. Keep those directories intact until their contents and the current files have been reconciled. Orbit blocks another restore in affected directories to protect later edits. Recovery after an abrupt exit requires review.

## Plugin Manifest Schema (`~/.local/share/sys-optimizer/plugins/<id>/manifest.json`)
Plugin IDs must match `^[a-z0-9][a-z0-9_-]{0,47}$`. All directories and files must be owned by the current user, non-symlinks, and not group/world-writable (`mode & 0o022 == 0`).

### Declarative Plugin Example
```json
{
  "id": "custom-uptime-check",
  "name": "Custom Uptime Probe",
  "version": "1.0.0",
  "permission_scope": "READ_ONLY",
  "kind": "declarative",
  "probes": [
    { "type": "read_only_cmd", "cmd": ["uptime"] },
    { "type": "stat_path", "path": "~/.config/sys-optimizer.runtime" }
  ]
}
```

### Script Plugin Example
```json
{
  "id": "custom-py-probe",
  "name": "Custom Python Probe",
  "version": "1.0.0",
  "permission_scope": "READ_ONLY",
  "kind": "script",
  "entrypoint": "probe.py",
  "sha256": "<64-char-hex-sha256-of-probe.py>"
}
```
Verify SHA-256 manifests (rejecting unverified script plugins) and execute read-only plugins:
```zsh
sysopt --plugins --verify-plugins
```
