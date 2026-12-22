"""SHA-256 verified manifest backups and verified atomic rollback."""

import hashlib
import json
import os
import shutil
import stat
import tempfile
import time
from typing import Any, Dict, List, Optional, Tuple

from sys_optimizer import SCHEMA_VERSION
from sys_optimizer.core import (
    BACKUPS_DIR,
    CONF_FILE,
    DOCKER_WRAPPER,
    HOME,
    LAUNCHAGENT_LABEL,
    LAUNCHAGENT_PLIST,
    LOCAL_LIB_PKG,
    LOG_FILE,
    ORBIT_SYMLINK,
    RUNTIME_CONF,
    SYSOPT_BIN,
    SYSOPT_SYMLINK,
    atomic_write_text,
    record_cleanup_event,
    ro_query,
    run_cmd,
)


_LIVE_LAUNCHAGENT_PLIST = os.path.join(HOME, "Library", "LaunchAgents", "com.user.sys-optimizer.plist")


def _norm_target_path(path: str) -> str:
    ap = os.path.abspath(path)
    return os.path.join(os.path.realpath(os.path.dirname(ap)), os.path.basename(ap))


def _is_allowed_restore_target(original_path: Any) -> bool:
    """Validate original_path against the explicit allowlist of ORBIT-managed files."""
    if not isinstance(original_path, str) or not original_path:
        return False
    if not os.path.isabs(original_path) or os.path.normpath(original_path) != original_path:
        return False
    norm_dst = _norm_target_path(original_path)
    # Resolve HOME itself, but never follow redirected subdirectories out of it.
    relative = os.path.relpath(original_path, HOME)
    if (relative.startswith(".." + os.sep)
            or norm_dst != os.path.join(os.path.realpath(HOME), relative)):
        return False
    allowed_exact = {
        _norm_target_path(p)
        for p in (
            SYSOPT_BIN,
            SYSOPT_SYMLINK,
            ORBIT_SYMLINK,
            DOCKER_WRAPPER,
            LAUNCHAGENT_PLIST,
            os.path.join(HOME, ".zshenv"),
            os.path.join(HOME, ".zshrc"),
            CONF_FILE,
            RUNTIME_CONF,
            LOG_FILE,
        )
    }
    if norm_dst in allowed_exact:
        return True
    pkg_real = os.path.realpath(LOCAL_LIB_PKG)
    return (
        os.path.dirname(norm_dst) == pkg_real
        and os.path.basename(norm_dst).endswith(".py")
    )


def _resolve_safe_backup_file(backup_dir: str, relpath: Any) -> Tuple[Optional[str], Optional[str]]:
    """Enforce realpath containment of backup_relpath inside <backup_dir>/files/."""
    if not isinstance(relpath, str) or not relpath or relpath.startswith("/"):
        return None, f"Invalid backup_relpath: {relpath!r}"
    files_path = os.path.join(backup_dir, "files")
    if os.path.islink(files_path):
        return None, "Linked backup files directory"
    files_root = os.path.realpath(files_path)
    joined = os.path.join(backup_dir, relpath)
    if os.path.islink(joined):
        return None, f"Symlink rejected in backup archive: {relpath}"
    cand = os.path.realpath(joined)
    if not cand.startswith(files_root + os.sep):
        return None, f"backup_relpath escapes backup files directory: {relpath}"
    if not os.path.isfile(cand):
        return None, f"Missing backup file: {relpath}"
    return cand, None


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _collect_backup_targets() -> List[Dict[str, Any]]:
    targets: List[Dict[str, Any]] = [
        {"name": "sys-auto-optimize", "path": SYSOPT_BIN, "optional": False},
        {"name": "sysopt", "path": SYSOPT_SYMLINK, "optional": False},
        {"name": "orbit", "path": ORBIT_SYMLINK, "optional": True},
        {"name": "docker", "path": DOCKER_WRAPPER, "optional": False},
        {"name": "com.user.sys-optimizer.plist", "path": LAUNCHAGENT_PLIST, "optional": False},
        {"name": ".zshenv", "path": os.path.join(HOME, ".zshenv"), "optional": False},
        {"name": ".zshrc", "path": os.path.join(HOME, ".zshrc"), "optional": False},
        {"name": "sys-optimizer.conf", "path": CONF_FILE, "optional": True},
        {"name": "sys-optimizer.runtime", "path": RUNTIME_CONF, "optional": True},
        {"name": "sys-optimizer.log", "path": LOG_FILE, "optional": True},
    ]
    if os.path.isdir(LOCAL_LIB_PKG):
        for entry in sorted(os.scandir(LOCAL_LIB_PKG), key=lambda e: e.name):
            if entry.name.endswith(".py") and entry.is_file(follow_symlinks=False):
                targets.append(
                    {"name": f"sys_optimizer/{entry.name}", "path": entry.path, "optional": True}
                )
    return targets


def list_backups() -> List[Dict[str, Any]]:
    """List available SHA-256 backup snapshots newest-first (read-only)."""
    if not os.path.isdir(BACKUPS_DIR):
        return []
    out: List[Dict[str, Any]] = []
    for entry in os.scandir(BACKUPS_DIR):
        if not entry.is_dir(follow_symlinks=False):
            continue
        mpath = os.path.join(entry.path, "manifest.json")
        if not os.path.isfile(mpath):
            continue
        try:
            with open(mpath, "r", encoding="utf-8") as f:
                m = json.load(f)
            out.append(
                {
                    "backup_id": m.get("backup_id", entry.name),
                    "created_at": m.get("created_at", ""),
                    "epoch": int(m.get("epoch", 0)),
                    "reason": m.get("reason", ""),
                    "item_count": len(m.get("items", [])),
                    "path": entry.path,
                }
            )
        except Exception:
            continue
    out.sort(key=lambda x: (x["epoch"], x["backup_id"]), reverse=True)
    return out


def create_backup(
    reason: str = "manual",
    cfg: Optional[Dict[str, int]] = None,
    conn=None,
) -> Dict[str, Any]:
    """Create a SHA-256 verified snapshot and enforce bounded retention (last 10 backups)."""
    now = int(time.time())
    ts = time.strftime("%Y%m%d-%H%M%S", time.localtime(now))
    backup_id = f"snap-{ts}"
    bdir = os.path.join(BACKUPS_DIR, backup_id)
    if os.path.exists(bdir):
        backup_id = f"snap-{ts}-{os.getpid()}"
        bdir = os.path.join(BACKUPS_DIR, backup_id)
    files_dir = os.path.join(bdir, "files")
    os.makedirs(files_dir, exist_ok=True)

    items: List[Dict[str, Any]] = []
    for t in _collect_backup_targets():
        src = t["path"]
        if not os.path.lexists(src):
            if t["optional"]:
                continue
            raise FileNotFoundError(f"Missing required backup target: {src}")
        lst = os.lstat(src)
        if stat.S_ISLNK(lst.st_mode):
            items.append(
                {
                    "name": t["name"],
                    "original_path": src,
                    "backup_relpath": None,
                    "kind": "symlink",
                    "symlink_target": os.readlink(src),
                    "sha256": None,
                    "size": None,
                    "mode": oct(stat.S_IMODE(lst.st_mode)),
                    "mtime_ns": lst.st_mtime_ns,
                }
            )
        else:
            rel = os.path.join("files", t["name"])
            dst = os.path.join(bdir, rel)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copy2(src, dst)
            h_src = _sha256_file(src)
            h_dst = _sha256_file(dst)
            if h_src != h_dst:
                raise RuntimeError(f"SHA-256 verification failed copying {src}")
            items.append(
                {
                    "name": t["name"],
                    "original_path": src,
                    "backup_relpath": rel,
                    "kind": "file",
                    "symlink_target": None,
                    "sha256": h_src,
                    "size": int(lst.st_size),
                    "mode": oct(stat.S_IMODE(lst.st_mode)),
                    "mtime_ns": int(lst.st_mtime_ns),
                }
            )

    created_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now))
    manifest = {
        "backup_id": backup_id,
        "created_at": created_at,
        "epoch": now,
        "reason": reason,
        "schema_version": SCHEMA_VERSION,
        "items": items,
    }
    atomic_write_text(
        os.path.join(bdir, "manifest.json"),
        json.dumps(manifest, indent=2) + "\n",
        mode=0o644,
    )

    # Prune backups beyond MAX_BACKUPS (10), cross-check gated:
    # containment under BACKUPS_DIR + manifest identity (backup_id
    # matches dir) verified here, then gate (protected/identity/
    # in-use/tree-recent) with the newest snapshot's manifest as the
    # keep-copy; postcheck verifies pruned-gone + keep intact.
    # allow_hard_denylist: the "backups" path component is on
    # storage's hard denylist by design; containment + manifest
    # identity above are the equivalent protection for this site.
    from sys_optimizer.storage import _gated_remove

    max_keep = (cfg or {}).get("MAX_BACKUPS", 10)
    all_bkps = list_backups()
    keep_manifest = None
    if all_bkps:
        cand_keep = os.path.join(all_bkps[0]["path"], "manifest.json")
        if os.path.isfile(cand_keep):
            keep_manifest = cand_keep
    pruned_backups = 0
    prune_skipped: List[Dict[str, Any]] = []
    backups_root = os.path.realpath(BACKUPS_DIR)
    for old in all_bkps[max_keep:]:
        old_path = old["path"]
        reason = None
        if os.path.dirname(os.path.realpath(old_path)) != backups_root:
            reason = "outside_backups_dir"
        elif not os.path.basename(old_path).startswith("snap-"):
            reason = "unexpected_backup_name"
        elif keep_manifest and os.path.realpath(old_path) == os.path.dirname(os.path.realpath(keep_manifest)):
            reason = "is_keep_copy"
        else:
            try:
                with open(os.path.join(old_path, "manifest.json"), encoding="utf-8") as fh:
                    if json.load(fh).get("backup_id") != os.path.basename(old_path):
                        reason = "manifest_identity_mismatch"
            except (OSError, ValueError):
                reason = "manifest_unreadable"
        if reason is None:
            ok, reason = _gated_remove(
                old_path,
                is_dir=True,
                keep_path=keep_manifest,
                now=now,
                allow_hard_denylist=True,
            )
            if ok:
                pruned_backups += 1
                continue
        prune_skipped.append({"path": old_path, "reason": reason})

    if conn is not None:
        conn.execute(
            """
            INSERT OR REPLACE INTO backups(backup_id, created_at, epoch, reason, path, item_count, verified)
            VALUES(?, ?, ?, ?, ?, ?, 1)
            """,
            (backup_id, created_at, now, reason, bdir, len(items)),
        )
        record_cleanup_event(
            conn,
            "backup",
            "create_backup",
            backup_id,
            target=bdir,
            status="ok",
            detail={"item_count": len(items), "reason": reason},
            epoch=now,
        )

    return {
        "ok": True,
        "backup_id": backup_id,
        "created_at": created_at,
        "path": bdir,
        "item_count": len(items),
        "verified": True,
        "pruned_backups": pruned_backups,
        "prune_skipped": prune_skipped,
    }


def _restore_identity(path):
    """Track the actual directory entry, including dangling links."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return None
    return (st.st_dev, st.st_ino, st.st_mode, st.st_size, st.st_mtime_ns)


def _restore_validation(path, source):
    shells = (SYSOPT_BIN, DOCKER_WRAPPER, os.path.join(HOME, ".zshenv"), os.path.join(HOME, ".zshrc"))
    if path in shells:
        cmd, label = ["/bin/zsh", "-fn", source], "zsh -n"
    elif path == LAUNCHAGENT_PLIST:
        if _restore_live_agent():
            import plistlib
            try:
                with open(source, "rb") as f:
                    job = plistlib.load(f)
            except plistlib.InvalidFileException as exc:
                raise ValueError("Invalid service property list") from exc
            if (not isinstance(job, dict) or job.get("Label") != LAUNCHAGENT_LABEL
                    or job.get("Program", SYSOPT_BIN) != SYSOPT_BIN
                    or job.get("ProgramArguments") != [SYSOPT_BIN]):
                raise ValueError("Unexpected service label, program or arguments")
        cmd, label = ["/usr/bin/plutil", "-lint", source], "plutil -lint"
    else:
        return None
    rc, _, _ = run_cmd(cmd, timeout=2.0)
    return {"file": path, "check": label, "ok": rc == 0}


def _restore_live_agent():
    # An isolated HOME has the same launchd domain and label as the daily
    # installation. An environment variable alone cannot identify its owner.
    import pwd
    account = pwd.getpwuid(os.getuid()).pw_dir
    return (os.path.realpath(HOME) == os.path.realpath(account)
            and _norm_target_path(LAUNCHAGENT_PLIST) == _norm_target_path(_LIVE_LAUNCHAGENT_PLIST))


def _loaded_agent_matches(domain):
    rc, output, _ = run_cmd(["launchctl", "print", f"{domain}/{LAUNCHAGENT_LABEL}"], timeout=4.0)
    if rc or not output:
        return False
    lines = {line.strip() for line in output.splitlines()}
    return f"path = {LAUNCHAGENT_PLIST}" in lines and f"program = {SYSOPT_BIN}" in lines


def _prepare_restore(snapshot):
    mpath = os.path.join(snapshot["path"], "manifest.json")
    if os.path.islink(mpath):
        raise ValueError("Linked backup manifest")
    with open(mpath, encoding="utf-8") as f:
        manifest = json.load(f)
    if (not isinstance(manifest, dict) or manifest.get("backup_id") != snapshot["backup_id"]
            or not isinstance(manifest.get("items"), list) or not manifest["items"]):
        raise ValueError("Missing or invalid backup entries")
    plan, seen, validations, parents = [], set(), [], set()
    for item in manifest["items"]:
        if not isinstance(item, dict):
            raise ValueError("Invalid backup entry")
        dst = item.get("original_path")
        if not _is_allowed_restore_target(dst) or not os.path.isabs(dst):
            raise ValueError(f"Disallowed restore target in manifest: {dst!r}")
        if _norm_target_path(dst) in seen:
            raise ValueError(f"Repeated restore target: {dst}")
        seen.add(_norm_target_path(dst))
        parent = os.path.dirname(dst)
        if parent not in parents and os.path.isdir(parent):
            parents.add(parent)
            with os.scandir(parent) as entries:
                for prior in entries:
                    if prior.name.startswith(".orbit-rollback-"):
                        raise ValueError(f"Unresolved rollback staging directory: {prior.path}")
        before = _restore_identity(dst)
        kind = item.get("kind")
        entry = dict(item=item, dst=dst, before=before, parent=_norm_target_path(dst))
        if kind == "file":
            if before and not stat.S_ISREG(before[2]):
                raise ValueError(f"Refusing to replace non-file at file restore target: {dst}")
            src, err = _resolve_safe_backup_file(snapshot["path"], item.get("backup_relpath"))
            if err or not src:
                raise ValueError(err or "Invalid backup file")
            if _sha256_file(src) != item.get("sha256"):
                raise ValueError(f"SHA-256 mismatch on {dst}")
            mode = int(str(item.get("mode", "0o644")), 8)
            if not 0 <= mode <= 0o777:
                raise ValueError(f"Invalid restore permissions on {dst}")
            entry.update(src=src, mode=mode)
            check = _restore_validation(dst, src)
            if check:
                if not check["ok"]:
                    raise ValueError(f"Failed {check['check']} validation on {dst}")
                validations.append(check)
        elif kind == "symlink":
            if before and not stat.S_ISLNK(before[2]):
                raise ValueError(f"Refusing to replace non-symlink at symlink restore target: {dst}")
            link = item.get("symlink_target")
            if not isinstance(link, str) or not link or chr(0) in link or dst == LAUNCHAGENT_PLIST:
                raise ValueError(f"Invalid symlink target on {dst}")
        else:
            raise ValueError(f"Unsupported manifest item kind: {kind!r}")
        plan.append(entry)
    return plan, validations


def rollback_backup(
    backup_id: Optional[str] = None,
    dry_run: bool = False,
    conn=None,
) -> Dict[str, Any]:
    """Preflight a snapshot, replace files individually and reverse handled failures."""
    snaps = list_backups()
    if not snaps:
        return {"ok": False, "error": f"No backups found in {BACKUPS_DIR}"}

    target_snap = None
    if backup_id:
        for s in snaps:
            if s["backup_id"] == backup_id:
                target_snap = s
                break
        if target_snap is None:
            return {"ok": False, "error": f"Backup '{backup_id}' not found"}
    else:
        target_snap = snaps[0]

    try:
        plan, validations = _prepare_restore(target_snap)
    except (OSError, ValueError, TypeError, KeyError) as exc:
        return {"ok": False, "error": str(exc)}
    if dry_run:
        return {
            "ok": True, "dry_run": True, "backup_id": target_snap["backup_id"],
            "created_at": target_snap["created_at"], "verified_items": len(plan),
            "would_restore": [{"name": e["item"].get("name"), "kind": e["item"]["kind"],
                               "target": e["dst"]} for e in plan],
        }

    committed, pending = [], []
    service_stopped = False
    domain = f"gui/{os.getuid()}"
    try:
        reload_agent = any(e["dst"] == LAUNCHAGENT_PLIST for e in plan) and _restore_live_agent()
        if reload_agent and not _loaded_agent_matches(domain):
            raise ValueError("Cannot confirm the currently loaded Orbit service")
        # Build all replacements first. Each private staging directory shares
        # a filesystem with the target, so commit and reversal are renames.
        for entry in plan:
            dst, item = entry["dst"], entry["item"]
            parent = os.path.dirname(dst)
            os.makedirs(parent, exist_ok=True)
            if _norm_target_path(dst) != entry["parent"] or _restore_identity(dst) != entry["before"]:
                raise ValueError(f"Restore target changed: {dst}")
            folder = tempfile.mkdtemp(prefix=".orbit-rollback-", dir=parent)
            new, old = os.path.join(folder, "new"), os.path.join(folder, "original")
            entry.update(folder=folder, new=new, old=old, folder_id=_restore_identity(folder)[:2],
                         receipt=os.path.join(folder, "recovery.json"))
            if item["kind"] == "file":
                shutil.copyfile(entry["src"], new)
                os.chmod(new, entry["mode"])
                if _sha256_file(new) != item["sha256"]:
                    raise ValueError(f"Staged file changed: {dst}")
            else:
                os.symlink(item["symlink_target"], new)
            entry["replacement"] = _restore_identity(new)
            if entry["before"]:
                os.link(dst, old, follow_symlinks=False)
                if _restore_identity(old) != entry["before"]:
                    raise ValueError(f"Failed to preserve original: {dst}")
            # Identify the original even after an abrupt worker exit.
            with open(entry["receipt"], "x", encoding="utf-8") as recovery:
                json.dump({"backup_id": target_snap["backup_id"], "destination": dst,
                           "before": entry["before"], "replacement": entry["replacement"]}, recovery)
                recovery.flush()
                os.fsync(recovery.fileno())

        for entry in plan:
            dst = entry["dst"]
            if (_norm_target_path(dst) != entry["parent"] or _restore_identity(dst) != entry["before"]
                    or _restore_identity(entry["new"]) != entry["replacement"]):
                raise ValueError(f"Changed during restore: {dst}")
            os.replace(entry["new"], dst)
            committed.append(entry)
            if _restore_identity(dst) != entry["replacement"]:
                raise ValueError(f"Unverified replacement: {dst}")
            if entry["item"]["kind"] == "file" and _sha256_file(dst) != entry["item"]["sha256"]:
                raise ValueError(f"Restored file changed: {dst}")

        restored = [e["dst"] for e in committed]
        if reload_agent:
            if not _loaded_agent_matches(domain):
                raise ValueError("Service identity changed during restore")
            rc, _, _ = run_cmd(["launchctl", "bootout", f"{domain}/{LAUNCHAGENT_LABEL}"], timeout=4.0)
            if rc:
                raise ValueError("Could not confirm service stop")
            service_stopped = True
            rc, _, _ = run_cmd(["launchctl", "bootstrap", domain, LAUNCHAGENT_PLIST], timeout=4.0)
            if rc or not _loaded_agent_matches(domain):
                raise ValueError("Could not confirm service restart")
    except (OSError, ValueError, TypeError, KeyError) as exc:
        for entry in reversed(committed):
            dst = entry["dst"]
            try:
                if (_norm_target_path(dst) != entry["parent"]
                        or _restore_identity(dst) != entry["replacement"]):
                    raise ValueError("Destination changed during recovery")
                if entry["before"]:
                    if _restore_identity(entry["old"]) != entry["before"]:
                        raise ValueError("Original changed during recovery")
                    os.replace(entry["old"], dst)
                else:
                    os.unlink(dst)  # Only the new, identity-checked replacement.
                if _restore_identity(dst) != entry["before"]:
                    raise ValueError("Recovery not confirmed")
            except (OSError, ValueError):
                pending.append(entry["folder"])
        if service_stopped:
            rc = 1
            if not pending:
                rc, _, _ = run_cmd(["launchctl", "bootstrap", domain, LAUNCHAGENT_PLIST], timeout=4.0)
            if rc or not _loaded_agent_matches(domain):
                pending.append("service_restart")
        return {"ok": False, "error": str(exc), "recovery_pending": pending}
    finally:
        # Gate-exempt temporary artifacts only. Retain unresolved originals.
        for entry in plan:
            folder = entry.get("folder")
            if folder and folder not in pending:
                try:
                    current = _restore_identity(folder)
                    if not current or current[:2] != entry["folder_id"]:
                        pending.append(folder)
                        continue
                    for name in ("old", "new", "receipt"):
                        try:
                            os.unlink(entry[name])
                        except FileNotFoundError:
                            pass
                    os.rmdir(folder)
                except OSError:
                    pending.append(folder)

    if pending:
        return {"ok": False, "error": "Restored but staging cleanup unconfirmed",
                "recovery_pending": pending, "restored": restored}

    if conn is not None:
        record_cleanup_event(
            conn,
            "backup",
            "rollback",
            target_snap["backup_id"],
            target=target_snap["path"],
            status="ok",
            detail={"restored_count": len(restored)},
        )

    return {
        "ok": True,
        "dry_run": False,
        "backup_id": target_snap["backup_id"],
        "restored_count": len(restored),
        "restored": restored,
        "validations": validations,
    }


def verify_backup_snapshot(backup_path: str) -> Dict[str, Any]:
    """Read-only SHA-256 verification of a backup manifest and its files."""
    mpath = os.path.join(backup_path, "manifest.json")
    if not os.path.isfile(mpath):
        return {"verified": False, "error": "manifest.json missing", "checked_files": 0, "checked_symlinks": 0}
    try:
        with open(mpath, "r", encoding="utf-8") as f:
            manifest = json.load(f)
    except Exception as exc:
        return {"verified": False, "error": str(exc), "checked_files": 0, "checked_symlinks": 0}

    items = manifest.get("items", [])
    checked_files = 0
    checked_symlinks = 0
    for item in items:
        if not _is_allowed_restore_target(item.get("original_path")):
            return {
                "verified": False,
                "error": f"Disallowed restore target in manifest: {item.get('original_path')!r}",
                "checked_files": checked_files,
                "checked_symlinks": checked_symlinks,
            }
        kind = item.get("kind")
        if kind == "file":
            rel = item.get("backup_relpath") or ""
            src, rel_err = _resolve_safe_backup_file(backup_path, rel)
            if rel_err or src is None:
                return {
                    "verified": False,
                    "error": rel_err or f"Missing backup file: {rel}",
                    "checked_files": checked_files,
                    "checked_symlinks": checked_symlinks,
                }
            actual = _sha256_file(src)
            if actual != item.get("sha256"):
                return {
                    "verified": False,
                    "error": f"SHA-256 mismatch on {item.get('name')}",
                    "checked_files": checked_files,
                    "checked_symlinks": checked_symlinks,
                }
            checked_files += 1
        elif kind == "symlink":
            if not item.get("symlink_target"):
                return {
                    "verified": False,
                    "error": f"Missing symlink target on {item.get('name')}",
                    "checked_files": checked_files,
                    "checked_symlinks": checked_symlinks,
                }
            checked_symlinks += 1
        else:
            return {
                "verified": False,
                "error": f"Unsupported manifest item kind: {kind!r}",
                "checked_files": checked_files,
                "checked_symlinks": checked_symlinks,
            }

    return {
        "verified": True,
        "error": "",
        "backup_id": manifest.get("backup_id", os.path.basename(backup_path)),
        "created_at": manifest.get("created_at", ""),
        "epoch": int(manifest.get("epoch", 0) or 0),
        "reason": manifest.get("reason", ""),
        "item_count": len(items),
        "checked_files": checked_files,
        "checked_symlinks": checked_symlinks,
    }


def register_backup_in_db(conn, backup_path: str, verified: Optional[bool] = None) -> bool:
    """Register an existing backup manifest directory into SQLite backups table."""
    if conn is None:
        return False
    mpath = os.path.join(backup_path, "manifest.json")
    if not os.path.isfile(mpath):
        return False
    try:
        with open(mpath, "r", encoding="utf-8") as f:
            manifest = json.load(f)
    except Exception:
        return False
    if verified is None:
        ver = verify_backup_snapshot(backup_path)
        is_verified = 1 if ver.get("verified") else 0
    else:
        is_verified = 1 if verified else 0
    backup_id = str(manifest.get("backup_id") or os.path.basename(backup_path))
    created_at = str(manifest.get("created_at") or "")
    epoch = int(manifest.get("epoch", 0) or 0)
    reason = str(manifest.get("reason") or "")
    item_count = len(manifest.get("items", []))
    conn.execute(
        """
        INSERT OR REPLACE INTO backups(backup_id, created_at, epoch, reason, path, item_count, verified)
        VALUES(?, ?, ?, ?, ?, ?, ?)
        """,
        (backup_id, created_at, epoch, reason, os.path.abspath(backup_path), item_count, is_verified),
    )
    return True


def _collect_tmutil_status() -> Dict[str, Any]:
    """Read-only Time Machine status handling Code=17 / empty stdout with rc=0 gracefully."""
    rc_di, out_di, err_di = run_cmd(["tmutil", "destinationinfo"], timeout=3.0)
    di_text = f"{out_di or ''}\n{err_di or ''}".strip()
    destinations_configured = bool(
        rc_di == 0
        and out_di
        and "no destinations configured" not in di_text.lower()
    )
    destinations: List[Dict[str, str]] = []
    if destinations_configured:
        cur: Dict[str, str] = {}
        for ln in out_di.splitlines():
            s = ln.strip()
            if s.startswith("===="):
                if cur:
                    destinations.append(cur)
                    cur = {}
                continue
            if ":" in s:
                k, v = s.split(":", 1)
                cur[k.strip()] = v.strip()
        if cur:
            destinations.append(cur)

    rc_st, out_st, _ = run_cmd(["tmutil", "status"], timeout=3.0)
    running = False
    percent: Optional[str] = None
    phase = ""
    if rc_st == 0 and out_st:
        for ln in out_st.splitlines():
            s = ln.strip().rstrip(";")
            if "=" not in s:
                continue
            k, v = [x.strip().strip('"') for x in s.split("=", 1)]
            if k == "Running":
                running = v == "1"
            elif k == "Percent":
                percent = v
            elif k == "BackupPhase":
                phase = v

    # Note: tmutil latestbackup returns rc=0 with empty stdout + stderr Code=17 when unmounted
    rc_lb, out_lb, err_lb = run_cmd(["tmutil", "latestbackup"], timeout=3.0)
    lb_out = (out_lb or "").strip()
    lb_err = (err_lb or "").strip()
    lb_unavail = (
        rc_lb != 0
        or not lb_out
        or "code=17" in lb_err.lower()
        or "failed to mount" in lb_err.lower()
    )
    latest_backup = None if lb_unavail else lb_out
    latest_note = ""
    if lb_unavail:
        latest_note = lb_err or ("No Time Machine destinations configured" if not destinations_configured else "Unavailable")

    rc_ls, out_ls, _ = run_cmd(["tmutil", "listlocalsnapshots", "/"], timeout=3.0)
    local_snaps = [
        ln.strip()
        for ln in (out_ls or "").splitlines()
        if ln.strip() and not ln.strip().startswith("Snapshots for disk")
    ] if rc_ls == 0 else []

    return {
        "destinations_configured": destinations_configured,
        "destinations": destinations,
        "destinationinfo_detail": di_text,
        "running": running,
        "percent": percent,
        "phase": phase,
        "latest_backup": latest_backup,
        "latest_backup_available": latest_backup is not None,
        "latest_backup_status": "available" if latest_backup is not None else "unavailable",
        "latest_backup_note": latest_note,
        "local_snapshots": local_snaps,
        "local_snapshot_count": len(local_snaps),
    }


def collect_backups_overview(ro_conn=None, verify: bool = True) -> Dict[str, Any]:
    """Unified read-only overview of SHA-256 config backups, recoverability, and Time Machine."""
    snaps = list_backups()
    verified_snaps: List[Dict[str, Any]] = []
    verified_count = 0
    failed_count = 0

    for s in snaps:
        entry = dict(s)
        if verify:
            v = verify_backup_snapshot(s["path"])
            entry["verified"] = bool(v.get("verified"))
            entry["verification_error"] = v.get("error", "")
            entry["checked_files"] = v.get("checked_files", 0)
            entry["checked_symlinks"] = v.get("checked_symlinks", 0)
            if entry["verified"]:
                verified_count += 1
            else:
                failed_count += 1
        else:
            entry["verified"] = None
        verified_snaps.append(entry)

    db_rows = ro_query(
        ro_conn,
        "SELECT backup_id, created_at, epoch, reason, path, item_count, verified FROM backups ORDER BY epoch DESC",
    )
    db_records = [dict(r) for r in db_rows]
    tm = _collect_tmutil_status()

    latest_recoverable = bool(
        verified_snaps and (verified_snaps[0].get("verified") is True if verify else True)
    )
    return {
        "config_backups": {
            "count": len(verified_snaps),
            "verified_count": verified_count,
            "failed_count": failed_count,
            "recoverable": latest_recoverable,
            "latest_backup_id": verified_snaps[0]["backup_id"] if verified_snaps else None,
            "latest_created_at": verified_snaps[0]["created_at"] if verified_snaps else None,
            "snapshots": verified_snaps,
            "db_records": db_records,
        },
        "time_machine": tm,
        "recoverable": latest_recoverable,
        "healthy": latest_recoverable,
    }
