"""Smart APFS storage scanner, safe cleanup engine, and report-only duplicate detector."""

import hashlib
import os
import shutil
import stat
import subprocess
import time
from typing import Any, Dict, List, Optional, Set, Tuple

from sys_optimizer import cleanup_policy as _cp
from sys_optimizer.core import (
    DETERMINISTIC_PATH,
    SYSTEM_LSOF,
    HEAVY_STAMP,
    HOME,
    PROTECTED_PATHS,
    TCC_LAUNCHAGENT_SKIP_DIRS,
    atomic_write_text,
    format_bytes,
    get_cached,
    run_cmd,
    set_cached,
)

_DUPES_SKIP_DIR_NAMES = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "ms-playwright",
    ".colima",
    ".lima",
    "pgdata",
    "pglogs",
}

_PROTECTED_ABS = {os.path.abspath(p) for p in PROTECTED_PATHS}
_PROTECTED_REAL = {os.path.realpath(p) for p in PROTECTED_PATHS}


def scan_dir_stats(path: str) -> Dict[str, int]:
    """Scan directory using os.scandir(follow_symlinks=False) and APFS st_blocks * 512."""
    if not os.path.exists(path):
        return {
            "exists": 0,
            "disk_bytes": 0,
            "logical_bytes": 0,
            "file_count": 0,
            "tcc_denied_count": 0,
        }
    try:
        lst = os.lstat(path)
    except PermissionError:
        return {
            "exists": 1,
            "disk_bytes": 0,
            "logical_bytes": 0,
            "file_count": 0,
            "tcc_denied_count": 1,
        }
    except OSError:
        return {
            "exists": 0,
            "disk_bytes": 0,
            "logical_bytes": 0,
            "file_count": 0,
            "tcc_denied_count": 0,
        }

    if stat.S_ISLNK(lst.st_mode):
        return {
            "exists": 1,
            "disk_bytes": 0,
            "logical_bytes": 0,
            "file_count": 0,
            "tcc_denied_count": 0,
        }
    if not stat.S_ISDIR(lst.st_mode):
        return {
            "exists": 1,
            "disk_bytes": int(getattr(lst, "st_blocks", 0)) * 512,
            "logical_bytes": int(lst.st_size),
            "file_count": 1,
            "tcc_denied_count": 0,
        }

    disk_bytes = 0
    logical_bytes = 0
    file_count = 0
    tcc_denied = 0
    seen_inodes: Set[Tuple[int, int]] = set()
    stack: List[str] = [path]

    while stack:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    try:
                        if entry.is_symlink():
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(entry.path)
                        elif entry.is_file(follow_symlinks=False):
                            st = entry.stat(follow_symlinks=False)
                            ino_key = (int(st.st_dev), int(st.st_ino))
                            if ino_key in seen_inodes:
                                continue
                            seen_inodes.add(ino_key)
                            disk_bytes += int(getattr(st, "st_blocks", 0)) * 512
                            logical_bytes += int(st.st_size)
                            file_count += 1
                    except PermissionError:
                        tcc_denied += 1
                    except OSError:
                        continue
        except PermissionError:
            tcc_denied += 1
        except OSError:
            continue

    return {
        "exists": 1,
        "disk_bytes": disk_bytes,
        "logical_bytes": logical_bytes,
        "file_count": file_count,
        "tcc_denied_count": tcc_denied,
    }


def _scan_children_breakdown(parent_dir: str, top_n: int = 10) -> Dict[str, Any]:
    """Scan immediate children of parent_dir safely, reporting TCC denials."""
    total_disk = 0
    total_logical = 0
    total_files = 0
    tcc_denied = 0
    items: List[Dict[str, Any]] = []
    if not os.path.isdir(parent_dir):
        return {
            "disk_bytes": 0,
            "logical_bytes": 0,
            "file_count": 0,
            "tcc_denied_count": 0,
            "top_entries": [],
        }
    try:
        with os.scandir(parent_dir) as it:
            for entry in it:
                if entry.is_symlink():
                    continue
                stats = scan_dir_stats(entry.path)
                total_disk += stats["disk_bytes"]
                total_logical += stats["logical_bytes"]
                total_files += stats["file_count"]
                tcc_denied += stats["tcc_denied_count"]
                if stats["disk_bytes"] > 0:
                    items.append(
                        {
                            "name": entry.name,
                            "path": entry.path,
                            "disk_bytes": stats["disk_bytes"],
                            "disk_human": format_bytes(stats["disk_bytes"]),
                            "logical_bytes": stats["logical_bytes"],
                            "file_count": stats["file_count"],
                            "protected": os.path.abspath(entry.path) in _PROTECTED_ABS,
                        }
                    )
    except PermissionError:
        tcc_denied += 1
    except OSError:
        pass

    items.sort(key=lambda x: x["disk_bytes"], reverse=True)
    return {
        "disk_bytes": total_disk,
        "logical_bytes": total_logical,
        "file_count": total_files,
        "tcc_denied_count": tcc_denied,
        "top_entries": items[:top_n],
    }


def get_apfs_snapshots() -> Dict[str, Any]:
    """Inspect Time Machine local snapshots and APFS volume snapshots read-only."""
    rc_tm, out_tm, _ = run_cmd(["tmutil", "listlocalsnapshots", "/"], timeout=3.0)
    tm_snaps = [
        ln.strip()
        for ln in (out_tm or "").splitlines()
        if ln.strip() and not ln.strip().startswith("Snapshots for disk")
    ] if rc_tm == 0 else []

    rc_du, out_du, _ = run_cmd(["diskutil", "apfs", "listSnapshots", "/"], timeout=4.0)
    apfs_count = 0
    apfs_lines: List[str] = []
    if rc_du == 0 and out_du:
        for ln in out_du.splitlines():
            s = ln.strip()
            if s.startswith("Name:") or s.startswith("Purgeable:") or s.startswith("XID:"):
                apfs_lines.append(s)
            if s.startswith("Name:"):
                apfs_count += 1

    return {
        "tm_local_snapshots": tm_snaps,
        "tm_count": len(tm_snaps),
        "root_apfs_snapshots_count": apfs_count,
        "root_apfs_details": apfs_lines[:12],
    }


def _collect_ecosystem_caches() -> Dict[str, Any]:
    """Read-only inventory for Xcode DerivedData, Yarn, and Homebrew caches."""
    dd_dir = os.path.join(HOME, "Library", "Developer", "Xcode", "DerivedData")
    xcode_app = os.path.isdir("/Applications/Xcode.app")
    dd_exists = os.path.isdir(dd_dir)
    xcode_installed = bool(xcode_app or dd_exists)
    dd_stats = scan_dir_stats(dd_dir) if dd_exists else {"disk_bytes": 0, "file_count": 0}

    yarn_bin = shutil.which("yarn", path=DETERMINISTIC_PATH)
    yarn_dirs = [
        p
        for p in (
            os.path.join(HOME, "Library", "Caches", "Yarn"),
            os.path.join(HOME, ".cache", "yarn"),
            os.path.join(HOME, ".yarn", "cache"),
        )
        if os.path.isdir(p)
    ]
    yarn_installed = bool(yarn_bin or yarn_dirs)
    yarn_bytes = 0
    yarn_files = 0
    for yd in yarn_dirs:
        ys = scan_dir_stats(yd)
        yarn_bytes += ys["disk_bytes"]
        yarn_files += ys["file_count"]

    brew_bin = shutil.which("brew", path=DETERMINISTIC_PATH) or next(
        (p for p in ("/opt/homebrew/bin/brew", "/usr/local/bin/brew") if os.path.isfile(p)),
        None,
    )
    brew_cache_dir = os.path.join(HOME, "Library", "Caches", "Homebrew")
    brew_cache_exists = os.path.isdir(brew_cache_dir)
    brew_installed = bool(brew_bin or brew_cache_exists)
    brew_stats = scan_dir_stats(brew_cache_dir) if brew_cache_exists else {"disk_bytes": 0, "file_count": 0}

    return {
        "xcode_derived_data": {
            "installed": xcode_installed,
            "path": dd_dir,
            "exists": dd_exists,
            "disk_bytes": dd_stats["disk_bytes"],
            "disk_human": format_bytes(dd_stats["disk_bytes"]),
            "file_count": dd_stats["file_count"],
        },
        "yarn": {
            "installed": yarn_installed,
            "bin": yarn_bin or "",
            "paths": yarn_dirs,
            "disk_bytes": yarn_bytes,
            "disk_human": format_bytes(yarn_bytes),
            "file_count": yarn_files,
        },
        "homebrew": {
            "installed": brew_installed,
            "bin": brew_bin or "",
            "cache_path": brew_cache_dir,
            "exists": brew_cache_exists,
            "disk_bytes": brew_stats["disk_bytes"],
            "disk_human": format_bytes(brew_stats["disk_bytes"]),
            "file_count": brew_stats["file_count"],
        },
    }


def collect_cache_sizes(
    ro_conn=None,
    force_live: bool = False,
    include_snapshots: bool = False,
) -> Dict[str, Any]:
    """Collect dev/user cache sizes (cached 900s in hot paths; live on --storage/--collect)."""
    now = int(time.time())
    if not force_live and ro_conn is not None:
        cached = get_cached(ro_conn, "storage_caches_v2", now=now)
        if isinstance(cached, dict) and "caches_kb" in cached:
            if "ecosystem_caches" not in cached:
                cached = dict(cached)
                cached["ecosystem_caches"] = _collect_ecosystem_caches()
            if include_snapshots and "snapshots" not in cached:
                cached = dict(cached)
                cached["snapshots"] = get_apfs_snapshots()
            return cached

    npm_dir = os.path.join(HOME, ".npm", "_cacache")
    dot_cache_dir = os.path.join(HOME, ".cache")
    uv_dir = os.path.join(HOME, ".cache", "uv")
    bun_dir = os.path.join(HOME, ".bun", "install", "cache")
    pnpm_dir = os.path.join(HOME, "Library", "pnpm", "store")
    if not os.path.isdir(pnpm_dir):
        pnpm_dir = os.path.join(HOME, ".local", "share", "pnpm", "store")
    lib_caches_dir = os.path.join(HOME, "Library", "Caches")

    prot_pw = os.path.join(HOME, "Library", "Caches", "ms-playwright")
    prot_colima_cache = os.path.join(HOME, "Library", "Caches", "colima")
    prot_colima_vm = os.path.join(HOME, ".colima")
    prot_lima = os.path.join(HOME, ".local", "share", "lima")
    prot_pgdata = os.path.join(HOME, ".local", "pgdata")
    prot_pglogs = os.path.join(HOME, ".local", "pglogs")
    prot_ag_logs = os.path.join(HOME, "Library", "Logs", "Antigravity")
    prot_cur_logs = os.path.join(HOME, "Library", "Logs", "Cursor")

    npm_s = scan_dir_stats(npm_dir)
    dot_s = _scan_children_breakdown(dot_cache_dir, top_n=8)
    uv_s = scan_dir_stats(uv_dir)
    bun_s = scan_dir_stats(bun_dir)
    pnpm_s = scan_dir_stats(pnpm_dir)
    lib_s = _scan_children_breakdown(lib_caches_dir, top_n=12)

    pw_s = scan_dir_stats(prot_pw)
    cc_s = scan_dir_stats(prot_colima_cache)
    cv_s = scan_dir_stats(prot_colima_vm)
    lm_s = scan_dir_stats(prot_lima)
    pgd_s = scan_dir_stats(prot_pgdata)
    pgl_s = scan_dir_stats(prot_pglogs)
    ag_logs_s = scan_dir_stats(prot_ag_logs)
    cur_logs_s = scan_dir_stats(prot_cur_logs)
    lib_logs_s = scan_dir_stats(os.path.join(HOME, "Library", "Logs"))
    eco_caches = _collect_ecosystem_caches()

    def to_kb(b: int) -> int:
        return int(b // 1024)

    caches_kb = {
        "npm_cacache": to_kb(npm_s["disk_bytes"]),
        "dot_cache": to_kb(dot_s["disk_bytes"]),
        "uv_cache": to_kb(uv_s["disk_bytes"]),
        "bun_cache": to_kb(bun_s["disk_bytes"]),
        "pnpm_store": to_kb(pnpm_s["disk_bytes"]),
        "library_caches_readable": to_kb(lib_s["disk_bytes"]),
        "protected_ms_playwright": to_kb(pw_s["disk_bytes"]),
        "protected_colima_cache": to_kb(cc_s["disk_bytes"]),
        "protected_colima_vm": to_kb(cv_s["disk_bytes"]),
    }

    # Reclaimable estimate excludes protected playwright/colima/lima/pgdata & Antigravity/Cursor logs
    lib_reclaimable_bytes = max(
        0, lib_s["disk_bytes"] - pw_s["disk_bytes"] - cc_s["disk_bytes"]
    )
    lib_logs_reclaimable_bytes = max(
        0, lib_logs_s["disk_bytes"] - ag_logs_s["disk_bytes"] - cur_logs_s["disk_bytes"]
    )
    total_reclaimable_bytes = (
        npm_s["disk_bytes"]
        + dot_s["disk_bytes"]
        + bun_s["disk_bytes"]
        + pnpm_s["disk_bytes"]
        + lib_reclaimable_bytes
        + lib_logs_reclaimable_bytes
    )

    pglog_oversized: List[Dict[str, Any]] = []
    if os.path.isdir(prot_pglogs):
        try:
            with os.scandir(prot_pglogs) as it:
                for entry in it:
                    if entry.name.endswith(".log") and entry.is_file(follow_symlinks=False):
                        sz = entry.stat(follow_symlinks=False).st_size
                        if sz > 5242880:
                            pglog_oversized.append({"path": entry.path, "bytes": sz})
        except OSError:
            pass

    result: Dict[str, Any] = {
        "updated_epoch": now,
        "caches_kb": caches_kb,
        "total_reclaimable_bytes": total_reclaimable_bytes,
        "total_reclaimable_human": format_bytes(total_reclaimable_bytes),
        "tcc_denied_count": lib_s["tcc_denied_count"] + dot_s["tcc_denied_count"],
        "library_caches_logical_bytes": lib_s["logical_bytes"],
        "library_logs_bytes": lib_logs_s["disk_bytes"],
        "library_logs_reclaimable_bytes": lib_logs_reclaimable_bytes,
        "protected_bytes": {
            "ms_playwright": pw_s["disk_bytes"],
            "colima_cache": cc_s["disk_bytes"],
            "colima_vm_disk": cv_s["disk_bytes"],
            "colima_vm_logical": cv_s["logical_bytes"],
            "lima": lm_s["disk_bytes"],
            "pgdata": pgd_s["disk_bytes"],
            "pglogs": pgl_s["disk_bytes"],
            "antigravity_logs": ag_logs_s["disk_bytes"],
            "cursor_logs": cur_logs_s["disk_bytes"],
        },
        "ecosystem_caches": eco_caches,
        "pglogs_oversized": pglog_oversized,
        "top_library_caches": lib_s["top_entries"],
        "top_dot_caches": dot_s["top_entries"],
    }
    if include_snapshots:
        result["snapshots"] = get_apfs_snapshots()
    return result


def is_path_in_use_or_socket(entry: str) -> bool:
    """Return True if path is a socket, lock/pid file, or held open by lsof."""
    bname = os.path.basename(entry)
    try:
        st = os.lstat(entry)
        if stat.S_ISSOCK(st.st_mode):
            return True
    except OSError:
        return True
    if bname.endswith((".sock", ".lock", ".pid")) or bname.startswith(".s."):
        return True

    if os.path.isdir(entry):
        stack = [entry]
        while stack:
            cur = stack.pop()
            try:
                with os.scandir(cur) as it:
                    for item in it:
                        if item.is_symlink():
                            continue
                        n = item.name
                        if n.endswith((".sock", ".lock", ".pid")) or n.startswith(".s."):
                            return True
                        try:
                            ist = item.stat(follow_symlinks=False)
                            if stat.S_ISSOCK(ist.st_mode):
                                return True
                            if stat.S_ISDIR(ist.st_mode):
                                stack.append(item.path)
                        except OSError:
                            return True
            except OSError:
                return True
        args = ["+D", entry]
    else:
        args = ["--", entry]
    rc, out, err = run_cmd([SYSTEM_LSOF, "-nP", *args], timeout=3.0)
    return not (rc == 1 and out == "" and err == "")


def _is_process_running(name: str) -> bool:
    # Only an unambiguous "no matches" permits cleanup.
    rc, out, err = run_cmd(["pgrep", "-x", name], timeout=2.0)
    return rc != 1 or bool((out or "").strip() or (err or "").strip())


def _lima_cleanup_allowed() -> bool:
    from sys_optimizer.dev_env import COLIMA_BIN, _confirmed_stopped
    if any(os.environ.get(key) for key in ("COLIMA_HOME", "LIMA_HOME", "COLIMA_PROFILE")):
        return False
    return (_confirmed_stopped(*run_cmd([COLIMA_BIN, "status"], timeout=3.0))
            and not _is_process_running("limactl")
            and not _is_process_running("qemu-system-aarch64"))


def _batch_open_paths(paths: List[str]) -> Optional[Set[str]]:
    """Query lsof -F n in batches to minimize per-file subprocess spawns.

    Returns a set of open path strings (including realpaths), or None if lsof failed.
    """
    if not paths:
        return set()
    open_paths: Set[str] = set()
    chunk_size = 100
    for i in range(0, len(paths), chunk_size):
        chunk = paths[i : i + chunk_size]
        rc, out, err = run_cmd([SYSTEM_LSOF, "-nP", "-F", "n", "--"] + chunk, timeout=3.0)
        if err or rc not in (0, 1):
            return None
        if rc == 1 and out == "":
            continue
        # Every file descriptor must identify a requested path. Ambiguous
        # aliases, truncated records and warnings cannot clear other files.
        targets = {os.path.realpath(p) for p in chunk}
        state = "start"
        for line in out.splitlines():
            if line.startswith("p") and line[1:].isdigit() and state in ("start", "named"):
                state = "process"
            elif line.startswith("f") and line[1:] and state in ("process", "named"):
                state = "file"
            elif line.startswith("n/") and state == "file":
                path = line[1:]
                resolved = os.path.realpath(path)
                if resolved not in targets:
                    return None
                open_paths.update((path, resolved))
                state = "named"
            else:
                return None
        # A mix of held and unused paths returns status 1 on macOS.
        if state != "named":
            return None
    return open_paths


def _entry_size_bytes(path: str) -> int:
    stats = scan_dir_stats(path)
    return stats["disk_bytes"]


# ---------------------------------------------------------------------------
# v2.5 universal cross-check gate coverage.
# Every AUTO destructive site in this module (and, via lazy import of
# _gated_remove/_crosscheck_gate, in self_heal.py and backup.py) routes
# through perf_plus.crosscheck_removal before removal and a postcheck
# after. perf_plus imports nothing from sys_optimizer (checked: stdlib
# only), so there is no import cycle either way; the import is still
# lazy inside the function so storage stays importable and auto
# removal FAILS CLOSED (report-only) if the gate is unavailable.
# scope="cache": the gate's dup-scope protected/recent rules would
# block legitimate ~/Library/Caches and hidden-cache targets, so this
# wrapper adds cache-appropriate protected + recently-modified checks
# itself and lets the gate do identity (size/hash), in-use (lsof) and
# second-scan verification. Directory trees: the root is gated and the
# tree is scanned for socket/lock/pid entries and recently-modified
# contents; an unscannable/oversized tree blocks auto removal.
# Exempt (documented at each site): own-artifact tmp/lockfile unlink,
# empty-dir rmdir (fails if non-empty, no data can be lost), and
# in-place log tail-truncation preserving the active inode.
# ---------------------------------------------------------------------------
_GATE_RECENT_SEC = 600
_GATE_TREE_MAX_ENTRIES = 50000


def _gate_protected_reason(path: str, allow_hard_denylist: bool = False) -> Optional[str]:
    ap = os.path.abspath(path)
    if ap in ("/", os.path.abspath(HOME)):
        return "protected:root_or_home"
    if ap.startswith(("/System/", "/usr/", "/bin/", "/sbin/", "/Library/Apple/")):
        return "protected:system_path"
    if ".app/" in ap + "/" or "Photos Library" in ap or ".photoslibrary" in ap:
        return "protected:app_or_photos_bundle"
    if not allow_hard_denylist and _is_hard_denylisted_path(ap):
        return "protected:hard_denylist"
    return None


def _gate_tree_reason(path: str, now: float) -> Optional[str]:
    count = 0
    walk_failed = False

    def onerror(_exc: OSError) -> None:
        nonlocal walk_failed
        # os.walk drops unreadable or disappeared entries by default.
        walk_failed = True

    try:
        for root, dirs, files in os.walk(path, onerror=onerror, followlinks=False):
            if walk_failed:
                return "tree_scan_failed"
            for name in dirs + files:
                count += 1
                if count > _GATE_TREE_MAX_ENTRIES:
                    return "tree_too_large_unverified"
                if name.endswith((".sock", ".lock", ".pid")) or name.startswith(".s."):
                    return "tree_contains_socket_lock_pid"
                try:
                    st = os.lstat(os.path.join(root, name))
                except OSError:
                    return "tree_stat_failed"
                if st.st_uid != os.getuid():
                    return "tree_owner_mismatch"
                if stat.S_ISLNK(st.st_mode):
                    return "tree_contains_symlink"
                if stat.S_ISREG(st.st_mode) and st.st_nlink != 1:
                    return "tree_contains_multilink"
                if stat.S_ISSOCK(st.st_mode):
                    return "tree_contains_socket"
                if now - st.st_mtime < _GATE_RECENT_SEC:
                    return "recently_modified_in_tree"
    except OSError:
        return "tree_scan_failed"
    return "tree_scan_failed" if walk_failed else None


def _crosscheck_gate(
    path: str,
    scope: str = "cache",
    expected_size: Optional[int] = None,
    expected_hash: Optional[str] = None,
    keep_path: Optional[str] = None,
    now: Optional[float] = None,
    manual_confirm: bool = False,
    open_paths: Optional[Set[str]] = None,
    allow_hard_denylist: bool = False,
    tree_scan: bool = True,
) -> Dict[str, Any]:
    """Cross-check gate for one removal. manual_confirm (approval- or
    user-confirmed cleanup) bypasses only the root recently-modified
    check; protected, identity, in-use and tree checks still apply --
    the gate API has no confirm flag, so this is the confirm path."""
    now = time.time() if now is None else now
    prot = _gate_protected_reason(path, allow_hard_denylist=allow_hard_denylist)
    if prot:
        return {"ok": False, "skip_reason": prot, "path": path}
    try:
        st = os.lstat(path)
    except OSError:
        return {"ok": False, "skip_reason": "missing_or_symlink", "path": path}
    if stat.S_ISLNK(st.st_mode):
        return {"ok": False, "skip_reason": "missing_or_symlink", "path": path}
    if not manual_confirm and now - st.st_mtime < _GATE_RECENT_SEC:
        return {"ok": False, "skip_reason": "recently_modified", "path": path}
    if tree_scan and stat.S_ISDIR(st.st_mode):
        tree_reason = _gate_tree_reason(path, now)
        if tree_reason:
            return {"ok": False, "skip_reason": tree_reason, "path": path}
    try:
        from sys_optimizer.perf_plus import crosscheck_removal
    except Exception as exc:  # fail closed: auto removal -> report-only
        return {"ok": False, "skip_reason": f"gate_unavailable:{type(exc).__name__}", "path": path}
    open_fn = None
    if open_paths is not None:
        open_fn = lambda p: p in open_paths or os.path.realpath(p) in open_paths
    try:
        return crosscheck_removal(
            path,
            expected_size=expected_size,
            expected_hash=expected_hash,
            keep_path=keep_path,
            now=now,
            scope=scope,
            open_fn=open_fn,
        )
    except Exception as exc:  # fail closed on any gate error
        return {"ok": False, "skip_reason": f"gate_error:{type(exc).__name__}", "path": path}


def _crosscheck_postcheck(
    path: str,
    keep_path: Optional[str] = None,
    staged_dest: Optional[str] = None,
) -> Dict[str, Any]:
    """Post-removal verification. With a Trash/quarantine staging dest
    this delegates to perf_plus.crosscheck_postcheck (auto-restore on
    failure); permanent unlink/rmtree has no staging dest, so the
    equivalent check is original-gone + keep-copy intact."""
    if staged_dest is not None and os.path.islink(staged_dest):
        # Broken-symlink staging (self_heal quarantine): exists()
        # follows the link and reports False, so the trash postcheck
        # would "restore" it. Equivalent lexists-based check.
        ok = not os.path.lexists(path) and (keep_path is None or os.path.exists(keep_path))
        return {"ok": ok, "restored": False, "staged_exists": True}
    if staged_dest is not None:
        from sys_optimizer.perf_plus import crosscheck_postcheck

        post = crosscheck_postcheck(staged_dest, path, keep_path=keep_path)
        if post.get("ok") and os.path.lexists(path):
            return {"ok": False, "restored": False, "reason": "original_still_exists"}
        return post
    gone = not os.path.lexists(path)
    keep_ok = keep_path is None or os.path.exists(keep_path)
    return {"ok": gone and keep_ok, "restored": False, "original_gone": gone, "keep_exists": keep_ok}


def _gated_remove(path: str, is_dir: bool = False, **gate_kw: Any) -> Tuple[bool, Optional[str]]:
    """Gate -> remove -> postcheck. Returns (removed, skip_reason)."""
    gate = _crosscheck_gate(path, **gate_kw)
    if not gate.get("ok"):
        return False, gate.get("skip_reason") or "gate_failed"
    if not _cp.mutation_allowed():
        return False, "automatic_cleanup_opt_out"
    try:
        current = os.lstat(path)
        identity = (current.st_dev, current.st_ino, current.st_mode,
                    current.st_size, current.st_mtime_ns)
        if gate.get("file_identity") != identity or current.st_uid != os.getuid():
            return False, "identity_changed"
        if is_dir:
            if not stat.S_ISDIR(current.st_mode):
                return False, "not_directory"
            shutil.rmtree(path)
        else:
            if not stat.S_ISREG(current.st_mode) or current.st_nlink != 1:
                return False, "unsafe_file"
            os.unlink(path)
    except OSError as exc:
        return False, f"remove_error:{exc.strerror or exc}"
    post = _crosscheck_postcheck(path, keep_path=gate_kw.get("keep_path"))
    if not post.get("ok"):
        return False, "postcheck_failed"
    return True, None


def _gated_tool_prune(root: str, argv: List[str], timeout: float, now: float) -> Tuple[int, Optional[str]]:
    """Gate the root of a tool-managed cache (uv/npm/pnpm/bun prune)
    before invoking the tool, postcheck the root still exists after.
    Contents are verified/pruned by the tool itself -- complete
    per-file verification is impossible without reimplementing each
    tool -- so this is root-gated, not per-file gated (tree_scan off,
    root-recent bypassed: an actively used cache root is normal)."""
    gate = _crosscheck_gate(root, now=now, manual_confirm=True, tree_scan=False)
    if not gate.get("ok"):
        return -1, gate.get("skip_reason") or "gate_failed"
    if not _cp.mutation_allowed():
        return -1, "automatic_cleanup_opt_out"
    rc, _, _ = run_cmd(argv, timeout=timeout)
    if rc == 0 and not os.path.isdir(root):
        return rc, "postcheck_root_missing"
    return rc, None


def perform_heavy_cleanup(
    cfg: Dict[str, int],
    colima_running: bool,
    deep_clean: bool = False,
    dry_run: bool = False,
    *, automatic: bool = False,
) -> Dict[str, Any]:
    """Existing manual path is unchanged; scheduled work must honor current owner opt-outs."""
    if not automatic or dry_run:
        return _perform_heavy_cleanup(cfg,colima_running,deep_clean,dry_run)
    gate = _cp.Gate(cfg)
    with _cp.automatic(gate,"global"):
        policy = gate.admission("global")
        if policy["mode"] != "apply":
            return {"skipped":"automatic_cleanup_opt_out","cleanup_policy":policy,
                    "actions":[],"events":[],"messages":[],"dry_run":False,
                    "tmp_count":0,"log_count":0,"pg_rotated":0,"cache_count":0,"pm_pruned":0,
                    "eligible_bytes":None,"eligible_bytes_human":None,
                    "bytes_reclaimed":0,"bytes_reclaimed_human":format_bytes(0)}
        out = _perform_heavy_cleanup(cfg,colima_running,deep_clean,dry_run)
        out["cleanup_policy"] = gate.admission("global")
        return out


def _perform_heavy_cleanup(
    cfg: Dict[str, int],
    colima_running: bool,
    deep_clean: bool = False,
    dry_run: bool = False,
) -> Dict[str, Any]:
    """Execute v1-compatible safe heavy cleanup with byte-reclamation tracking."""
    now = int(time.time())
    my_uid = os.getuid()
    tmp_count = log_count = cache_count = pm_pruned = pg_rotated = 0
    bytes_reclaimed = 0
    messages: List[str] = []
    events: List[Dict[str, Any]] = []

    # 1. /private/tmp/ dev temp patterns (>30m) + Lima DNS dirs when Colima/limactl/qemu stopped
    tmp_root = "/private/tmp"
    tmp_prefixes = ("omniai-", "cli-", "docker-", "playwright")
    if os.path.isdir(tmp_root):
        try:
            with os.scandir(tmp_root) as it:
                for entry in it:
                    if entry.is_symlink():
                        continue
                    name = entry.name
                    try:
                        st = entry.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    if st.st_uid != my_uid:
                        continue
                    age_sec = now - st.st_mtime
                    if name.startswith(tmp_prefixes) and age_sec > 1800:
                        if is_path_in_use_or_socket(entry.path):
                            if dry_run:
                                messages.append(f"[dry-run] Skip active socket/lock in /private/tmp: {entry.path}")
                            continue
                        sz = _entry_size_bytes(entry.path)
                        if dry_run:
                            messages.append(f"[dry-run] Would remove stale temp: {entry.path} ({format_bytes(sz)})")
                            tmp_count += 1
                            bytes_reclaimed += sz
                        else:
                            ok, reason = _gated_remove(
                                entry.path,
                                is_dir=entry.is_dir(follow_symlinks=False),
                                expected_size=None if entry.is_dir(follow_symlinks=False) else int(st.st_size),
                                now=now,
                            )
                            if ok:
                                tmp_count += 1
                                bytes_reclaimed += sz
                                events.append({"rule": "tmp_dev", "target": entry.path, "bytes": sz})
                            else:
                                messages.append(f"Skip (cross-check gate: {reason}): {entry.path}")
        except OSError:
            pass

        if not colima_running and _lima_cleanup_allowed():
            try:
                with os.scandir(tmp_root) as it:
                    for entry in it:
                        if entry.is_symlink() or not entry.name.startswith("lima-psl-127.0.0.1-53-"):
                            continue
                        try:
                            st = entry.stat(follow_symlinks=False)
                        except OSError:
                            continue
                        if st.st_uid != my_uid or (now - st.st_mtime) <= 900:
                            continue
                        if is_path_in_use_or_socket(entry.path):
                            if dry_run:
                                messages.append(f"[dry-run] Skip open Lima dir: {entry.path}")
                            continue
                        sz = _entry_size_bytes(entry.path)
                        if dry_run:
                            messages.append(f"[dry-run] Would remove stale Lima temp dir (Colima stopped): {entry.path}")
                            tmp_count += 1
                            bytes_reclaimed += sz
                        else:
                            if not _lima_cleanup_allowed():
                                messages.append("Lima cleanup stopped because VM inactivity is unverified")
                                break
                            ok, reason = _gated_remove(
                                entry.path,
                                is_dir=entry.is_dir(follow_symlinks=False),
                                expected_size=None if entry.is_dir(follow_symlinks=False) else int(st.st_size),
                                now=now,
                            )
                            if ok:
                                tmp_count += 1
                                bytes_reclaimed += sz
                                events.append({"rule": "tmp_lima", "target": entry.path, "bytes": sz})
                            else:
                                messages.append(f"Skip (cross-check gate: {reason}): {entry.path}")
            except OSError:
                pass

    # 2. Safe logs (>14d crash/diag/library logs excluding Antigravity/Cursor; >3d npm logs)
    crash_candidates: List[Tuple[str, int, int]] = []
    for crash_dir in (
        os.path.join(HOME, "Library", "Logs", "DiagnosticReports"),
        os.path.join(HOME, "Library", "Logs", "CrashReporter"),
    ):
        if os.path.isdir(crash_dir):
            try:
                with os.scandir(crash_dir) as it:
                    for entry in it:
                        if entry.is_symlink() or not entry.is_file(follow_symlinks=False):
                            continue
                        st = entry.stat(follow_symlinks=False)
                        if st.st_uid != my_uid or (now - st.st_mtime) <= 3 * 86400:
                            continue
                        crash_candidates.append((entry.path, int(st.st_blocks) * 512, int(st.st_size)))
            except OSError:
                pass

    if crash_candidates:
        open_crash = _batch_open_paths([p for p, _, _ in crash_candidates])
        for fp, sz, fsize in crash_candidates:
            if open_crash is None or fp in open_crash or os.path.realpath(fp) in open_crash:
                continue
            if dry_run:
                messages.append(f"[dry-run] Would remove old crash/diag report (>3d): {fp}")
                log_count += 1
                bytes_reclaimed += sz
            else:
                ok, reason = _gated_remove(fp, expected_size=fsize, now=now, open_paths=open_crash)
                if ok:
                    log_count += 1
                    bytes_reclaimed += sz
                    events.append({"rule": "crash_report", "target": fp, "bytes": sz})
                else:
                    messages.append(f"Skip (cross-check gate: {reason}): {fp}")

    lib_logs = os.path.join(HOME, "Library", "Logs")
    skip_log_dirs = {"Antigravity", "Cursor", "DiagnosticReports", "CrashReporter"}
    lib_log_candidates: List[Tuple[str, int, int]] = []
    if os.path.isdir(lib_logs):
        stack: List[Tuple[str, int]] = [(lib_logs, 0)]
        while stack:
            cur, depth = stack.pop()
            if depth >= 3:
                continue
            try:
                with os.scandir(cur) as it:
                    for entry in it:
                        if entry.is_symlink():
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            if depth == 0 and entry.name in skip_log_dirs:
                                continue
                            stack.append((entry.path, depth + 1))
                        elif entry.is_file(follow_symlinks=False):
                            n = entry.name
                            if not (n.endswith(".log") or ".log." in n):
                                continue
                            st = entry.stat(follow_symlinks=False)
                            if (now - st.st_mtime) <= 3 * 86400:
                                continue
                            lib_log_candidates.append((entry.path, int(st.st_blocks) * 512, int(st.st_size)))
            except OSError:
                continue

    if lib_log_candidates:
        open_logs = _batch_open_paths([p for p, _, _ in lib_log_candidates])
        for fp, sz, fsize in lib_log_candidates:
            if open_logs is None or fp in open_logs or os.path.realpath(fp) in open_logs:
                continue
            if dry_run:
                messages.append(f"[dry-run] Would remove old log (>3d): {fp}")
                log_count += 1
                bytes_reclaimed += sz
            else:
                ok, reason = _gated_remove(fp, expected_size=fsize, now=now, open_paths=open_logs)
                if ok:
                    log_count += 1
                    bytes_reclaimed += sz
                    events.append({"rule": "lib_logs", "target": fp, "bytes": sz})
                else:
                    messages.append(f"Skip (cross-check gate: {reason}): {fp}")

    npm_logs = os.path.join(HOME, ".npm", "_logs")
    if os.path.isdir(npm_logs):
        for root, _, files in os.walk(npm_logs, followlinks=False):
            for fn in files:
                fp = os.path.join(root, fn)
                try:
                    st = os.lstat(fp)
                    if stat.S_ISLNK(st.st_mode) or (now - st.st_mtime) <= 1 * 86400:
                        continue
                    sz = int(st.st_blocks) * 512
                    if dry_run:
                        messages.append(f"[dry-run] Would remove old npm log (>3d): {fp}")
                        log_count += 1
                        bytes_reclaimed += sz
                    else:
                        ok, reason = _gated_remove(fp, expected_size=int(st.st_size), now=now)
                        if ok:
                            log_count += 1
                            bytes_reclaimed += sz
                            events.append({"rule": "npm_logs", "target": fp, "bytes": sz})
                        else:
                            messages.append(f"Skip (cross-check gate: {reason}): {fp}")
                except OSError:
                    pass

    # Cap/rotate ~/.local/pglogs/*.log in-place ONLY if >10 MiB (preserving active inode).
    # Gate-exempt: in-place tail truncation, not a removal -- the file
    # is actively written (open/recent by design, so the removal gate
    # would always block) and the inode + tail are preserved.
    pglogs = os.path.join(HOME, ".local", "pglogs")
    if os.path.isdir(pglogs):
        try:
            with os.scandir(pglogs) as it:
                for entry in it:
                    if not entry.name.endswith(".log") or entry.is_symlink() or not entry.is_file(follow_symlinks=False):
                        continue
                    rotation = _rotate_owned_log(entry.path, 10485760, 2097152, dry_run=dry_run)
                    if rotation.get("eligible") or rotation["rotated"]:
                        saved = rotation.get("eligible_bytes", rotation["bytes_reclaimed"])
                        pg_rotated += 1
                        bytes_reclaimed += saved
                        if dry_run:
                            messages.append(f"[dry-run] Would truncate oversized pglog (>10 MiB): {entry.path}")
                        else:
                            events.append({"rule": "pglog_rotate", "target": entry.path, "bytes": saved})
        except OSError:
            pass

    # 3. Safe cache cleanup (pip >14d, _npx >14d, com.apple.python >30d, helpd >500M stopped)
    for pip_dir in (
        os.path.join(HOME, "Library", "Caches", "pip"),
        os.path.join(HOME, ".cache", "pip"),
    ):
        if os.path.isdir(pip_dir):
            for root, dirs, files in os.walk(pip_dir, topdown=False, followlinks=False):
                for fn in files:
                    fp = os.path.join(root, fn)
                    try:
                        st = os.lstat(fp)
                        if not stat.S_ISLNK(st.st_mode) and (now - st.st_mtime) > 3 * 86400:
                            sz = int(st.st_blocks) * 512
                            if dry_run:
                                messages.append(f"[dry-run] Would remove old pip cache file (>3d): {fp}")
                                cache_count += 1
                                bytes_reclaimed += sz
                            else:
                                ok, reason = _gated_remove(fp, expected_size=int(st.st_size), now=now)
                                if ok:
                                    cache_count += 1
                                    bytes_reclaimed += sz
                                    events.append({"rule": "pip", "target": fp, "bytes": sz})
                                else:
                                    messages.append(f"Skip (cross-check gate: {reason}): {fp}")
                    except OSError:
                        pass
                if not dry_run:
                    for dn in dirs:
                        dp = os.path.join(root, dn)
                        try:
                            # Gate-exempt: rmdir only succeeds on an
                            # empty dir, so no data can be lost; the
                            # dir mtime is fresh after file removal,
                            # so the recent check would always block.
                            if not os.listdir(dp):
                                os.rmdir(dp)
                        except OSError:
                            pass

    npx_dir = os.path.join(HOME, ".npm", "_npx")
    if os.path.isdir(npx_dir):
        try:
            with os.scandir(npx_dir) as it:
                for entry in it:
                    if entry.is_symlink():
                        continue
                    st = entry.stat(follow_symlinks=False)
                    if (now - st.st_mtime) > 3 * 86400:
                        sz = _entry_size_bytes(entry.path)
                        if dry_run:
                            messages.append(f"[dry-run] Would remove stale npx cache (>3d): {entry.path}")
                            cache_count += 1
                            bytes_reclaimed += sz
                        else:
                            ok, reason = _gated_remove(
                                entry.path,
                                is_dir=entry.is_dir(follow_symlinks=False),
                                expected_size=None if entry.is_dir(follow_symlinks=False) else int(st.st_size),
                                now=now,
                            )
                            if ok:
                                cache_count += 1
                                bytes_reclaimed += sz
                                events.append({"rule": "npx", "target": entry.path, "bytes": sz})
                            else:
                                messages.append(f"Skip (cross-check gate: {reason}): {entry.path}")
        except OSError:
            pass

    py_cache = os.path.join(HOME, "Library", "Caches", "com.apple.python")
    if os.path.isdir(py_cache):
        for root, _, files in os.walk(py_cache, followlinks=False):
            for fn in files:
                fp = os.path.join(root, fn)
                try:
                    st = os.lstat(fp)
                    if not stat.S_ISLNK(st.st_mode) and (now - st.st_mtime) > 7 * 86400:
                        sz = int(st.st_blocks) * 512
                        if dry_run:
                            messages.append(f"[dry-run] Would remove old python bytecode cache (>7d): {fp}")
                            cache_count += 1
                            bytes_reclaimed += sz
                        else:
                            ok, reason = _gated_remove(fp, expected_size=int(st.st_size), now=now)
                            if ok:
                                cache_count += 1
                                bytes_reclaimed += sz
                                events.append({"rule": "python_cache", "target": fp, "bytes": sz})
                            else:
                                messages.append(f"Skip (cross-check gate: {reason}): {fp}")
                except OSError:
                    pass

    helpd_dir = os.path.join(HOME, "Library", "Caches", "com.apple.helpd")
    if os.path.isdir(helpd_dir):
        helpd_bytes = scan_dir_stats(helpd_dir)["disk_bytes"]
        if helpd_bytes > 524288000 and not _is_process_running("helpd"):
            if dry_run:
                messages.append(
                    f"[dry-run] Would clear oversized com.apple.helpd ({format_bytes(helpd_bytes)}, helpd stopped)"
                )
                cache_count += 1
                bytes_reclaimed += helpd_bytes
            else:
                removed_entries = 0
                try:
                    with os.scandir(helpd_dir) as it:
                        entries = list(it)
                except OSError:
                    entries = []
                for entry in entries:
                    ok, reason = _gated_remove(
                        entry.path, is_dir=entry.is_dir(follow_symlinks=False), now=now
                    )
                    if ok:
                        removed_entries += 1
                    else:
                        messages.append(f"Skip (cross-check gate: {reason}): {entry.path}")
                if removed_entries:
                    saved = max(0, helpd_bytes - scan_dir_stats(helpd_dir)["disk_bytes"])
                    cache_count += 1
                    bytes_reclaimed += saved
                    events.append({"rule": "helpd", "target": helpd_dir, "bytes": saved})

    # 4. Safe package-manager store/cache prune
    uv_cache = os.path.join(HOME, ".cache", "uv")
    if os.path.isdir(uv_cache) and shutil.which("uv", path=DETERMINISTIC_PATH):
        uv_b = scan_dir_stats(uv_cache)["disk_bytes"]
        if deep_clean or uv_b > 536870912:
            if dry_run:
                messages.append(f"[dry-run] Would run 'uv cache prune' (current {format_bytes(uv_b)})")
            else:
                rc, gate_reason = _gated_tool_prune(uv_cache, ["uv", "cache", "prune", "--quiet"], 20.0, now)
                if gate_reason:
                    messages.append(f"Skip (cross-check gate: {gate_reason}): {uv_cache}")
                if rc == 0 and not gate_reason:
                    pm_pruned += 1
                    after = scan_dir_stats(uv_cache)["disk_bytes"]
                    saved = max(0, uv_b - after)
                    bytes_reclaimed += saved
                    events.append({"rule": "uv_prune", "target": uv_cache, "bytes": saved})

    npm_cache = os.path.join(HOME, ".npm", "_cacache")
    if os.path.isdir(npm_cache) and shutil.which("npm", path=DETERMINISTIC_PATH):
        npm_b = scan_dir_stats(npm_cache)["disk_bytes"]
        if deep_clean or npm_b > 1073741824:
            if dry_run:
                messages.append(
                    f"[dry-run] Would expire >7d npm index entries and run 'npm cache verify' (current {format_bytes(npm_b)})"
                )
            else:
                if deep_clean:
                    idx_dir = os.path.join(npm_cache, "index-v5")
                    if os.path.isdir(idx_dir):
                        for root, _, files in os.walk(idx_dir, followlinks=False):
                            for fn in files:
                                fp = os.path.join(root, fn)
                                try:
                                    st = os.lstat(fp)
                                    if (now - st.st_mtime) > 7 * 86400:
                                        # deep_clean is user-confirmed;
                                        # gate still applies (protected/
                                        # identity/in-use), root-recent
                                        # bypassed via manual_confirm.
                                        ok, reason = _gated_remove(
                                            fp, expected_size=int(st.st_size), now=now, manual_confirm=True
                                        )
                                        if not ok:
                                            messages.append(f"Skip (cross-check gate: {reason}): {fp}")
                                except OSError:
                                    pass
                rc, gate_reason = _gated_tool_prune(npm_cache, ["npm", "cache", "verify"], 30.0, now)
                if gate_reason:
                    messages.append(f"Skip (cross-check gate: {gate_reason}): {npm_cache}")
                if rc == 0 and not gate_reason:
                    pm_pruned += 1
                    after = scan_dir_stats(npm_cache)["disk_bytes"]
                    saved = max(0, npm_b - after)
                    bytes_reclaimed += saved
                    events.append({"rule": "npm_verify", "target": npm_cache, "bytes": saved})

    pnpm_store = ""
    for cand in (
        os.path.join(HOME, "Library", "pnpm", "store"),
        os.path.join(HOME, ".local", "share", "pnpm", "store"),
    ):
        if os.path.isdir(cand):
            pnpm_store = cand
            break
    if pnpm_store and os.listdir(pnpm_store) and shutil.which("pnpm", path=DETERMINISTIC_PATH):
        pnpm_b = scan_dir_stats(pnpm_store)["disk_bytes"]
        if deep_clean or pnpm_b > 1073741824:
            if dry_run:
                messages.append(f"[dry-run] Would run 'pnpm store prune' (current {format_bytes(pnpm_b)})")
            else:
                rc, gate_reason = _gated_tool_prune(pnpm_store, ["pnpm", "store", "prune"], 30.0, now)
                if gate_reason:
                    messages.append(f"Skip (cross-check gate: {gate_reason}): {pnpm_store}")
                if rc == 0 and not gate_reason:
                    pm_pruned += 1
                    after = scan_dir_stats(pnpm_store)["disk_bytes"]
                    saved = max(0, pnpm_b - after)
                    bytes_reclaimed += saved
                    events.append({"rule": "pnpm_prune", "target": pnpm_store, "bytes": saved})

    bun_cache = os.path.join(HOME, ".bun", "install", "cache")
    if os.path.isdir(bun_cache) and os.listdir(bun_cache) and shutil.which("bun", path=DETERMINISTIC_PATH):
        bun_b = scan_dir_stats(bun_cache)["disk_bytes"]
        if deep_clean or bun_b > 536870912:
            if dry_run:
                messages.append(f"[dry-run] Would run 'bun pm cache prune --max-age 7' (current {format_bytes(bun_b)}):")
                rc_b, out_b, _ = run_cmd(["bun", "pm", "cache", "prune", "--max-age", "7", "--dry-run"], timeout=15.0)
                if rc_b == 0 and out_b:
                    messages.extend(out_b.strip().splitlines()[:10])
            else:
                rc, gate_reason = _gated_tool_prune(
                    bun_cache, ["bun", "pm", "cache", "prune", "--max-age", "7"], 20.0, now
                )
                if gate_reason:
                    messages.append(f"Skip (cross-check gate: {gate_reason}): {bun_cache}")
                if rc == 0 and not gate_reason:
                    pm_pruned += 1
                    after = scan_dir_stats(bun_cache)["disk_bytes"]
                    saved = max(0, bun_b - after)
                    bytes_reclaimed += saved
                    events.append({"rule": "bun_prune", "target": bun_cache, "bytes": saved})

    actions: List[str] = []
    if not dry_run:
        if tmp_count > 0:
            actions.append(f"tmp_{tmp_count}_items")
        if log_count > 0:
            actions.append(f"logs_{log_count}_items")
        if pg_rotated > 0:
            actions.append("pglog_rotated")
        if cache_count > 0:
            actions.append(f"caches_{cache_count}_items")
        if pm_pruned > 0:
            actions.append(f"pm_prune_{pm_pruned}")
        try:
            if _cp.mutation_allowed():
                atomic_write_text(HEAVY_STAMP, f"{now}\n", mode=0o600)
        except OSError:
            pass

    return {
        "tmp_count": tmp_count,
        "log_count": log_count,
        "pg_rotated": pg_rotated,
        "cache_count": cache_count,
        "pm_pruned": pm_pruned,
        "dry_run": dry_run,
        "eligible_bytes": bytes_reclaimed if dry_run else None,
        "eligible_bytes_human": format_bytes(bytes_reclaimed) if dry_run else None,
        "bytes_reclaimed": 0 if dry_run else bytes_reclaimed,
        "bytes_reclaimed_human": format_bytes(0 if dry_run else bytes_reclaimed),
        "actions": actions,
        "messages": messages,
        "events": events,
    }


def _partial_blake2b(path: str, size: int) -> Optional[str]:
    """Compute 4 KiB head + 4 KiB tail blake2b digest for candidate filtering."""
    h = hashlib.blake2b(digest_size=16)
    try:
        with open(path, "rb") as f:
            h.update(f.read(4096))
            if size > 4096:
                f.seek(max(4096, size - 4096))
                h.update(f.read(4096))
        return h.hexdigest()
    except OSError:
        return None


def _full_sha256(path: str) -> Optional[str]:
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def _is_dupes_root_blocked(real_root: str) -> Optional[str]:
    """Return block reason if duplicate scan root targets a protected or TCC-restricted boundary."""
    downloads_real = os.path.realpath(os.path.join(HOME, "Downloads"))
    in_downloads = real_root == downloads_real or real_root.startswith(downloads_real + os.sep)

    for p in _PROTECTED_ABS | _PROTECTED_REAL:
        if real_root == p or real_root.startswith(p + os.sep):
            return f"Protected path: {p}"

    if not in_downloads:
        for tcc_dir in TCC_LAUNCHAGENT_SKIP_DIRS:
            tcc_real = os.path.realpath(tcc_dir)
            if real_root == tcc_real or real_root.startswith(tcc_real + os.sep):
                return f"TCC-restricted directory: {tcc_dir}"

    extra_blocked = (
        os.path.realpath(os.path.join(HOME, ".ssh")),
        os.path.realpath("/Library/Application Support/com.apple.TCC"),
        os.path.realpath("/System"),
        os.path.realpath("/Library"),
    )
    for b in extra_blocked:
        if real_root == b or real_root.startswith(b + os.sep):
            return f"Protected root: {b}"
    return None


def find_duplicates(target_dir: Optional[str] = None, max_groups: int = 30) -> Dict[str, Any]:
    """Safe, strictly report-only regular-file duplicate detector (size -> blake2b -> sha256)."""
    raw_target = os.path.expanduser(target_dir) if target_dir else os.path.join(HOME, "Downloads")
    root_dir = os.path.realpath(raw_target)
    if not os.path.isdir(root_dir):
        return {
            "target": root_dir,
            "exists": False,
            "files_scanned": 0,
            "tcc_denied_count": 0,
            "group_count": 0,
            "wasted_bytes": 0,
            "wasted_human": "0 KiB",
            "groups": [],
        }

    block_reason = _is_dupes_root_blocked(root_dir)
    if block_reason:
        return {
            "target": root_dir,
            "exists": True,
            "report_only": True,
            "blocked": True,
            "error": f"Refusing to scan {block_reason}",
            "files_scanned": 0,
            "tcc_denied_count": 0,
            "group_count": 0,
            "wasted_bytes": 0,
            "wasted_human": "0 KiB",
            "groups": [],
        }

    # If user explicitly targets ~/Downloads, allow scanning it while still guarding protected dirs
    home_real = os.path.realpath(HOME)
    skip_tcc = root_dir == home_real
    ssh_real = os.path.realpath(os.path.join(HOME, ".ssh"))
    seen_inodes: Set[Tuple[int, int]] = set()
    by_size: Dict[int, List[str]] = {}
    files_scanned = 0
    tcc_denied = 0

    stack = [root_dir]
    while stack:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    try:
                        if entry.is_symlink():
                            continue
                        abs_p = os.path.abspath(entry.path)
                        real_p = os.path.realpath(entry.path)
                        if abs_p in _PROTECTED_ABS or real_p in _PROTECTED_REAL or real_p == ssh_real:
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            n = entry.name
                            if n in _DUPES_SKIP_DIR_NAMES or n == ".ssh" or n.endswith(".app"):
                                continue
                            if skip_tcc and (abs_p in TCC_LAUNCHAGENT_SKIP_DIRS or real_p in TCC_LAUNCHAGENT_SKIP_DIRS):
                                continue
                            stack.append(entry.path)
                        elif entry.is_file(follow_symlinks=False):
                            st = entry.stat(follow_symlinks=False)
                            if not stat.S_ISREG(st.st_mode) or st.st_size < 4096:
                                continue
                            ino_key = (int(st.st_dev), int(st.st_ino))
                            if ino_key in seen_inodes:
                                continue
                            seen_inodes.add(ino_key)
                            files_scanned += 1
                            by_size.setdefault(int(st.st_size), []).append(entry.path)
                    except PermissionError:
                        tcc_denied += 1
                    except OSError:
                        continue
        except PermissionError:
            tcc_denied += 1
        except OSError:
            continue

    by_partial: Dict[Tuple[int, str], List[str]] = {}
    for sz, paths in by_size.items():
        if len(paths) < 2:
            continue
        for p in paths:
            dig = _partial_blake2b(p, sz)
            if dig:
                by_partial.setdefault((sz, dig), []).append(p)

    dup_groups: List[Dict[str, Any]] = []
    total_wasted = 0
    for (sz, _), paths in by_partial.items():
        if len(paths) < 2:
            continue
        by_sha: Dict[str, List[str]] = {}
        for p in paths:
            sha = _full_sha256(p)
            if sha:
                by_sha.setdefault(sha, []).append(p)
        for sha, matches in by_sha.items():
            if len(matches) >= 2:
                wasted = sz * (len(matches) - 1)
                total_wasted += wasted
                dup_groups.append(
                    {
                        "sha256": sha,
                        "size_bytes": sz,
                        "size_human": format_bytes(sz),
                        "count": len(matches),
                        "wasted_bytes": wasted,
                        "wasted_human": format_bytes(wasted),
                        "paths": sorted(matches),
                    }
                )

    dup_groups.sort(key=lambda g: g["wasted_bytes"], reverse=True)
    return {
        "target": root_dir,
        "exists": True,
        "report_only": True,
        "files_scanned": files_scanned,
        "tcc_denied_count": tcc_denied,
        "group_count": len(dup_groups),
        "wasted_bytes": total_wasted,
        "wasted_human": format_bytes(total_wasted),
        "groups": dup_groups[:max_groups],
    }


# ---------------------------------------------------------------------------
# ORBIT 2.0 Step 2: Autonomous Storage Cleanup & Memory Optimization Engine
# ---------------------------------------------------------------------------

CLEANUP_PROFILES = ("SAFE_AUTO", "STORAGE_PRESSURE", "MEMORY_GUARD", "BALANCED")
_ORBIT_OWNED_ALLOWLIST_DEFAULT = (
    os.path.join(HOME, ".local", "share", "sys-optimizer", "tmp"),
    os.path.join(HOME, ".local", "share", "sys-optimizer", "logs"),
    os.path.join(HOME, ".cache", "sys-optimizer"),
)
_LAUNCHD_STDERR_LOG = os.path.join(HOME, ".local", "share", "sys-optimizer", "logs", "launchd-stderr.log")
_LAUNCHD_STDERR_MAX_BYTES = 1048576  # 1 MiB
_LAUNCHD_STDERR_KEEP_BYTES = 524288  # 512 KiB
_NEVER_DELETE_COMPONENTS = {
    "documents",
    "desktop",
    "downloads",
    "movies",
    "pictures",
    "music",
    ".git",
    "node_modules",
    ".venv",
    "venv",
    ".colima",
    "colima",
    "lima",
    "pgdata",
    "pglogs",
    "postgres",
    "postgres.app",
    "ms-playwright",
    "backups",
    "safari",
    "webkit",
    "com.apple.safari",
    "cookies",
    "keychains",
    ".ssh",
    ".zshrc",
    ".zshenv",
}


def get_dev_cache_allowlist_specs(cfg: Optional[Dict[str, Any]] = None) -> Tuple[Tuple[str, int, str], ...]:
    """Return explicit ORBIT 2.1 regenerable dev/user cache allowlist as (path, min_age_days, scope_tag)."""
    c = cfg or {}
    pip_days = max(1, int(c.get("ORBIT_DEV_CACHE_MIN_AGE_DAYS", 7)))
    return (
        (os.path.join(HOME, ".cache", "pip"), pip_days, "pip_cache"),
        (os.path.join(HOME, "Library", "Caches", "pip"), pip_days, "pip_library_cache"),
        (os.path.join(HOME, "Library", "Caches", "Homebrew", "downloads"), 14, "homebrew_downloads"),
        (os.path.join(HOME, ".npm", "_cacache", "content-v2"), 14, "npm_cacache"),
        (os.path.join(HOME, "Library", "Logs", "DiagnosticReports"), 14, "diagnostic_reports"),
    )


def _is_hard_denylisted_path(path: str) -> bool:
    """Return True if path or its canonical realpath intersects any hard-denylisted boundary."""
    if ".." in path.split(os.sep):
        return True
    try:
        real_p = os.path.realpath(path)
    except OSError:
        return True
    for candidate in (os.path.abspath(path), real_p):
        parts_lower = {p.lower() for p in candidate.split(os.sep) if p}
        if parts_lower & _NEVER_DELETE_COMPONENTS:
            return True
    for prot in _PROTECTED_REAL | _PROTECTED_ABS:
        if real_p == prot or real_p.startswith(prot + os.sep):
            return True
    return False


def _rotate_launchd_stderr_log(log_path: str = _LAUNCHD_STDERR_LOG, dry_run: bool = False, *, byte_limit: Optional[int] = None) -> Dict[str, Any]:
    """Rotate/cap launchd-stderr.log in-place to max 1 MiB without unlinking an open fd.

    Gate-exempt own-artifact: Orbit's own log, in-place truncation
    preserving the active inode; identity (regular file, owner,
    non-symlink) is verified below. The removal gate would always
    block it (open + recently modified by design)."""
    return _rotate_owned_log(log_path, _LAUNCHD_STDERR_MAX_BYTES, _LAUNCHD_STDERR_KEEP_BYTES,
                             dry_run=dry_run, byte_limit=byte_limit)


def _rotate_owned_log(log_path: str, threshold: int, keep: int, *,
                      dry_run: bool = False, byte_limit: Optional[int] = None) -> Dict[str, Any]:
    """Verify the opened inode before truncation and read back the preserved tail."""
    if keep <= 0 or threshold < keep or os.path.islink(os.path.dirname(log_path)):
        return {"rotated": False, "bytes_reclaimed": 0}
    if not os.path.exists(log_path):
        return {"rotated": False, "bytes_reclaimed": 0}
    try:
        lst = os.lstat(log_path)
        if stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode) or lst.st_uid != os.getuid():
            return {"rotated": False, "bytes_reclaimed": 0}
        if lst.st_nlink != 1 or lst.st_size <= threshold:
            return {"rotated": False, "bytes_reclaimed": 0}
        saved = max(0, int(lst.st_size) - keep)
        if byte_limit is not None and saved > byte_limit:
            return {"rotated": False, "bytes_reclaimed": 0}
        if dry_run:
            return {"rotated": False, "eligible": True, "dry_run": True,
                    "eligible_bytes": saved, "bytes_reclaimed": 0}
        with open(log_path, "r+b", opener=lambda p, flags: os.open(p, flags | os.O_NOFOLLOW)) as f:
            opened = os.fstat(f.fileno())
            if not os.path.samestat(lst, opened) or opened.st_nlink != 1 or opened.st_size != lst.st_size:
                return {"rotated": False, "bytes_reclaimed": 0}
            f.seek(-keep, os.SEEK_END)
            tail_data = f.read(keep)
            if not _cp.mutation_allowed():
                return {"rotated":False,"reason":"automatic_cleanup_opt_out","bytes_reclaimed":0}
            latest = os.fstat(f.fileno())
            if latest.st_nlink != 1 or latest.st_ctime_ns != lst.st_ctime_ns or len(tail_data) != keep:
                return {"rotated": False, "bytes_reclaimed": 0}
            f.seek(0)
            f.write(tail_data)
            f.truncate()
            f.flush()
            f.seek(0)
            if f.read(keep + 1) != tail_data or not os.path.samestat(opened, os.lstat(log_path)):
                return {"rotated": False, "reason": "postcheck_failed", "bytes_reclaimed": 0}
        return {"rotated": True, "dry_run": False, "bytes_reclaimed": saved}
    except OSError:
        return {"rotated": False, "bytes_reclaimed": 0}


def _is_safe_orbit_candidate(
    file_path: str,
    allowed_roots: Tuple[str, ...],
    min_age_sec: int = 3600,
    now_epoch: Optional[int] = None,
    open_paths: Optional[Set[str]] = None,
) -> Tuple[bool, str, int]:
    """Verify canonical path, ownership, regular file, non-symlink, age, and open-handle safety."""
    now = int(time.time()) if now_epoch is None else int(now_epoch)
    if ".." in file_path.split(os.sep):
        return False, "path_traversal", 0
    try:
        lst = os.lstat(file_path)
    except OSError:
        return False, "stat_failed", 0
    if stat.S_ISLNK(lst.st_mode):
        return False, "symlink_rejected", 0
    if not stat.S_ISREG(lst.st_mode):
        return False, "not_regular_file", 0
    if lst.st_nlink != 1:
        return False, "multiple_links", 0
    if lst.st_uid != os.getuid():
        return False, "ownership_mismatch", 0

    real_p = os.path.realpath(file_path)
    if _is_hard_denylisted_path(file_path) or _is_hard_denylisted_path(real_p):
        parts_lower = {p.lower() for p in real_p.split(os.sep) if p}
        if parts_lower & _NEVER_DELETE_COMPONENTS:
            return False, "protected_component", 0
        return False, "protected_path", 0

    in_allowlist = any(
        real_p.startswith(os.path.realpath(root) + os.sep)
        for root in allowed_roots
        if os.path.exists(root) and not os.path.islink(root)
    )
    if not in_allowlist:
        return False, "outside_allowlist", 0

    age = max(0, now - int(lst.st_mtime))
    if age < min_age_sec:
        return False, "too_recent", 0
    if open_paths is not None:
        bname = os.path.basename(real_p)
        if (
            bname.endswith((".sock", ".lock", ".pid"))
            or bname.startswith(".s.")
            or file_path in open_paths
            or real_p in open_paths
        ):
            return False, "in_use", 0
    else:
        if is_path_in_use_or_socket(real_p):
            return False, "in_use", 0
    return True, "eligible", int(lst.st_size)


def optimize_orbit_memory(rw_conn: Any = None, now_epoch: Optional[int] = None, *,
                          cache_checkpoint=None) -> Dict[str, Any]:
    """Retire only expired Orbit cache records; a row is not a byte of memory or SSD space.

    The CLI owns its earlier telemetry transaction and may explicitly finish it.
    A direct caller's unrelated transaction is neither committed nor rolled back.
    """
    import gc

    now = int(time.time()) if now_epoch is None else int(now_epoch)
    out = {"ok": False, "kv_cache_status": "not_attempted", "kv_cache_expired_pruned": None,
           "kv_cache_expired_before": None, "kv_cache_expired_after": None}
    condition = " FROM kv_cache WHERE (updated_ts + ttl_sec) < ?"
    owned = False
    try:
        if rw_conn is None:
            return out
        out["kv_cache_status"] = "database_unavailable"
        if not _cp.mutation_allowed():
            out["kv_cache_status"] = "safety_veto"
            return out
        if rw_conn.in_transaction is True:
            if cache_checkpoint is None:
                out["kv_cache_status"] = "caller_transaction_pending"
                return out
            if cache_checkpoint(rw_conn) is not True:
                out["kv_cache_status"] = "checkpoint_unconfirmed"
                return out
        if rw_conn.in_transaction is not False:
            out["kv_cache_status"] = "checkpoint_unconfirmed"
            return out

        out["kv_cache_status"] = "database_unavailable"
        rw_conn.execute("BEGIN IMMEDIATE")
        owned = True
        def expired():
            count = rw_conn.execute("SELECT COUNT(*)" + condition, (now,)).fetchone()[0]
            if type(count) is not int or count < 0:
                raise ValueError("invalid cache count")
            return count
        before = expired()
        out["kv_cache_expired_before"] = before
        if not _cp.mutation_allowed():
            out["kv_cache_status"] = "safety_veto"
            return out
        deleted = rw_conn.execute("DELETE" + condition, (now,)).rowcount
        after = expired()
        if type(deleted) is not int or deleted != before or after != 0:
            out["kv_cache_status"] = "change_unconfirmed"
            return out
        if not _cp.mutation_allowed():
            out["kv_cache_status"] = "safety_veto"
            return out
        out["kv_cache_status"] = "commit_unconfirmed"
        rw_conn.execute("COMMIT")
        if rw_conn.in_transaction is not False:
            return out
        owned = False
        out["kv_cache_status"] = "readback_unconfirmed"
        if expired() != after:
            return out
        out.update(ok=True, kv_cache_status="committed_and_read_back",
                   kv_cache_expired_after=after, kv_cache_expired_pruned=deleted)
        return out
    except Exception:
        return out
    finally:
        if owned:
            try:
                if rw_conn.in_transaction:
                    rw_conn.execute("ROLLBACK")
            except Exception:
                # Only an otherwise isolated, failed transaction: a later generic
                # close-and-commit must not publish an unconfirmed deletion.
                out["ok"] = False
                out["kv_cache_status"] = "rollback_unconfirmed"
                rw_conn.close()
        # Python object count, not a measurement of released bytes.
        out["gc_collected"] = gc.collect()


def _collect_walk_files_safely(
    root: str,
    max_scan: int = 2000,
    recursive: bool = True,
) -> Tuple[List[str], Dict[str, int]]:
    """Collect regular, user-owned, non-symlink file paths inside root without following symlinks."""
    found: List[str] = []
    skipped: Dict[str, int] = {}
    my_uid = os.getuid()
    try:
        rst = os.lstat(root)
        if stat.S_ISLNK(rst.st_mode) or not stat.S_ISDIR(rst.st_mode):
            skipped["root_symlink_or_non_dir"] = skipped.get("root_symlink_or_non_dir", 0) + 1
            return found, skipped
        if rst.st_uid != my_uid:
            skipped["root_ownership_mismatch"] = skipped.get("root_ownership_mismatch", 0) + 1
            return found, skipped
        if _is_hard_denylisted_path(root):
            skipped["root_denylisted"] = skipped.get("root_denylisted", 0) + 1
            return found, skipped
    except OSError:
        return found, skipped

    real_root = os.path.realpath(root)
    stack = [root]
    while stack and len(found) < max_scan:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    if len(found) >= max_scan:
                        break
                    if entry.is_symlink():
                        skipped["symlink_rejected"] = skipped.get("symlink_rejected", 0) + 1
                        continue
                    try:
                        est = os.lstat(entry.path)
                    except OSError:
                        skipped["stat_failed"] = skipped.get("stat_failed", 0) + 1
                        continue
                    if stat.S_ISLNK(est.st_mode):
                        skipped["symlink_rejected"] = skipped.get("symlink_rejected", 0) + 1
                        continue
                    if stat.S_ISDIR(est.st_mode):
                        if recursive:
                            real_d = os.path.realpath(entry.path)
                            if (
                                real_d.startswith(real_root + os.sep)
                                and not _is_hard_denylisted_path(real_d)
                                and est.st_uid == my_uid
                            ):
                                stack.append(entry.path)
                            else:
                                skipped["protected_dir_skipped"] = skipped.get("protected_dir_skipped", 0) + 1
                        continue
                    found.append(entry.path)
        except OSError:
            continue
    return found, skipped


def run_autonomous_housekeeping(
    rw_conn: Any = None,
    cfg: Optional[Dict[str, Any]] = None,
    snapshot: Optional[Dict[str, Any]] = None,
    allowlist: Optional[Tuple[str, ...]] = None,
    dry_run: bool = False,
    min_age_sec: int = 3600,
    now_epoch: Optional[int] = None,
    include_dev_caches: bool = False,
    tier: str = "deep",
    dev_cache_specs: Optional[Tuple[Tuple[str, int, str], ...]] = None,
    *, cache_checkpoint=None,
) -> Dict[str, Any]:
    """A global off or unknown policy returns before even enumerating cleanup targets."""
    args=(rw_conn,cfg,snapshot,allowlist,dry_run,min_age_sec,now_epoch,include_dev_caches,tier,dev_cache_specs)
    if dry_run:  # an explicit preview with the established non-removal semantics
        return _run_autonomous_housekeeping(*args, cache_checkpoint=cache_checkpoint)
    gate=_cp.Gate(cfg)
    with _cp.automatic(gate,"global"):
        policy=gate.admission("global")
        if policy["mode"] != "apply":
            return {"ok":True,"dry_run":False,"tier":tier,"skipped":"automatic_cleanup_opt_out",
                    "cleanup_policy":policy,"files_deleted":0,"bytes_reclaimed":0,
                    "skipped_count":0,"errors":[],"target_scope":[],
                    "memory_optimization":{"ok":True,"kv_cache_status":"not_attempted","kv_cache_expired_pruned":0,"gc_collected":0}}
        out=_run_autonomous_housekeeping(*args, cache_checkpoint=cache_checkpoint)
        out["cleanup_policy"]=gate.admission("global")
        return out


def _run_autonomous_housekeeping(
    rw_conn: Any = None,
    cfg: Optional[Dict[str, Any]] = None,
    snapshot: Optional[Dict[str, Any]] = None,
    allowlist: Optional[Tuple[str, ...]] = None,
    dry_run: bool = False,
    min_age_sec: int = 3600,
    now_epoch: Optional[int] = None,
    include_dev_caches: bool = False,
    tier: str = "deep",
    dev_cache_specs: Optional[Tuple[Tuple[str, int, str], ...]] = None,
    *, cache_checkpoint=None,
) -> Dict[str, Any]:
    """Bounded, TOCTOU-safe autonomous cleanup of ORBIT-owned & safe regenerable dev caches + memory optimization."""
    from sys_optimizer.core import is_emergency_disabled
    from sys_optimizer.governor import is_circuit_open

    # Existing direct callers keep control of any earlier open transaction.
    caller_owns_transaction = (rw_conn is not None and cache_checkpoint is None
                               and getattr(rw_conn, "in_transaction", None) is True)
    t0 = time.monotonic()
    c = cfg or {}
    now = int(time.time()) if now_epoch is None else int(now_epoch)
    profile = str(c.get("ORBIT_CLEANUP_PROFILE", "SAFE_AUTO")).upper()
    if profile not in CLEANUP_PROFILES:
        profile = "SAFE_AUTO"

    # Guardrails: emergency-disable and circuit breaker
    if not dry_run and is_emergency_disabled(c):
        return {
            "ok": True,
            "profile": profile,
            "tier": tier,
            "skipped": "emergency_disable_active",
            "files_deleted": 0,
            "bytes_reclaimed": 0,
            "skipped_count": 0,
            "errors": [],
            "target_scope": [],
            "memory_optimization": {"ok": True, "kv_cache_status": "not_attempted", "kv_cache_expired_pruned": 0, "gc_collected": 0},
        }
    if not dry_run and rw_conn is not None and is_circuit_open(rw_conn, "orbit_housekeeping", now_epoch=now):
        return {
            "ok": True,
            "profile": profile,
            "tier": tier,
            "skipped": "circuit_breaker_open",
            "files_deleted": 0,
            "bytes_reclaimed": 0,
            "skipped_count": 0,
            "errors": [],
            "target_scope": [],
            "memory_optimization": {"ok": True, "kv_cache_status": "not_attempted", "kv_cache_expired_pruned": 0, "gc_collected": 0},
        }

    is_micro = str(tier).lower() == "micro"
    if is_micro:
        min_interval = 21600  # 6h cooldown for micro housekeeping
        max_files = 25
        max_bytes = 15 * 1024 * 1024  # 15 MiB
        interval_kv_key = "orbit_v21_last_micro_cleanup_epoch"
    else:
        min_interval = int(c.get("ORBIT_CLEANUP_MIN_INTERVAL_SEC", 1800))
        cfg_max_files = int(c.get("ORBIT_CLEANUP_MAX_FILES", 200))
        max_files = min(300, max(0, cfg_max_files))
        if include_dev_caches:
            dev_mb = max(0, min(2048, int(c.get("ORBIT_DEV_CACHE_MAX_MB_PER_RUN", 250))))
            max_bytes = dev_mb * 1024 * 1024
        else:
            max_bytes = int(c.get("ORBIT_CLEANUP_MAX_BYTES", 104857600))
        interval_kv_key = "orbit_step2_last_cleanup_epoch"

    orbit_roots = allowlist if allowlist is not None else _ORBIT_OWNED_ALLOWLIST_DEFAULT

    # Respect minimum interval via kv_cache
    if rw_conn is not None and not dry_run:
        last_ts = get_cached(rw_conn, interval_kv_key)
        if isinstance(last_ts, (int, float)) and (now - int(last_ts)) < min_interval:
            mem_opt = (optimize_orbit_memory(rw_conn=rw_conn, now_epoch=now, cache_checkpoint=cache_checkpoint)
                       if _cp.mutation_allowed() else {"ok":True,"kv_cache_status":"not_attempted","kv_cache_expired_pruned":0,"gc_collected":0})
            return {
                "ok": True,
                "profile": profile,
                "tier": tier,
                "skipped": "min_interval_not_elapsed",
                "dry_run": False,
                "files_deleted": 0,
                "bytes_reclaimed": 0,
                "skipped_count": 0,
                "errors": [],
                "target_scope": [],
                "memory_optimization": mem_opt,
            }

    # Capture free disk before
    free_before: Optional[int] = None
    try:
        free_before = int(shutil.disk_usage(HOME).free)
    except OSError:
        pass

    # Storage pressure trigger check for ORBIT-owned dirs
    disk_avail = ((snapshot or {}).get("disk") or {}).get("avail_gib")
    pressure_gib = float(c.get("ORBIT_STORAGE_PRESSURE_GIB", 20))
    effective_age = (
        min(min_age_sec, 900)
        if (profile == "STORAGE_PRESSURE" or (isinstance(disk_avail, (int, float)) and disk_avail < pressure_gib))
        else min_age_sec
    )

    deleted_files: List[str] = []
    skipped_reasons: Dict[str, int] = {}
    errors: List[str] = []
    bytes_reclaimed = 0
    by_scope: Dict[str, Dict[str, int]] = {}
    target_scope: List[str] = []

    # Cap launchd-stderr.log in-place (max 1 MiB) when operating on default ORBIT logs
    if allowlist is None and max_files > 0:
        rot = _rotate_launchd_stderr_log(dry_run=dry_run, byte_limit=max_bytes)
        rotated = (rot.get("eligible") if dry_run else rot.get("rotated"))
        rotated_bytes = int(rot.get("eligible_bytes" if dry_run else "bytes_reclaimed") or 0)
        if rotated and rotated_bytes > 0:
            bytes_reclaimed += rotated_bytes
            by_scope["launchd_stderr_rotate"] = {"files": 1, "bytes": rotated_bytes}
            target_scope.append("launchd_stderr_rotate")

    # Build ordered list of (root_path, age_sec, scope_tag, recursive)
    scan_plan: List[Tuple[str, int, str, bool]] = [
        (r, effective_age, "orbit_owned", False) for r in orbit_roots
    ]
    dev_enabled = include_dev_caches and int(c.get("ORBIT_DEV_CACHE_CLEANUP", 1)) == 1
    if dev_enabled:
        specs = dev_cache_specs if dev_cache_specs is not None else get_dev_cache_allowlist_specs(c)
        for d_path, d_days, d_tag in specs:
            scan_plan.append((d_path, max(86400, int(d_days) * 86400), d_tag, True))

    all_allowed_roots = tuple(r for r, _, _, _ in scan_plan)
    stderr_real = os.path.realpath(_LAUNCHD_STDERR_LOG)

    for root, root_age_sec, scope_tag, recursive in scan_plan:
        if len(deleted_files) >= max_files or bytes_reclaimed >= max_bytes:
            break
        if not os.path.isdir(root) or os.path.islink(root):
            continue
        if scope_tag not in target_scope:
            target_scope.append(scope_tag)

        if recursive:
            cand_paths, walk_skips = _collect_walk_files_safely(root, max_scan=max(500, max_files * 5), recursive=True)
            for k, v in walk_skips.items():
                skipped_reasons[k] = skipped_reasons.get(k, 0) + v
        else:
            cand_paths = []
            try:
                with os.scandir(root) as it:
                    for entry in it:
                        cand_paths.append(entry.path)
            except OSError:
                continue

        # Fast-filter by lstat/age before batched lsof so we don't lsof fresh files
        pre_eligible: List[str] = []
        for fp in cand_paths:
            if len(deleted_files) >= max_files or bytes_reclaimed >= max_bytes:
                break
            if os.path.realpath(fp) == stderr_real:
                skipped_reasons["active_stderr_log_preserved"] = skipped_reasons.get("active_stderr_log_preserved", 0) + 1
                continue
            if recursive:
                # Pre-check age/regular/symlink before lsof batch
                try:
                    lst0 = os.lstat(fp)
                    if stat.S_ISLNK(lst0.st_mode):
                        skipped_reasons["symlink_rejected"] = skipped_reasons.get("symlink_rejected", 0) + 1
                        continue
                    if not stat.S_ISREG(lst0.st_mode):
                        skipped_reasons["not_regular_file"] = skipped_reasons.get("not_regular_file", 0) + 1
                        continue
                    if lst0.st_uid != os.getuid():
                        skipped_reasons["ownership_mismatch"] = skipped_reasons.get("ownership_mismatch", 0) + 1
                        continue
                    if max(0, now - int(lst0.st_mtime)) < root_age_sec:
                        skipped_reasons["too_recent"] = skipped_reasons.get("too_recent", 0) + 1
                        continue
                except OSError:
                    skipped_reasons["stat_failed"] = skipped_reasons.get("stat_failed", 0) + 1
                    continue
            pre_eligible.append(fp)

        if not pre_eligible:
            continue

        open_set: Optional[Set[str]] = None
        batch_size = max(1, max_files * 2)
        for index, fp in enumerate(pre_eligible):
            if len(deleted_files) >= max_files or bytes_reclaimed >= max_bytes:
                break
            if recursive and len(pre_eligible) > 1 and index % batch_size == 0:
                open_set = _batch_open_paths(pre_eligible[index:index + batch_size])
            ok, reason, sz = _is_safe_orbit_candidate(
                fp,
                all_allowed_roots,
                min_age_sec=root_age_sec,
                now_epoch=now,
                open_paths=open_set,
            )
            if not ok:
                skipped_reasons[reason] = skipped_reasons.get(reason, 0) + 1
                continue
            if bytes_reclaimed + sz > max_bytes:
                skipped_reasons["byte_cap_reached"] = skipped_reasons.get("byte_cap_reached", 0) + 1
                continue
            if dry_run:
                deleted_files.append(fp)
                bytes_reclaimed += sz
                sc = by_scope.setdefault(scope_tag, {"files": 0, "bytes": 0})
                sc["files"] += 1
                sc["bytes"] += sz
                continue
            # Pre-unlink hard denylist & TOCTOU lstat re-verification
            if _is_hard_denylisted_path(fp):
                skipped_reasons["denylist_rejected"] = skipped_reasons.get("denylist_rejected", 0) + 1
                continue
            try:
                lst2 = os.lstat(fp)
                if (
                    stat.S_ISLNK(lst2.st_mode)
                    or not stat.S_ISREG(lst2.st_mode)
                    or lst2.st_uid != os.getuid()
                    or lst2.st_size != sz or lst2.st_nlink != 1
                    or max(0, now - int(lst2.st_mtime)) < root_age_sec
                ):
                    skipped_reasons["toctou_rejected"] = skipped_reasons.get("toctou_rejected", 0) + 1
                    continue
                ok, reason = _gated_remove(
                    fp, expected_size=sz, now=now
                )
                if not ok:
                    key = f"crosscheck_{reason}"
                    skipped_reasons[key] = skipped_reasons.get(key, 0) + 1
                    if len(errors) < 10:
                        errors.append(f"{scope_tag}:{os.path.basename(fp)}:crosscheck_gate:{reason}")
                    continue
                deleted_files.append(fp)
                bytes_reclaimed += sz
                sc = by_scope.setdefault(scope_tag, {"files": 0, "bytes": 0})
                sc["files"] += 1
                sc["bytes"] += sz
            except OSError as exc:
                skipped_reasons["unlink_error"] = skipped_reasons.get("unlink_error", 0) + 1
                if len(errors) < 10:
                    errors.append(f"{scope_tag}:{os.path.basename(fp)}:{exc.strerror or exc}")

    mem_opt = (optimize_orbit_memory(rw_conn=rw_conn if not dry_run else None, now_epoch=now, cache_checkpoint=cache_checkpoint)
               if _cp.mutation_allowed() else {"ok":True,"kv_cache_status":"not_attempted","kv_cache_expired_pruned":0,"gc_collected":0})
    free_after: Optional[int] = None
    try:
        free_after = int(shutil.disk_usage(HOME).free)
    except OSError:
        pass
    dur_ms = round((time.monotonic() - t0) * 1000.0, 2)

    receipt_status = "not_attempted"
    volume_delta = (free_after - free_before
                    if free_after is not None and free_before is not None else None)
    if rw_conn is not None and not dry_run and (_cp.mutation_allowed() or deleted_files):
        savepoint_open = False
        try:
            rw_conn.execute("SAVEPOINT orbit_cleanup_receipt")
            savepoint_open = True
            set_cached(rw_conn, interval_kv_key, 86400, now)
            ts_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now))
            import json as _json
            rule_tag = "orbit_micro_housekeeping" if is_micro else ("orbit_deep_housekeeping" if dev_enabled else "orbit_housekeeping")
            rw_conn.execute(
                """
                INSERT INTO cleanup_events(epoch, ts_iso, source, rule_id, action, target, bytes_reclaimed, status, detail_json)
                VALUES(?, ?, 'auto', ?, 'unlink_allowlisted', ?, ?, ?, ?)
                """,
                (
                    now,
                    ts_iso,
                    rule_tag,
                    f"{len(deleted_files)} files",
                    int(bytes_reclaimed),
                    "applied" if not errors and _cp.mutation_allowed() else "partial",
                    _json.dumps(
                        {
                            "profile": profile,
                            "tier": tier,
                            "files_deleted": len(deleted_files),
                            "files_skipped": sum(skipped_reasons.values()),
                            "logical_removed_bytes": bytes_reclaimed,
                            "observed_volume_delta_bytes": volume_delta,
                            "target_scope": target_scope,
                            "by_scope": by_scope,
                            "skipped": skipped_reasons,
                            "errors": errors,
                            "duration_ms": dur_ms,
                            "mem": mem_opt,
                        },
                        separators=(",", ":"),
                    ),
                ),
            )
            rw_conn.execute("RELEASE orbit_cleanup_receipt")
            savepoint_open = False
            if not caller_owns_transaction:
                rw_conn.commit()
            receipt_status = "pending_commit" if caller_owns_transaction else "committed"
        except Exception as exc:
            receipt_status = "failed"
            errors.append(f"cleanup_receipt:{type(exc).__name__}")
            if savepoint_open:
                try:
                    rw_conn.execute("ROLLBACK TO orbit_cleanup_receipt")
                    rw_conn.execute("RELEASE orbit_cleanup_receipt")
                except Exception as rollback_error:
                    errors.append(f"receipt_rollback:{type(rollback_error).__name__}")

    return {
        "ok": receipt_status != "failed",
        "receipt_status": receipt_status,
        "logical_removed_bytes": 0 if dry_run else bytes_reclaimed,
        "observed_volume_delta_bytes": None if dry_run else volume_delta,
        "profile": profile,
        "tier": tier,
        "dry_run": dry_run,
        "eligible_files": len(deleted_files) if dry_run else None,
        "eligible_bytes": bytes_reclaimed if dry_run else None,
        "files_deleted": 0 if dry_run else len(deleted_files),
        "bytes_reclaimed": 0 if dry_run else bytes_reclaimed,
        "skipped_count": sum(skipped_reasons.values()),
        "skipped_reasons": skipped_reasons,
        "target_scope": target_scope,
        "by_scope": by_scope,
        "errors": errors,
        "duration_ms": dur_ms,
        "free_disk_before_bytes": free_before,
        "free_disk_after_bytes": free_after,
        "memory_optimization": mem_opt,
    }


def preview_dev_cache_housekeeping(
    cfg: Optional[Dict[str, Any]] = None,
    now_epoch: Optional[int] = None,
) -> Dict[str, Any]:
    """Read-only preview of eligible ORBIT + regenerable dev-cache files/bytes (zero deletions)."""
    return run_autonomous_housekeeping(
        rw_conn=None,
        cfg=cfg,
        snapshot=None,
        dry_run=True,
        now_epoch=now_epoch,
        include_dev_caches=True,
        tier="deep",
    )
