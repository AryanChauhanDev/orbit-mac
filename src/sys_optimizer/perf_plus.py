"""ORBIT Perf-Plus additions (2026-12-18): culprit naming, dev-cache
dry-run cleaner, watchdog/log rotation, and measured performance audit.

Stdlib-only, Python 3.9 compatible, imports cleanly on Linux (all macOS
probes are injectable). Techniques (no code copied): psutil USS ranking
idea, npkill/kondo age+artifact gates, Mole scan->preview->confirm UX,
send2trash Trash+undo semantics, KnockKnock login-item audit idea.
No placebo tweaks: no RAM purge, no SIP changes, no sysctl, no auto-kill,
no auto DNS switch, no wholesale cache wiping.
"""

import json
import math
import os
import re
import shutil
import stat
import tempfile
import subprocess
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

HOME = os.path.expanduser("~")
SHARE_DIR = os.path.join(HOME, ".local", "share")
LOG_FILE = os.path.join(SHARE_DIR, "sys-optimizer.log")
WATCHDOG_STAMP = os.path.join(SHARE_DIR, "sys-optimizer.watchdog-stamp.json")
UNDO_DIR = os.path.join(SHARE_DIR, "sys-optimizer", "dev-cache-undo")

PRESSURE_TRIGGER = 2
FREE_PCT_TRIGGER = 30
SWAP_GROWTH_TRIGGER_BYTES = 64 * 1024 * 1024
DEV_CACHE_MIN_AGE_DAYS = 30
DEV_CACHE_MAX_TOTAL_BYTES = 20 * 1024 ** 3
DEV_CACHE_MAX_ITEMS = 200
DEV_CACHE_APPLY_BUDGET_SEC = 20.0
WATCHDOG_THRESHOLD_SEC = 900
LOG_ROTATE_MAX_BYTES = 5 * 1024 * 1024
LOG_ROTATE_KEEP = 4
DNS_SWITCH_MIN_GAIN_PCT = 20.0
FREE_SPACE_FLOOR_PCT = 15.0


from sys_optimizer import cleanup_policy as _cp


def _destructive_blocked(cfg=None):
    """Own fail-closed check for destructive subsystems.

    Each destructive cycle consults this itself instead of relying
    solely on the CLI caller gate. Unknown/corrupt safety state
    blocks; report/notify behaviour remains available.
    """
    try:
        from sys_optimizer.core import destructive_blocked_reason
        return destructive_blocked_reason(cfg)
    except Exception:
        return "safety_unverified:gate_unavailable"


# ---------------------------------------------------------------- culprit
def should_name_culprit(pressure: Any, free_pct: Any,
                        swap_delta_bytes: Any = 0) -> bool:
    """Detail only on anomaly (netdata cooldown lesson), silence otherwise."""
    try:
        if int(pressure) >= PRESSURE_TRIGGER:
            return True
    except (TypeError, ValueError):
        pass
    try:
        if float(free_pct) < FREE_PCT_TRIGGER:
            return True
    except (TypeError, ValueError):
        pass
    try:
        if int(swap_delta_bytes or 0) >= SWAP_GROWTH_TRIGGER_BYTES:
            return True
    except (TypeError, ValueError):
        pass
    return False


def _clean_name(name: Any) -> str:
    s = str(name or "unknown").strip()
    if s.endswith(".app"):
        s = s[:-4]
    s = re.sub(r"[^A-Za-z0-9._-]+", "_", s).strip("_")
    return s[:48] or "unknown"


def culprit_payload(processes: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """Top coalition by phys_footprint (resources.collect_processes output)."""
    if not processes:
        return None
    rows = processes.get("top_coalitions") or processes.get("top_apps") or []
    if not rows:
        return None
    top = max(rows, key=lambda r: (float(r.get("phys_footprint_mb") or 0),
                                   float(r.get("cpu_pct") or 0)))
    mb = float(top.get("phys_footprint_mb") or 0)
    if mb <= 0:
        return None
    return {
        "name": _clean_name(top.get("name")),
        "display_name": str(top.get("name") or "unknown"),
        "phys_footprint_mb": round(mb, 1),
        "cpu_pct": round(float(top.get("cpu_pct") or 0), 1),
        "procs": int(top.get("procs") or 1),
        "category": top.get("category"),
        "never_auto_kill": True,
    }


def format_culprit(processes: Optional[Dict[str, Any]]) -> Optional[str]:
    p = culprit_payload(processes)
    if not p:
        return None
    return "culprit={}:{}MB,cpu={}%".format(
        p["name"], int(round(p["phys_footprint_mb"])),
        int(round(p["cpu_pct"])))


def parse_swap_bytes(log_line: str) -> Optional[int]:
    m = re.search(r"swap=([0-9]+(?:\.[0-9]+)?)([KMG])", log_line or "")
    if not m:
        return None
    mult = {"K": 1024, "M": 1024 ** 2, "G": 1024 ** 3}[m.group(2)]
    return int(float(m.group(1)) * mult)


def culprit_log_suffix(processes, pressure, free_pct,
                       swap_used_bytes=None, prev_log_line="") -> str:
    """Fail-open suffix for the 5-min log line; '' when not triggered."""
    delta = 0
    prev = parse_swap_bytes(prev_log_line or "")
    if prev is not None and swap_used_bytes is not None:
        delta = int(swap_used_bytes) - prev
    if not should_name_culprit(pressure, free_pct, delta):
        return ""
    fmt = format_culprit(processes)
    return (" | " + fmt) if fmt else ""


# ------------------------------------------------------------- dev-cache
def default_cache_roots(home: str = HOME) -> List[Tuple[str, str]]:
    """(category, path) allowlist. Only these prefixes are ever touched."""
    return [
        ("xcode_derived_data",
         os.path.join(home, "Library", "Developer", "Xcode", "DerivedData")),
        ("homebrew_cache", os.path.join(home, "Library", "Caches", "Homebrew")),
        ("yarn_cache", os.path.join(home, ".cache", "yarn")),
        ("npm_cache", os.path.join(home, ".npm", "_cacache")),
        ("uv_cache", os.path.join(home, ".cache", "uv")),
        ("pip_cache", os.path.join(home, ".cache", "pip")),
        ("pip_cache", os.path.join(home, "Library", "Caches", "pip")),
        ("old_logs_tmp", os.path.join(home, "Library", "Logs")),
    ]


def default_project_roots(home: str = HOME) -> List[str]:
    return [os.path.join(home, d) for d in
            ("Documents", "Developer", "Projects", "workspace", "code")]


def is_allowlisted(path: str, roots: Sequence[str]) -> bool:
    rp = os.path.realpath(path)
    if rp in ("/", os.path.realpath(HOME)):
        return False
    for root in roots:
        rr = os.path.realpath(root)
        if rp == rr or rp.startswith(rr + os.sep):
            return True
    return False


def dir_size_bytes(path: str, budget_deadline: Optional[float] = None) -> int:
    total = 0
    for dirpath, dirnames, filenames in os.walk(path, followlinks=False):
        dirnames[:] = [d for d in dirnames
                       if not os.path.islink(os.path.join(dirpath, d))]
        for fn in filenames:
            fp = os.path.join(dirpath, fn)
            try:
                if not os.path.islink(fp):
                    total += os.lstat(fp).st_blocks * 512
            except OSError:
                continue
        if budget_deadline and time.monotonic() > budget_deadline:
            break
    return total


def git_is_dirty(repo_dir: str, runner: Optional[Callable] = None) -> bool:
    """True if dirty OR unknown (unknown = hands off)."""
    run = runner or (lambda argv: subprocess.run(
        argv, capture_output=True, text=True, timeout=5))
    try:
        res = run(["git", "-C", repo_dir, "status", "--porcelain"])
        return getattr(res, "returncode", None) != 0 or bool((res.stdout or "").strip())
    except Exception:
        return True


def _candidate(path, category, now, size_fn, reason):
    try:
        mtime = os.lstat(path).st_mtime
    except OSError:
        return None
    age_days = max(0.0, (now - mtime) / 86400.0)
    return {"path": path, "category": category,
            "size_bytes": int(size_fn(path)), "age_days": round(age_days, 1),
            "reason": reason, "action": "trash_with_undo"}


def scan_dev_caches(now: Optional[float] = None, home: str = HOME,
                    cache_roots=None, project_roots=None,
                    min_age_days: float = DEV_CACHE_MIN_AGE_DAYS,
                    max_total_bytes: int = DEV_CACHE_MAX_TOTAL_BYTES,
                    max_items: int = DEV_CACHE_MAX_ITEMS,
                    size_fn: Optional[Callable] = None,
                    git_dirty_fn: Optional[Callable] = None,
                    scan_budget_sec: float = 20.0) -> Dict[str, Any]:
    """Dry-run manifest only. This function never deletes anything."""
    now = time.time() if now is None else now
    deadline = time.monotonic() + scan_budget_sec
    size_fn = size_fn or (lambda p: dir_size_bytes(p, deadline))
    git_dirty_fn = git_dirty_fn or git_is_dirty
    cache_roots = default_cache_roots(home) if cache_roots is None else cache_roots
    project_roots = (default_project_roots(home)
                     if project_roots is None else project_roots)
    allow_roots = [p for _, p in cache_roots] + list(project_roots)
    items: List[Dict[str, Any]] = []
    skipped: List[Dict[str, str]] = []

    def consider(path, category, reason, repo_dir=None):
        if len(items) >= max_items:
            return
        if os.path.islink(path) or not os.path.isdir(path):
            return
        if not is_allowlisted(path, allow_roots):
            skipped.append({"path": path, "why": "not_allowlisted"})
            return
        try:
            age_days = (now - os.lstat(path).st_mtime) / 86400.0
        except OSError:
            return
        if age_days < min_age_days:
            skipped.append({"path": path, "why": "too_recent"})
            return
        if repo_dir and git_dirty_fn(repo_dir):
            skipped.append({"path": path, "why": "git_dirty_or_unknown"})
            return
        cand = _candidate(path, category, now, size_fn, reason)
        if cand and cand["size_bytes"] > 0:
            items.append(cand)

    for category, root in cache_roots:
        if not os.path.isdir(root) or os.path.islink(root):
            continue
        try:
            children = sorted(os.listdir(root))
        except OSError:
            continue
        for child in children:
            if category == "old_logs_tmp" and child not in ("CrashReporter", "DiagnosticReports"):
                continue
            consider(os.path.join(root, child), category,
                     "aged dev cache under allowlisted root")

    for root in project_roots:
        if not os.path.isdir(root) or os.path.islink(root):
            continue
        for dirpath, dirnames, _ in os.walk(root, followlinks=False):
            depth = os.path.relpath(dirpath, root).count(os.sep)
            dirnames[:] = [d for d in dirnames
                           if not os.path.islink(os.path.join(dirpath, d))]
            if depth >= 4:
                dirnames[:] = []
                continue
            if "node_modules" in dirnames:
                nm = os.path.join(dirpath, "node_modules")
                consider(nm, "node_modules",
                         "node_modules in aged, clean project",
                         repo_dir=dirpath)
                dirnames.remove("node_modules")
            if time.monotonic() > deadline:
                break

    items.sort(key=lambda i: i["size_bytes"], reverse=True)
    kept, total = [], 0
    for it in items:
        if total + it["size_bytes"] > max_total_bytes:
            skipped.append({"path": it["path"], "why": "size_budget"})
            continue
        kept.append(it)
        total += it["size_bytes"]
    return {"ok": True, "dry_run": True, "generated_epoch": int(now),
            "min_age_days": min_age_days, "items": kept,
            "item_count": len(kept), "total_bytes": total,
            "skipped": skipped[:50],
            "note": "Dry-run manifest. Nothing deleted. Apply requires "
                    "--dev-cache --confirm (Trash + undo manifest)."}


def _trash_move(path: str, trash_dir: str) -> str:
    os.makedirs(trash_dir, exist_ok=True)
    base = os.path.basename(path.rstrip(os.sep)) or "item"
    dest = os.path.join(trash_dir, base)
    n = 1
    while os.path.exists(dest):
        dest = os.path.join(trash_dir, "{}-{}".format(base, n))
        n += 1
    shutil.move(path, dest)
    return dest


def _cache_apply_reason(path: str, category: str, home: str,
                        now: float) -> Optional[str]:
    """Re-evaluate the actual path, never trust manifest classifications."""
    if not os.path.isabs(path):
        return "cache_path_not_absolute"
    absolute = os.path.abspath(path)
    home = os.path.abspath(home)
    relative = os.path.relpath(absolute, home)
    parts = relative.split(os.sep)
    if absolute != path or relative in (".", "..") or parts[0] == "..":
        return "cache_path_outside_home"
    if os.path.realpath(absolute) != os.path.join(os.path.realpath(home), relative):
        return "cache_symlink_component"
    if any(part == ".git" or part.lower().endswith((".app", ".photoslibrary"))
           for part in parts):
        return "cache_protected_path"
    if category == "node_modules":
        if parts[-1] != "node_modules" or not any(
                absolute.startswith(root + os.sep)
                and os.path.dirname(absolute) != root
                for root in default_project_roots(home)):
            return "cache_project_outside_allowlist"
        if git_is_dirty(os.path.dirname(absolute)):
            return "git_dirty_or_unknown"
    elif not any(category == kind and os.path.dirname(absolute) == root
                 for kind, root in default_cache_roots(home)):
        return "cache_outside_allowlist"
    if category == "old_logs_tmp" and parts[-1] not in ("CrashReporter", "DiagnosticReports"):
        return "cache_protected_log_directory"
    try:
        st = os.lstat(path)
    except OSError:
        return "cache_stat_unavailable"
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid():
        return "cache_not_owned_directory"
    if classify_tier(path, category, (now - st.st_mtime) / 86400.0) != "A":
        return "cache_protected_or_recent"
    return None


def _cache_tree_evidence(path: str, now: float) -> Dict[str, Any]:
    """Bounded metadata verification; permissions errors are not evidence."""
    limit = time.monotonic() + 2.0
    count, allocated = 0, 0
    def walk_error(err):
        raise err
    try:
        for root, dirs, files in os.walk(path, followlinks=False, onerror=walk_error):
            for name in dirs + files:
                count += 1
                if count > 50000 or time.monotonic() > limit:
                    return {"reason": "cache_tree_budget_exceeded"}
                if name == ".git" or name.lower().endswith((".app", ".photoslibrary")):
                    return {"reason": "cache_tree_protected_entry"}
                st = os.lstat(os.path.join(root, name))
                if name.endswith((".sock", ".lock", ".pid")) or stat.S_ISSOCK(st.st_mode):
                    return {"reason": "cache_tree_active_marker"}
                if now - st.st_mtime < CROSSCHECK_RECENT_SEC:
                    return {"reason": "cache_tree_recent_entry"}
                if not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode) or stat.S_ISLNK(st.st_mode)):
                    return {"reason": "cache_tree_special_entry"}
                if st.st_uid != os.getuid():
                    return {"reason": "cache_tree_not_owned"}
                if stat.S_ISREG(st.st_mode):
                    allocated += st.st_blocks * 512
    except OSError:
        return {"reason": "cache_tree_unreadable"}
    return {"reason": None, "allocated_bytes": allocated}


def _cache_directory_open(path: str) -> Optional[bool]:
    """A failed or partial recursive open-file probe is not a pass."""
    try:
        res = subprocess.run(["/usr/sbin/lsof", "-nP", "+D", path],
                             capture_output=True, text=True, timeout=5)
    except (OSError, subprocess.SubprocessError):
        return None
    if res.stderr.strip():
        return None
    rows = [ln for ln in res.stdout.splitlines() if ln.strip()]
    if res.returncode == 0 and len(rows) > 1:
        return True
    return False if res.returncode == 1 and not rows else None


def _write_cache_undo(path: str, value: Dict[str, Any]) -> None:
    # Record the planned move before touching the candidate.
    folder = os.path.dirname(path)
    fd, temporary = tempfile.mkstemp(prefix=".orbit-undo-", dir=folder)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(value, fh, indent=2)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.lexists(temporary):
            os.unlink(temporary)


def apply_dev_cache_manifest(manifest, confirm: bool = False,
                             trash_dir: Optional[str] = None,
                             undo_dir: str = UNDO_DIR,
                             now: Optional[float] = None,
                             home: Optional[str] = None,
                             cfg: Optional[Dict] = None,
                             max_total_bytes: int = DEV_CACHE_MAX_TOTAL_BYTES
                             ) -> Dict[str, Any]:
    """Revalidate and move allowed caches to Trash; no deletion or space claim."""
    if not confirm:
        return {"ok": False, "applied": False, "error": "confirm_required",
                "note": "Refusing: apply needs explicit --confirm."}
    now = time.time() if now is None else now
    home = HOME if home is None else home
    trash_dir = trash_dir or os.path.join(home, ".Trash")
    undo_path = None
    moved, errors, skips, journal = [], [], [], []
    staged = 0
    deadline = time.monotonic() + DEV_CACHE_APPLY_BUDGET_SEC

    def save():
        nonlocal undo_path
        if undo_path is None:
            os.makedirs(undo_dir, exist_ok=True)
            fd, undo_path = tempfile.mkstemp(prefix="undo-", suffix=".json", dir=undo_dir)
            os.close(fd)
        _write_cache_undo(undo_path, {"epoch": int(now), "moved": moved,
                                    "journal": journal, "crosscheck_skips": skips,
                                    "restore": "Review unresolved journal entries and move each verified 'to' back to 'from' only if the original is absent."})

    for it in (manifest.get("items") or [])[:DEV_CACHE_MAX_ITEMS]:
        path = it.get("path") or ""
        category = it.get("category") or ""
        if time.monotonic() >= deadline:
            skips.append({"path": path, "reason": "cache_apply_time_budget"})
            break
        blocked = _destructive_blocked(cfg) or (None if _cp.mutation_allowed() else "automatic_cleanup_opt_out")
        if blocked:
            skips.append({"path": path, "reason": "destructive_blocked:" + blocked})
            break
        try:
            reason = _cache_apply_reason(path, category, home, now)
            tree = _cache_tree_evidence(path, now) if not reason else {}
            reason = reason or tree.get("reason")
            if reason:
                skips.append({"path": path, "reason": reason})
                continue
            actual_bytes = int(tree["allocated_bytes"])
            if actual_bytes <= 0 or staged + actual_bytes > max_total_bytes:
                skips.append({"path": path, "reason": "cache_apply_size_budget"})
                continue
            gate = crosscheck_removal(path, now=now, scope="cache", home=home,
                                      open_fn=_cache_directory_open)
            if not gate["ok"]:
                skips.append({"path": path, "reason": gate["skip_reason"],
                              "checks": gate["checks"]})
                continue
            identity = gate["file_identity"]
            if not _cp.mutation_allowed():
                skips.append({"path":path,"reason":"automatic_cleanup_opt_out"})
                break
            os.makedirs(trash_dir, exist_ok=True)
            if os.path.islink(trash_dir) or os.stat(trash_dir).st_dev != identity[0]:
                skips.append({"path": path, "reason": "trash_unverified_or_cross_device"})
                continue
            slot = tempfile.mkdtemp(prefix="Orbit-cache-", dir=trash_dir)
            dest = os.path.join(slot, os.path.basename(path))
            entry = {"from": path, "to": dest, "size_bytes": actual_bytes,
                     "category": category, "state": "planned",
                     "file_identity": identity}
            journal.append(entry)
            save()
            blocked = _destructive_blocked(cfg) or (None if _cp.mutation_allowed() else "automatic_cleanup_opt_out")
            if not blocked and time.monotonic() >= deadline:
                blocked = "cache_apply_time_budget"
            if blocked or _path_identity(path) != identity:
                entry["state"] = "not_moved"
                entry["reason"] = blocked or "identity_changed_before_move"
                save()
                skips.append({"path": path, "reason": entry["reason"]})
                if blocked:
                    break
                continue
            # The destination is inside a fresh private 0700 directory on
            # the same filesystem: no copy/delete fallback or name overwrite.
            os.rename(path, dest)
            post = crosscheck_postcheck(dest, path, expected_identity=identity)
            if not post["ok"]:
                entry["state"] = "restored" if post["restored"] else "unresolved"
                save()
                errors.append({"path": path, "error": "postcheck_failed",
                               "restored": post["restored"]})
                break
            entry["state"] = "verified"
            moved.append(dict(entry, crosscheck=gate["checks"], postcheck=post))
            staged += actual_bytes
            save()
        except (OSError, TypeError, ValueError) as exc:
            errors.append({"path": path, "error": str(exc)})
            # A prepared undo record may still be the only reliable record.
            # Stop instead of staging more files following a journal error.
            break
    return {"ok": not errors, "applied": bool(moved), "moved": moved,
            "errors": errors, "staged_bytes": staged, "freed_bytes": 0,
            "crosscheck_skips": skips, "undo_manifest": undo_path}


# --------------------------------------------------------------- watchdog
def watchdog_check(log_path: str = LOG_FILE, stamp_path: str = WATCHDOG_STAMP,
                   now: Optional[float] = None,
                   threshold_sec: int = WATCHDOG_THRESHOLD_SEC,
                   notify_fn: Optional[Callable] = None,
                   dry_run: bool = False) -> Dict[str, Any]:
    """Alert once per silence episode; one recovery note. Stamp = episode."""
    now = time.time() if now is None else now
    try:
        age = now - os.path.getmtime(log_path)
        log_exists = True
    except OSError:
        age, log_exists = float("inf"), False
    stamp = {}
    try:
        with open(stamp_path, encoding="utf-8") as fh:
            stamp = json.load(fh)
    except (OSError, ValueError):
        stamp = {}
    alerted = bool(stamp.get("alerted"))
    stale = age > threshold_sec
    action = "none"
    if stale and not alerted:
        action = "alert"
        if notify_fn and not dry_run:
            notify_fn("Orbit watchdog",
                      "No Orbit log entry for {:.0f} min.".format(age / 60.0))
        stamp = {"alerted": True, "since_epoch": int(now),
                 "log_age_sec": None if age == float("inf") else int(age)}
    elif not stale and alerted:
        action = "recovered"
        if notify_fn and not dry_run:
            notify_fn("Orbit watchdog", "Orbit logging again.")
        stamp = {"alerted": False, "recovered_epoch": int(now)}
    if action != "none" and not dry_run:
        try:
            os.makedirs(os.path.dirname(stamp_path) or ".", exist_ok=True)
            tmp = stamp_path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(stamp, fh)
            os.replace(tmp, stamp_path)
        except OSError:
            pass
    return {"ok": not stale, "log_exists": log_exists,
            "log_age_sec": None if age == float("inf") else int(age),
            "threshold_sec": threshold_sec, "stale": stale,
            "action": action, "dry_run": dry_run}


def rotate_log(log_path: str = LOG_FILE,
               max_bytes: int = LOG_ROTATE_MAX_BYTES,
               keep: int = LOG_ROTATE_KEEP) -> Dict[str, Any]:
    try:
        size = os.path.getsize(log_path)
    except OSError:
        return {"rotated": False, "reason": "no_log"}
    if size <= max_bytes:
        return {"rotated": False, "reason": "under_limit", "size_bytes": size}
    for i in range(keep, 0, -1):
        src = "{}.{}.gz".format(log_path, i)
        dst = "{}.{}.gz".format(log_path, i + 1)
        if i == keep and os.path.exists(src):
            os.remove(src)
        elif os.path.exists(src):
            os.replace(src, dst)
    import gzip  # lazy: only when a log actually rotates
    with open(log_path, "rb") as fh_in, gzip.open(
            log_path + ".1.gz", "wb") as fh_out:
        shutil.copyfileobj(fh_in, fh_out)
    with open(log_path, "w", encoding="utf-8"):
        pass
    return {"rotated": True, "size_bytes": size, "keep": keep}


def watchdog_plist(label: str = "com.user.sys-optimizer.watchdog",
                   program: str = None, interval_sec: int = 300) -> str:
    program = program or os.path.join(HOME, ".local", "bin", "orbit")
    return """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>{label}</string>
  <key>ProgramArguments</key>
  <array><string>{program}</string><string>--watchdog</string></array>
  <key>StartInterval</key><integer>{interval}</integer>
  <key>ProcessType</key><string>Background</string>
  <key>LowPriorityIO</key><true/>
  <key>Nice</key><integer>15</integer>
  <key>LimitLoadToSessionType</key><array><string>Aqua</string></array>
</dict>
</plist>
""".format(label=label, program=program, interval=int(interval_sec))


# ------------------------------------------------------------ perf audit
def dns_recommendation(current_ms, candidates: Dict[str, float]) -> Dict[str, Any]:
    """Recommend only; never auto-switch. Needs >20% measured gain."""
    valid = {k: float(v) for k, v in (candidates or {}).items()
             if v is not None and float(v) > 0}
    if not valid or not current_ms or float(current_ms) <= 0:
        return {"recommend_switch": False, "reason": "insufficient_data",
                "current_ms": current_ms, "candidates": valid}
    best_ip, best_ms = min(valid.items(), key=lambda kv: kv[1])
    gain_pct = (float(current_ms) - best_ms) / float(current_ms) * 100.0
    return {"recommend_switch": gain_pct > DNS_SWITCH_MIN_GAIN_PCT,
            "best_candidate": best_ip, "best_ms": round(best_ms, 2),
            "current_ms": round(float(current_ms), 2),
            "gain_pct": round(gain_pct, 1),
            "reason": ("measured >20% faster; apply manually with revert "
                       "snapshot" if gain_pct > DNS_SWITCH_MIN_GAIN_PCT
                       else "gain below 20% threshold; keep current DNS"),
            "auto_switch": False}


def _dns_query_packet(name: str = "example.com") -> bytes:
    import struct  # lazy: perf-audit only, not the 5-min cycle
    tid = 0x4F52
    header = struct.pack(">HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(p)]) + p.encode()
                     for p in name.split(".")) + b"\x00"
    return header + qname + struct.pack(">HH", 1, 1)


def measure_dns_ms(server_ip: str, samples: int = 3,
                   timeout: float = 2.0) -> Optional[float]:
    import socket  # lazy: perf-audit only, not the 5-min cycle
    times = []
    pkt = _dns_query_packet()
    for _ in range(max(1, samples)):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        try:
            t0 = time.monotonic()
            sock.sendto(pkt, (server_ip, 53))
            sock.recvfrom(2048)
            times.append((time.monotonic() - t0) * 1000.0)
        except OSError:
            pass
        finally:
            sock.close()
    if not times:
        return None
    times.sort()
    return round(times[len(times) // 2], 2)


def parse_pmset(text: str) -> Dict[str, str]:
    out = {}
    for line in (text or "").splitlines():
        m = re.match(r"\s*([A-Za-z0-9_]+)\s+(\S+)\s*$", line)
        if m:
            out[m.group(1)] = m.group(2)
    return out


def audit_pmset(settings: Dict[str, str], profile: str = "balanced"
                ) -> List[Dict[str, str]]:
    findings = []
    def add(key, want, why, gain):
        got = settings.get(key)
        if got is not None and str(got) != str(want):
            findings.append({"setting": key, "current": str(got),
                             "suggested": str(want), "why": why,
                             "expected_gain": gain, "apply": "manual_only"})
    if profile == "eco":
        add("lowpowermode", "1", "eco profile on battery",
            "lower idle drain; measure %/hour vs twin baseline")
        add("powernap", "0", "wakes during sleep cost battery",
            "fewer sleep wakes; measure wakeups/hour")
    elif profile == "performance":
        add("lowpowermode", "0", "performance profile should not throttle",
            "full CPU headroom during heavy work")
    add("womp", "0", "wake-on-network rarely needed on a laptop",
        "fewer network wakes; measure wakeups/hour")
    return findings


def free_space_finding(avail_bytes: int, total_bytes: int) -> Dict[str, Any]:
    pct = (avail_bytes / total_bytes * 100.0) if total_bytes else 0.0
    return {"free_pct": round(pct, 1), "floor_pct": FREE_SPACE_FLOOR_PCT,
            "below_floor": pct < FREE_SPACE_FLOOR_PCT,
            "expected_gain": "APFS/swap headroom; SSD wear-leveling room"
            if pct < FREE_SPACE_FLOOR_PCT else "healthy headroom"}


def audit_login_items(items: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    findings = []
    for it in items or []:
        name = str(it.get("name") or "")
        if name.startswith("com.apple."):
            continue
        findings.append({
            "name": name, "path": it.get("path"),
            "flag": "review",
            "why": "non-Apple login/launch item runs at every login",
            "expected_gain": "lower idle RAM/CPU baseline if disabled; "
                             "measure login-to-idle + idle baseline",
            "apply": "approval_per_item_with_undo"})
    return findings


def _run(argv, timeout=6.0):
    try:
        res = subprocess.run(argv, capture_output=True, text=True,
                             timeout=timeout)
        return res.returncode, res.stdout or ""
    except Exception:
        return 1, ""


def collect_perf_audit(profile: str = "balanced", runner=None,
                       dns_measure_fn: Optional[Callable] = None,
                       home: str = HOME, processes=None,
                       disk_usage_fn: Optional[Callable] = None
                       ) -> Dict[str, Any]:
    """Report-only audit. Every finding carries its measurement method."""
    run = runner or _run
    dns_measure_fn = dns_measure_fn or measure_dns_ms
    findings: List[Dict[str, Any]] = []

    # Login / launch items (KnockKnock technique, listing only)
    items = []
    la_dir = os.path.join(home, "Library", "LaunchAgents")
    try:
        for fn in sorted(os.listdir(la_dir)):
            if fn.endswith(".plist"):
                items.append({"name": fn[:-6],
                              "path": os.path.join(la_dir, fn)})
    except OSError:
        pass
    login_findings = audit_login_items(items)
    if login_findings:
        findings.append({"area": "login_items", "items": login_findings,
                         "count": len(login_findings)})

    # DNS measured comparison (recommend only)
    _, dns_out = run(["scutil", "--dns"])
    m = re.search(r"nameserver\[0\]\s*:\s*([0-9.]+)", dns_out or "")
    current_ip = m.group(1) if m else None
    candidates = {}
    for ip in ("1.1.1.1", "8.8.8.8", "9.9.9.9"):
        ms = dns_measure_fn(ip)
        if ms is not None:
            candidates[ip] = ms
    current_ms = dns_measure_fn(current_ip) if current_ip else None
    dns_rec = dns_recommendation(current_ms, candidates)
    dns_rec["current_server"] = current_ip
    findings.append({"area": "dns", **dns_rec})

    # pmset vs governor profile
    _, pm_out = run(["pmset", "-g"])
    pm_findings = audit_pmset(parse_pmset(pm_out), profile=profile)
    findings.append({"area": "power_pmset", "profile": profile,
                     "findings": pm_findings})

    # Disk free-space floor + APFS snapshots (report only)
    usage = (disk_usage_fn or shutil.disk_usage)(home)
    disk_f = free_space_finding(usage.free, usage.total)
    _, snap_out = run(["tmutil", "listlocalsnapshots", "/"])
    snaps = [ln.strip() for ln in (snap_out or "").splitlines()
             if "com.apple.TimeMachine" in ln]
    findings.append({"area": "disk", **disk_f,
                     "local_snapshots": len(snaps),
                     "snapshot_note": "thin only with approval, keep newest"})

    # Heavy background processes (reuse resources ranking if supplied)
    heavy = []
    if processes:
        for row in (processes.get("top_cpu") or [])[:5]:
            if float(row.get("cpu_pct") or 0) >= 50:
                heavy.append({"name": row.get("name"),
                              "cpu_pct": row.get("cpu_pct"),
                              "phys_footprint_mb":
                                  row.get("phys_footprint_mb")})
    findings.append({"area": "heavy_background", "items": heavy,
                     "expected_gain": "foreground CPU/battery headroom; "
                                      "never auto-kill"})

    return {"ok": True, "report_only": True, "profile": profile,
            "findings": findings,
            "honesty": "Measured recommendations only; no auto-apply, "
                       "no placebo tweaks."}


# ------------------------------------------------------------- auto-clean
# Tier A: regenerable caches only, aged, allowlisted, Trash+undo, budgeted.
# Tier B: large/ambiguous -> approval queue / report only, never auto-delete.
# Tier C: never touch (user data, source, protected logs, git-dirty, recent).
TIER_A_CATEGORIES = {"xcode_derived_data", "homebrew_cache", "yarn_cache",
                     "npm_cache", "uv_cache", "pip_cache",
                     "node_modules", "old_logs_tmp"}
TIER_B_CATEGORIES = {"docker_images", "colima_images", "apfs_snapshots",
                     "duplicate_files", "trash_over_30d"}
PROTECTED_MARKERS = ("/Photos Library", "/Pictures/", "/Documents/",
                     "Antigravity", "Cursor", "/.git/", "/System/",
                     "/Library/LaunchAgents/")
AUTO_CLEAN_INTERVAL_SEC = 6 * 3600
AUTO_CLEAN_WEEKLY_SEC = 7 * 86400
AUTO_CLEAN_BUDGET_BYTES = 2 * 1024 ** 3
AUTO_CLEAN_WEEKLY_BUDGET_BYTES = 10 * 1024 ** 3
PERF_PLUS_STATE = os.path.join(SHARE_DIR, "sys-optimizer",
                               "perf_plus_state.json")


def classify_tier(path: str, category: str, age_days: float,
                  git_dirty: bool = False,
                  min_age_days: float = DEV_CACHE_MIN_AGE_DAYS) -> str:
    p = str(path or "")
    if git_dirty or age_days < min_age_days:
        return "C"
    # Protected markers, except node_modules inside a project under Documents
    # (source itself stays Tier C; only the regenerable dep dir is Tier A).
    if category != "node_modules" and any(m in p for m in PROTECTED_MARKERS):
        return "C"
    if category in TIER_B_CATEGORIES:
        return "B"
    if category in TIER_A_CATEGORIES:
        return "A"
    return "B"


def auto_clean_due(state: Dict[str, Any], now: float,
                   disk_free_pct: Optional[float] = None) -> Dict[str, Any]:
    """6h Tier-A cycle; weekly deeper budget; disk pressure escalates the
    report, never deletion aggression."""
    last = float(state.get("last_auto_clean_epoch") or 0)
    last_weekly = float(state.get("last_weekly_epoch") or 0)
    pressure = (disk_free_pct is not None
                and disk_free_pct < FREE_SPACE_FLOOR_PCT)
    if now - last_weekly >= AUTO_CLEAN_WEEKLY_SEC and last_weekly:
        return {"due": True, "kind": "weekly",
                "budget_bytes": AUTO_CLEAN_WEEKLY_BUDGET_BYTES,
                "disk_pressure_report": pressure}
    if now - last >= AUTO_CLEAN_INTERVAL_SEC:
        return {"due": True, "kind": "tier_a_6h",
                "budget_bytes": AUTO_CLEAN_BUDGET_BYTES,
                "disk_pressure_report": pressure}
    return {"due": False, "kind": None, "budget_bytes": 0,
            "disk_pressure_report": pressure,
            "next_due_epoch": int(last + AUTO_CLEAN_INTERVAL_SEC)}


def auto_clean_cycle(now: Optional[float] = None, cfg: Optional[Dict] = None,
                     state_path: str = PERF_PLUS_STATE,
                     scan_fn: Optional[Callable] = None,
                     apply_fn: Optional[Callable] = None,
                     disk_free_pct: Optional[float] = None,
                     dry_run: bool = False,
                     force_due: bool = False) -> Dict[str, Any]:
    """One gated Tier-A cycle. Config: PERF_PLUS_AUTO_CLEAN=0 disables,
    =report forces report-only; default enabled (Trash+undo, reversible).
    force_due (storage-prediction urgency) bypasses only the 6h due
    check: config/report/blocked gates, Tier-A classification, budget
    and Trash+undo all still apply, and the 6h clock restarts."""
    now = time.time() if now is None else now
    cfg = cfg or {}
    consent = _cp.Gate(cfg)
    policy = consent.admission("tier_a")
    if policy["mode"] == "off":
        return {"ran":False,"reason":"disabled_by_config","cleanup_policy":policy,"actions":[]}
    state = {}
    try:
        with open(state_path, encoding="utf-8") as fh:
            state = json.load(fh)
    except (OSError, ValueError):
        state = {}
    due = auto_clean_due(state, now, disk_free_pct=disk_free_pct)
    if force_due and not due["due"]:
        due = dict(due, due=True, kind="storage_prediction",
                   budget_bytes=AUTO_CLEAN_BUDGET_BYTES)
    if not due["due"] and not dry_run:
        return {"ran": False, "reason": "not_due", "due": due,
                "actions": []}
    scan_fn = scan_fn or scan_dev_caches
    manifest = scan_fn(now=now, max_total_bytes=due["budget_bytes"] or
                       AUTO_CLEAN_BUDGET_BYTES)
    tier_a = [it for it in manifest.get("items") or []
              if classify_tier(it.get("path", ""), it.get("category", ""),
                               float(it.get("age_days") or 0)) == "A"]
    manifest = dict(manifest, items=tier_a, item_count=len(tier_a),
                    total_bytes=sum(int(i.get("size_bytes") or 0)
                                    for i in tier_a))
    blocked = _destructive_blocked(cfg)
    latest = consent.admission("tier_a")
    if latest["mode"] == "off":
        return {"ran":False,"reason":"disabled_by_config","cleanup_policy":latest,"actions":[]}
    report_only = dry_run or policy["mode"] == "report" or latest["mode"] == "report" or bool(blocked)
    result = {"ran": True, "kind": due["kind"] or "dry_run", "cleanup_policy":latest,
              "destructive_blocked": blocked,
              "report_only": report_only,
              "disk_pressure_report": due["disk_pressure_report"],
              "manifest": manifest, "actions": []}
    if tier_a and not report_only:
        with _cp.automatic(consent,"tier_a"):
            if apply_fn is None:
                applied = apply_dev_cache_manifest(
                    manifest, confirm=True, now=now, cfg=cfg,
                    max_total_bytes=due["budget_bytes"] or AUTO_CLEAN_BUDGET_BYTES)
            else:
                applied = apply_fn(manifest, confirm=True, now=now)
        # This path only stages cache entries on the same volume. Derive
        # evidence from verified per-item moves, never an old adapter's
        # "freed" field or the estimated size in the proposed manifest.
        staged = sum(row["size_bytes"] for row in (applied.get("moved") or [])
                     if isinstance(row, dict) and row.get("state") == "verified"
                     and (row.get("postcheck") or {}).get("ok") is True
                     and type(row.get("size_bytes")) is int and row["size_bytes"] > 0)
        result["applied"] = dict(applied, staged_bytes=staged, freed_bytes=0)
        if staged > 0:
            result["actions"].append("auto_clean_staged:{}bytes".format(staged))
    elif tier_a:
        result["actions"].append(
            "auto_clean_report:{}MB".format(
                manifest["total_bytes"] // (1024 ** 2)))
    after = consent.admission("tier_a")
    if after["mode"] != latest["mode"]:
        result["cleanup_policy_at_start"] = policy
        result["cleanup_policy"] = after
        result["policy_changed_during_work"] = True
        if after["mode"] != "apply":
            # Don't consume cadence after a late stop. Any already-confirmed
            # staging remains in its own receipt, never re-labelled reclaimed.
            return result
    if not dry_run:
        state["last_auto_clean_epoch"] = int(now)
        if due["kind"] == "weekly":
            state["last_weekly_epoch"] = int(now)
        elif not state.get("last_weekly_epoch"):
            state["last_weekly_epoch"] = int(now)
        try:
            os.makedirs(os.path.dirname(state_path) or ".", exist_ok=True)
            tmp = state_path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(state, fh)
            os.replace(tmp, state_path)
        except OSError:
            pass
    return result


# --------------------------------------------------------------- autonomy
GOVERNOR_COOLDOWN_SEC = 1800
GOVERNOR_CONFIRM_TICKS = 2
MANUAL_PROFILE_RESPECT_SEC = 86400
WEEKLY_SUMMARY_SEC = 7 * 86400


def governor_auto_decision(active: str, recommended: str, state: Dict,
                           now: float, mode: str = "auto",
                           active_updated_epoch: float = 0,
                           cfg: Optional[Dict] = None) -> Dict[str, Any]:
    """Hysteresis: same recommendation 2 ticks + 30-min cooldown.
    Eco/maintenance (battery/thermal/disk safety) switch immediately.
    A manual profile choice is respected for 24h, then auto resumes."""
    cfg = cfg or {}
    if str(cfg.get("PERF_PLUS_GOVERNOR_AUTO", "1")).lower() in (
            "0", "off", "false"):
        return {"switch": False, "reason": "disabled_by_config",
                "state": state}
    state = dict(state or {})
    if not recommended or recommended == active:
        state.pop("gov_candidate", None)
        state["gov_candidate_count"] = 0
        return {"switch": False, "reason": "already_active", "state": state}
    if mode == "manual" and active_updated_epoch and (
            now - active_updated_epoch < MANUAL_PROFILE_RESPECT_SEC):
        return {"switch": False, "reason": "manual_profile_respected_24h",
                "state": state}
    last_switch = float(state.get("gov_last_switch_epoch") or 0)
    emergency = recommended in ("eco", "maintenance")
    if not emergency and now - last_switch < GOVERNOR_COOLDOWN_SEC:
        return {"switch": False, "reason": "cooldown", "state": state}
    if state.get("gov_candidate") == recommended:
        state["gov_candidate_count"] = int(
            state.get("gov_candidate_count") or 0) + 1
    else:
        state["gov_candidate"] = recommended
        state["gov_candidate_count"] = 1
    if emergency or state["gov_candidate_count"] >= GOVERNOR_CONFIRM_TICKS:
        applied_state = dict(state)
        applied_state["gov_last_switch_epoch"] = int(now)
        applied_state.pop("gov_candidate", None)
        applied_state["gov_candidate_count"] = 0
        return {"switch": True, "from": active, "to": recommended,
                "reason": "emergency" if emergency else "confirmed_2_ticks",
                "state": state, "state_if_applied": applied_state}
    return {"switch": False, "reason": "awaiting_confirmation",
            "state": state}


def _load_state(path):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def _save_state(path, state):
    try:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(state, fh)
        os.replace(tmp, path)
    except OSError:
        pass


WEEKLY_SAMPLE_INTERVAL = 300  # normal LaunchAgent cadence, not an uptime guarantee
WEEKLY_MAX_INPUT_LINES = 2200  # keep the existing bounded reader and retention


def _weekly_observed_cycles(log_lines: Sequence[str], now: float) -> Tuple[List[str], Dict[str, Any]]:
    end = int(now)
    start = end - WEEKLY_SUMMARY_SEC
    expected = WEEKLY_SUMMARY_SEC // WEEKLY_SAMPLE_INTERVAL
    by_time: Dict[int, str] = {}
    conflicts = set()
    duplicate = undated = outside = 0
    # Only local, dated cycle lines with an actual actions field qualify.
    # Legacy rows lack release identity, so they can never prove optimization
    # or distinguish measurements of historical builds from this candidate.
    source = log_lines or []
    date_fmt = "%Y-%m-%d %H:%M:%S"
    header = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) \| free=[^|]*\|")
    for line in source[-WEEKLY_MAX_INPUT_LINES:]:
        m = header.match(line) if isinstance(line, str) else None
        if not m or not re.search(r"\|\s*actions=[^|]+", line):
            undated += 1
            continue
        stamp = m[1]
        try:
            epoch = int(time.mktime(time.strptime(stamp, date_fmt)))
            if time.strftime(date_fmt, time.localtime(epoch)) != stamp:
                raise ValueError("invalid local time")
        except (ValueError, OverflowError, OSError):
            undated += 1
            continue
        if not start < epoch <= end:
            outside += 1
            continue
        if epoch in by_time:
            if by_time[epoch] == line:
                duplicate += 1
            else:
                # Different evidence with the same local second (including a
                # DST clock fold) cannot safely be counted as separate cycles.
                conflicts.add(epoch)
        else:
            by_time[epoch] = line
    epochs = sorted(t for t in by_time if t not in conflicts)
    observed = len({(end - t) // WEEKLY_SAMPLE_INTERVAL for t in epochs})
    coverage = {
        "status": "complete" if observed == expected else "partial" if observed else "unavailable",
        "source": "bounded_local_legacy_cycle_log", "release_attributed": False, "proves_optimization": False,
        "window_start_exclusive_epoch": start, "window_end_inclusive_epoch": end,
        "interval_seconds": WEEKLY_SAMPLE_INTERVAL, "observed_intervals": observed,
        "expected_intervals": expected, "observed_cycles": len(epochs),
        "first_observed_epoch": epochs[0] if epochs else None, "last_observed_epoch": epochs[-1] if epochs else None,
        "observed_span_seconds": epochs[-1] - epochs[0] if epochs else None,
        "duplicate_lines": duplicate, "conflicting_seconds": len(conflicts),
        "undated_or_noncycle_lines": undated, "outside_window_lines": outside,
        "older_input_lines_not_examined": max(0, len(source) - WEEKLY_MAX_INPUT_LINES),
    }
    return [by_time[t] for t in epochs], coverage


def build_weekly_summary(log_lines: Sequence[str], pending_approvals: Optional[int] = None,
                         now: Optional[float] = None) -> Dict[str, Any]:
    approvals = pending_approvals if type(pending_approvals) is int and pending_approvals >= 0 else None
    log_lines, coverage = _weekly_observed_cycles(log_lines, time.time() if now is None else now)
    # A live volume's free-space delta alone cannot establish causation.
    # The old auto_clean/dup_clean values mixed estimates with Trash moves.
    duplicate_counts = {k: {m: 0 for m in ("planned_files", "planned_bytes", "staged_files", "staged_bytes")}
                        for k in ("exact", "image")}
    cache_staged = cleanup_bytes = observed_delta = delta_samples = legacy_events = 0
    ram_alerts = 0
    ram_requests, ram_exits = [], []
    sec_alerts = 0
    sec_quarantines = []
    sec_by_cat: Dict[str, int] = {}
    crosscheck_skips = 0
    dup_restored = 0
    culprits: Dict[str, int] = {}
    frees, batts = [], []
    auto_actions = 0
    for ln in log_lines or []:
        # Restrict accounting to the actions field, not a filename or note.
        field = re.search(r"(?:^|\|)\s*actions=([^|]*)", ln)
        for token in (field.group(1).strip().split(",") if field else ()):
            token = token.strip()
            if re.fullmatch(r"(?:auto_clean|dup_clean|dup_img_clean):.+", token):
                legacy_events += 1
                continue
            m = re.fullmatch(r"ram_guard_quit(?:_requested)?:([^:]+):([0-9]+)MB", token)
            if m:
                ram_requests.append({"name":m[1], "pre_request_footprint_mb":int(m[2])})
            m = re.fullmatch(r"ram_guard_exit_observed:([^:]+)", token)
            if m:
                ram_exits.append({"name":m[1], "evidence":"matching_app_not_seen_and_recorded_pids_gone"})
            m = re.fullmatch(r"dup_(plan|staged):(exact|image):([0-9]+)files:([0-9]+)bytes", token)
            if m:
                status = "planned" if m[1] == "plan" else "staged"
                duplicate_counts[m[2]][status + "_files"] += int(m[3])
                duplicate_counts[m[2]][status + "_bytes"] += int(m[4])
            m = re.fullmatch(r"auto_clean_staged:([0-9]+)bytes", token)
            if m:
                cache_staged += int(m[1])
                auto_actions += 1
            m = re.fullmatch(r"hk_removed:([0-9]+)bytes", token)
            if m:
                cleanup_bytes += int(m[1])
            m = re.fullmatch(r"hk_volume_delta:(-?[0-9]+)bytes", token)
            if m:
                observed_delta += int(m[1])
                delta_samples += 1
        if "ram_guard_alert:" in ln:
            ram_alerts += 1
        m = re.search(r"sec_alert:([^:]+):", ln)
        if m:
            sec_alerts += 1
            sec_by_cat[m.group(1)] = sec_by_cat.get(m.group(1), 0) + 1
        m = re.search(r"sec_quarantine:([^:]+):([^,\s]+)", ln)
        if m:
            sec_quarantines.append({"name": m.group(1),
                                    "reason": m.group(2)})
        m = re.search(r"crosscheck_skip:([0-9]+)", ln)
        if m:
            crosscheck_skips += int(m.group(1))
        m = re.search(r"dup_restore:([0-9]+)files", ln)
        if m:
            dup_restored += int(m.group(1))
        m = re.search(r"culprit=([^:]+):", ln)
        if m:
            culprits[m.group(1)] = culprits.get(m.group(1), 0) + 1
        m = re.search(r"free=([0-9]+)%", ln)
        if m:
            frees.append(int(m.group(1)))
        m = re.search(r"batt=([0-9]+)%", ln)
        if m:
            batts.append(int(m.group(1)))
    top = sorted(culprits.items(), key=lambda kv: kv[1], reverse=True)[:3]
    return {
        "log_entries": len(log_lines), "coverage": coverage,
        # Kept for older readers; the legacy log cannot prove attributed
        # physical capacity gained (logical removals and reversible moves differ).
        "space_freed_mb": None,
        "storage": {"cache_staged_bytes": cache_staged, "recorded_cleanup_bytes": cleanup_bytes,
                    "observed_volume_delta_bytes": observed_delta if delta_samples else None,
                    "volume_delta_samples": delta_samples, "legacy_unverified_events": legacy_events},
        "auto_clean_runs": auto_actions,
        "top_culprits": [{"name": k, "times": v} for k, v in top],
        "free_ram_pct": {"first": frees[0] if frees else None,
                         "last": frees[-1] if frees else None,
                         "min": min(frees) if frees else None},
        "battery_pct": {"first": batts[0] if batts else None,
                        "last": batts[-1] if batts else None},
        "ram_guard": {"alerts": ram_alerts, "quit_requests":ram_requests, "apps_quit":None,
                      "apps_observed_exited":ram_exits, "observed_original_process_exits":ram_exits, "quit_mb_total":None, "memory_gain_attributed_mb":None},
        "duplicates": {**{kind + "_" + field: value for kind, counts in duplicate_counts.items()
                           for field, value in counts.items()},
                       "exact_files": duplicate_counts["exact"]["staged_files"],
                       "image_files": duplicate_counts["image"]["staged_files"],
                       "exact_freed_mb": None, "image_freed_mb": None},
        "security": {"alerts": sec_alerts,
                     "alerts_by_category": sec_by_cat,
                     "quarantined": sec_quarantines,
                     "quarantine_count": len(sec_quarantines)},
        "crosscheck": {"skips": crosscheck_skips,
                       "dup_restored_files": dup_restored},
        "pending_approvals": approvals,
        "approval_count_status": "observed" if approvals is not None else "unavailable",
        "approval_count_scope": "current_pending_database_records_all_risk_classes",
        # This reporting path has no measurement of manual work or OS permission prompts.
        "manual_work_for_user": "unknown",
    }


def weekly_summary_due(now: float,
                       state_path: str = PERF_PLUS_STATE) -> bool:
    """True when the weekly summary is due. Lets the 5-min loop skip
    reading up to 2200 log lines on the ~2015 cycles/week it is not."""
    last = float(_load_state(state_path).get(
        "last_weekly_summary_epoch") or 0)
    return not last or now - last >= WEEKLY_SUMMARY_SEC


def weekly_summary_cycle(now: float, log_lines: Sequence[str],
                         state_path: str = PERF_PLUS_STATE,
                         summary_dir: Optional[str] = None,
                         notify_fn: Optional[Callable] = None,
                         pending_approvals: Optional[int] = None) -> Dict[str, Any]:
    state = _load_state(state_path)
    last = float(state.get("last_weekly_summary_epoch") or 0)
    if last and now - last < WEEKLY_SUMMARY_SEC:
        return {"ran": False, "reason": "not_due", "actions": []}
    summary = build_weekly_summary(log_lines, pending_approvals, now=now)
    summary_dir = summary_dir or os.path.join(
        SHARE_DIR, "sys-optimizer", "weekly-summaries")
    path = None
    try:
        os.makedirs(summary_dir, exist_ok=True)
        path = os.path.join(summary_dir, "weekly-{}.json".format(
            time.strftime("%Y%m%d", time.localtime(now))))
        from sys_optimizer.core import atomic_write_text
        atomic_write_text(path, json.dumps(summary, indent=2), mode=0o600)
    except OSError:
        path = None
    if path is None:
        return {"ran": True, "saved": False, "reason": "summary_write_failed", "summary": summary,
                "path": None, "actions": ["weekly_summary_write_failed"]}
    if notify_fn:
        cov = summary["coverage"]
        titles = {"complete": "Orbit: seven-day activity log", "partial": "Orbit: partial seven-day report",
                  "unavailable": "Orbit: seven-day log unavailable"}
        count = summary["storage"]["recorded_cleanup_bytes"]
        storage_note = ("Recorded cleanup: {} bytes removed or truncated.".format(count) if count
                        else "No confirmed file-removal total in these rows.")
        approvals = summary["pending_approvals"]
        approval_note = ("Database approval queue: {} pending.".format(approvals) if approvals is not None
                         else "Database approval queue: count unavailable.")
        notify_fn(titles[cov["status"]], "{}/{} five-minute intervals; {} {}".format(
            cov["observed_intervals"], cov["expected_intervals"], storage_note, approval_note))
    state["last_weekly_summary_epoch"] = int(now)
    _save_state(state_path, state)
    return {"ran": True, "saved": True, "summary": summary, "path": path,
            "actions": ["weekly_summary"]}


# ------------------------------------------------------------ RAM guard
# Aggressive RAM guard (2026-12-18, Aryan approved): sensitive alert with
# culprit name + graceful quit of idle allowlisted apps. Strictly additive:
# existing pressure alert / idle warning thresholds are untouched. Never
# force-kill, never frontmost/protected/system, never when RAM is healthy.
RAM_GUARD_FREE_PCT_TRIGGER = 30
RAM_GUARD_QUIT_FREE_PCT = 35
RAM_GUARD_SWAP_GROWTH_BYTES = 128 * 1024 * 1024
RAM_GUARD_ALERT_COOLDOWN_SEC = 600
RAM_GUARD_QUIT_COOLDOWN_SEC = 1800
RAM_GUARD_IDLE_SEC = 900
RAM_GUARD_MIN_MB = 500.0
RAM_GUARD_MAX_CPU_PCT = 5.0
RAM_GUARD_ALLOWLIST_FILE = os.path.join(
    SHARE_DIR, "sys-optimizer", "ram_guard_allowlist.json")
RAM_GUARD_STATE_FILE = os.path.join(
    SHARE_DIR, "sys-optimizer", "ram_guard_state.json")
IDLE_APP_STATE_FILE_PP = os.path.join(
    SHARE_DIR, "sys-optimizer", "idle_apps.json")
RAM_GUARD_DEFAULT_ALLOWLIST = [
    "Xcode", "Terminal", "Safari", "Siri", "Music", "TV", "Podcasts",
    "Stremio", "Google Chrome", "Spotify", "GameOverlayUI",
]
# Per-app minimum footprint: Siri is small (~131MB) so 500MB gate would
# never trigger; 100MB for Siri only, others stay 500MB.
RAM_GUARD_MIN_MB_BY_APP = {"siri": 100.0}
# Notify-only, NEVER auto-quit (Aryan 2026-12-18): Codex, ChatGPT.
RAM_GUARD_NOTIFY_ONLY = {"codex", "chatgpt"}
# Never auto-quit even if mistakenly allowlisted: AI agents/IDEs,
# Apple system processes, databases/VMs, and Orbit itself. (Allowlisted
# Apple *user* apps -- Safari/Xcode/Terminal/Music/... -- stay eligible;
# Siri keeps its explicit user exception in _is_protected.)
RAM_GUARD_PROTECTED = {
    "finder", "cursor", "antigravity", "codex", "chatgpt",
    "system settings", "activity monitor", "muse", "postgres",
    "postgres.app", "windowserver", "loginwindow", "loginwindow.app",
    "dock", "kernel_task", "launchd", "chronod",
    "control centre", "control center", "coreaudiod",
    "xprotectservice", "distnoted", "cfprefsd", "assistantd",
    "notification centre", "notification center",
    "sys-auto-optimize", "orbit", "orbit-ui", "colima", "limactl",
    "docker",
    # AI agents / AI IDEs (notify-only, same rule as Codex/ChatGPT)
    "claude", "claude code", "gemini", "grok", "grok build",
    "copilot", "github copilot", "windsurf", "aider",
    # Apple system daemons/services
    "systemuiserver", "spotlight", "mds", "mdworker", "mds_stores",
    "trustd", "securityd", "syspolicyd", "opendirectoryd", "configd",
    "powerd", "airportd", "bluetoothd", "sharingd", "mDNSResponder".lower(),
    "syslogd", "usbd", "nsurlsessiond", "apsd", "cloudd",
}
# Name/bundle tokens that mark an AI-agent app even under a variant
# display name (e.g. "ChatGPT Atlas", com.anthropic.claudefordesktop).
RAM_GUARD_AGENT_TOKENS = (
    "codex", "chatgpt", "antigravity", "cursor", "claude", "gemini",
    "grok", "copilot", "windsurf", "openai", "anthropic", "muse",
)
RAM_GUARD_PROTECT_NOTIFY_COOLDOWN_SEC = 1800
RAM_GUARD_NETWORK_ACTIVE_BPS = 32 * 1024
RAM_GUARD_NETWORK_ACTIVE_DELTA_BYTES = 256 * 1024
RAM_GUARD_PARTIAL_DOWNLOAD_RECENT_SEC = 900


def ram_guard_mode(cfg: Optional[Dict] = None) -> str:
    """'off' | 'notify' | 'full'. Config PERF_PLUS_RAM_GUARD, env fallback."""
    cfg = cfg or {}
    raw = cfg.get("PERF_PLUS_RAM_GUARD")
    if raw is None:
        raw = os.environ.get("PERF_PLUS_RAM_GUARD", "1")
    v = str(raw).strip().lower()
    if v in ("0", "off", "false", "no"):
        return "off"
    if v in ("notify", "notify-only", "notify_only", "report"):
        return "notify"
    return "full"


def should_ram_guard_alert(pressure: Any, free_pct: Any,
                           swap_delta_bytes: Any = 0) -> bool:
    free, level = _valid_ram_metrics(free_pct, pressure)
    swap = _finite_ram_number(swap_delta_bytes)
    return bool((level is not None and level >= PRESSURE_TRIGGER) or
                (free is not None and free < RAM_GUARD_FREE_PCT_TRIGGER) or
                (swap is not None and swap >= RAM_GUARD_SWAP_GROWTH_BYTES))


def _norm_app(name: Any) -> str:
    s = str(name or "").strip()
    if s.lower().endswith(".app"):
        s = s[:-4]
    return s.strip().lower()


def _ram_allowlist_record(path, *, create_default):
    """A missing preference is not the same as unreadable user consent. Never replace existing bytes."""
    def unambiguous(pairs):
        obj = {}
        for key,value in pairs:
            if key in obj:
                raise ValueError("ambiguous preference")
            obj[key] = value
        return obj
    def read_existing():
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        fd = os.open(path,flags)
        with os.fdopen(fd,"r",encoding="utf-8") as fh:
            info = os.fstat(fh.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > 128*1024:
                return [], "unavailable"
            data = json.load(fh,object_pairs_hook=unambiguous)
        values = data.get("allowlist") if isinstance(data,dict) else data
        # A mixed or unexpected shape cannot authorize even its plausible-looking entries.
        if not isinstance(values,list) or len(values)>512 or any(type(v) is not str or not v.strip() or
                len(v)>128 or not v.isprintable() for v in values):
            return [], "unavailable"
        return [v.strip() for v in values], ("configured" if values else "explicit_empty")
    try:
        return read_existing()
    except FileNotFoundError:
        pass
    except (OSError, ValueError, TypeError, RecursionError):
        return [], "unavailable"
    if not create_default:
        return list(RAM_GUARD_DEFAULT_ALLOWLIST), "not_initialized"
    try:
        os.makedirs(os.path.dirname(path) or ".",exist_ok=True)
        # A competing writer owns its preference. Never replace or truncate it.
        with os.fdopen(os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600),"w",encoding="utf-8") as fh:
            json.dump({"allowlist":RAM_GUARD_DEFAULT_ALLOWLIST,
                       "note":"Only qualifying idle apps can receive a graceful quit request under memory pressure. Protected apps are never closed; an empty list disables requests."},fh,indent=2)
            fh.flush(); os.fsync(fh.fileno())
    except FileExistsError:
        pass
    except (OSError,ValueError):
        return [], "unavailable"
    try:
        return read_existing()
    except (OSError,ValueError,TypeError,RecursionError):
        return [], "unavailable"


def load_ram_guard_allowlist(path: str = RAM_GUARD_ALLOWLIST_FILE,
                             create_default: bool = True) -> List[str]:
    return _ram_allowlist_record(path,create_default=create_default)[0]


def _is_allowlisted(row: Dict[str, Any], allowlist: Sequence[str]) -> bool:
    name = _norm_app(row.get("name"))
    bundle = str(row.get("bundle_id") or "").strip().lower()
    for entry in allowlist or []:
        e = _norm_app(entry)
        if e and (e == name or (bundle and e == bundle)):
            return True
    return False


def _is_protected(row: Dict[str, Any]) -> bool:
    name = _norm_app(row.get("name"))
    if name == "siri":
        # Explicit user exception (2026-12-18): Siri app may gracefully
        # quit. assistantd and all other Apple system daemons stay
        # hard-protected below.
        return False
    category = str(row.get("category") or "").lower()
    if category in ("system", "cli_agent"):
        return True
    if name in RAM_GUARD_PROTECTED:
        return True
    bundle = str(row.get("bundle_id") or "").strip().lower()
    for token in RAM_GUARD_AGENT_TOKENS:
        if re.search(r"(?<![a-z])" + re.escape(token) + r"(?![a-z])", name):
            return True
        if bundle and token in bundle:
            return True
    return False


def _is_frontmost(row: Dict[str, Any], frontmost: str) -> bool:
    front = _norm_app(frontmost)
    name = _norm_app(row.get("name"))
    if not front or not name:
        return False
    return front == name or front in name or name in front


# ------------------------------------------- app-protection pre-quit gate
# Before ANY idle-app graceful quit, the candidate must clear every
# detectable signal below. A definite signal (unsaved work, active
# child/build/agent/download task, network activity, frontmost,
# protected app) or an *uncertain* probe (frontmost unknown, ps/lsof
# failure, app process not found) means notify instead of quit.
# Graceful quit itself is never a force-kill: an app with unsaved work
# can still prompt/refuse, which is why "unsaved not detectable" for
# non-document apps is recorded as a signal, not treated as uncertain.
_RAM_GUARD_HELPER_MARKERS = (
    "com.apple.webkit", "webkit.webcontent", "webkit.networking",
    "webkit.gpu", "safarigraphicsandmedia", "crashpad", "gpu process",
    "--type=gpu", "--type=renderer", "--type=utility",
    "--type=zygote", "sandboxbroker", ".xpc/contents/macos/",
    "sourcekit", "com.apple.dt.", "indexstore",
)
_RAM_GUARD_AGENT_CMD_RE = re.compile(
    r"(?<![a-z])(claude|codex|agy|gemini|aider|copilot|chatgpt|"
    r"antigravity|cursor|ollama|sys-auto-optimize)(?![a-z])")
_RAM_GUARD_DOWNLOAD_CMD_RE = re.compile(
    r"(?<![a-z])(curl|wget|aria2c|yt-dlp|youtube-dl|rsync|scp|sftp|"
    r"softwareupdate)(?![a-z])"
    r"|\bgit\s+(clone|fetch|pull|push)\b"
    r"|\bbrew\s+(fetch|install|upgrade)\b")
_RAM_GUARD_BUILD_CMD_RE = re.compile(
    r"(?<![a-z])(xcodebuild|clang|clang\+\+|gcc|g\+\+|make|ninja|"
    r"cmake|gradle|gradlew|cargo|rustc|javac|dotnet|msbuild|fastlane|"
    r"simctl|ibtool|actool|dsymutil|pytest|ffmpeg|mpv)(?![a-z])"
    r"|\bswift\s+(build|test|run)\b"
    r"|\bgo\s+(build|test|run)\b"
    r"|\b(npm|pnpm|yarn|bun)\s+(run|build|test|dev|start|install)\b"
    r"|\b(pip|pip3)\s+install\b|\buv\s+(run|sync)\b"
    r"|\bpod\s+install\b")
_RAM_GUARD_SHELLS = {"zsh", "bash", "fish", "sh", "-zsh", "-bash",
                     "-fish", "-sh", "login"}
# Apps whose unsaved state is not document-based/detectable via
# AppleScript; session restore + graceful-quit prompt cover them.
_RAM_GUARD_NO_DOC_PROBE = {
    "safari", "google chrome", "chrome", "spotify", "music", "tv",
    "podcasts", "stremio", "siri", "gameoverlayui", "terminal",
}
_RAM_GUARD_DOWNLOAD_CAPABLE = {
    "safari", "google chrome", "chrome", "stremio", "spotify",
    "music", "tv", "podcasts",
}
_RAM_GUARD_PARTIAL_SUFFIXES = (
    ".download", ".crdownload", ".part", ".partial", ".aria2",
    ".opdownload",
)
# Row/probe fields copied onto a candidate so the cycle-level gate
# sees the same telemetry the selection gate saw.
_RAM_GUARD_SIGNAL_FIELDS = (
    "has_unsaved_changes", "unsaved_changes", "unsaved_work",
    "dirty_documents", "document_modified", "documents_modified",
    "unsaved", "active_download", "active_downloads", "downloading",
    "download_in_progress", "partial_download_active", "build_running",
    "building", "active_build", "agent_running", "active_agent_task",
    "agent_task_running", "network_active", "active_network",
    "streaming", "playback_active", "has_active_children",
    "active_child_processes", "active_child_count", "children",
    "child_processes", "descendants", "network_bytes_per_sec",
    "net_bytes_delta", "network_bytes_delta", "established_connections",
    "established_count", "tcp_established", "protection_uncertain",
    "uncertain", "probe_errors", "signals_unknown",
)


def _classify_child_command(command: Any, cpu_pct: Any = None
                            ) -> Optional[str]:
    """Protection reason for a descendant process, or None if it is a
    known helper / idle shell that does not block a graceful quit."""
    cmd = str(command or "").strip()
    if not cmd:
        return "active_child_process"
    low = cmd.lower()
    first = low.split()[0]
    base = first.rsplit("/", 1)[-1]
    if _RAM_GUARD_AGENT_CMD_RE.search(low):
        return "agent_task"
    if _RAM_GUARD_DOWNLOAD_CMD_RE.search(low):
        return "download_task"
    if _RAM_GUARD_BUILD_CMD_RE.search(low):
        return "build_task"
    if base in ("node", "python", "python3", "ruby", "java", "php",
                "perl", "deno"):
        # Interpreters under an idle GUI app are a running task
        # (dev server, script, agent runtime), not a helper.
        return "active_child_process"
    if any(marker in low for marker in _RAM_GUARD_HELPER_MARKERS):
        return None
    if "helper" in base:
        return None
    if base in _RAM_GUARD_SHELLS:
        try:
            cpu = float(cpu_pct)
        except (TypeError, ValueError):
            cpu = 0.0
        return "active_child_process" if cpu >= 1.0 else None
    return "active_child_process"


def _signal_truthy(value: Any) -> bool:
    if isinstance(value, (list, tuple, set, dict)):
        return len(value) > 0
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return value > 0
    return bool(value)


def assess_app_quit_protection(
        row: Optional[Dict[str, Any]], frontmost: str = "",
        probe: Optional[Dict[str, Any]] = None,
        require_known_frontmost: bool = False) -> Dict[str, Any]:
    """Pure pre-quit protection assessment over row + probe signals.

    ``safe_to_quit`` is True only with no definite reason and no
    uncertainty; otherwise ``decision`` is ``"notify"``.
    """
    row = row or {}
    reasons: List[str] = []
    uncertain: List[str] = []
    signals: Dict[str, Any] = {}

    def add_reason(reason: str) -> None:
        if reason not in reasons:
            reasons.append(reason)

    def add_uncertain(item: str) -> None:
        if item not in uncertain:
            uncertain.append(item)

    if _is_protected(row):
        add_reason("protected_app")
    if frontmost and _is_frontmost(row, frontmost):
        add_reason("frontmost")
    elif require_known_frontmost and not str(frontmost or "").strip():
        add_uncertain("frontmost_unknown")
    signals["frontmost_known"] = bool(str(frontmost or "").strip())

    merged: Dict[str, Any] = dict(row)
    if probe is not None:
        if isinstance(probe, dict):
            merged.update(probe)
            if probe.get("probe_ok") is False:
                add_uncertain("probe_failed")
            if isinstance(probe.get("signals"), dict):
                signals.update(probe["signals"])
        else:
            add_uncertain("probe_invalid")

    for key in ("uncertain", "probe_errors", "signals_unknown"):
        value = merged.get(key)
        if isinstance(value, (list, tuple, set)):
            for item in value:
                add_uncertain(str(item))
        elif value:
            add_uncertain(str(value))
    if _signal_truthy(merged.get("protection_uncertain")):
        add_uncertain("protection_uncertain")

    if any(_signal_truthy(merged.get(k)) for k in (
            "has_unsaved_changes", "unsaved_changes", "unsaved_work",
            "dirty_documents", "document_modified",
            "documents_modified", "unsaved")):
        add_reason("unsaved_work")
    if any(_signal_truthy(merged.get(k)) for k in (
            "active_download", "active_downloads", "downloading",
            "download_in_progress", "partial_download_active")):
        add_reason("download_task")
    if any(_signal_truthy(merged.get(k)) for k in (
            "build_running", "building", "active_build")):
        add_reason("build_task")
    if any(_signal_truthy(merged.get(k)) for k in (
            "agent_running", "active_agent_task",
            "agent_task_running")):
        add_reason("agent_task")
    if any(_signal_truthy(merged.get(k)) for k in (
            "network_active", "active_network", "streaming")):
        add_reason("network_activity")
    if _signal_truthy(merged.get("playback_active")):
        add_reason("media_playback")
    if (_signal_truthy(merged.get("has_active_children"))
            or _signal_truthy(merged.get("active_child_processes"))
            or _signal_truthy(merged.get("active_child_count"))):
        add_reason("active_child_process")

    for key in ("children", "child_processes", "descendants"):
        children = merged.get(key)
        if not isinstance(children, (list, tuple)):
            continue
        for child in children:
            if isinstance(child, dict):
                reason = _classify_child_command(
                    child.get("command") or child.get("cmdline")
                    or child.get("name"),
                    child.get("cpu_pct"))
            else:
                reason = _classify_child_command(child)
            if reason:
                add_reason(reason)

    for key, threshold in (
            ("network_bytes_per_sec", RAM_GUARD_NETWORK_ACTIVE_BPS),
            ("net_bytes_delta", RAM_GUARD_NETWORK_ACTIVE_DELTA_BYTES),
            ("network_bytes_delta",
             RAM_GUARD_NETWORK_ACTIVE_DELTA_BYTES)):
        try:
            if float(merged.get(key) or 0) > threshold:
                add_reason("network_activity")
        except (TypeError, ValueError):
            add_uncertain("network_unknown")

    established = None
    for key in ("established_processes", "established_connections", "established_count",
                "tcp_established"):
        if merged.get(key) is not None:
            try:
                established = int(merged[key])
            except (TypeError, ValueError):
                add_uncertain("network_unknown")
            break
    if established is not None:
        signals["established_processes" if merged.get("established_processes") is not None else "established_connections"] = established
        # Browsers hold idle keep-alive connections for background
        # tabs; that alone is not activity (downloads are caught by
        # partial-file/child signals). For media/terminal/dev/custom
        # apps an established connection means streaming, an SSH
        # session, or a live task -- notify instead of quit.
        category = str(row.get("category") or "").lower()
        if established > 0 and category != "browser" \
                and _norm_app(row.get("name")) not in (
                    "safari", "google chrome", "chrome"):
            add_reason("network_activity")

    safe = not reasons and not uncertain
    return {"safe_to_quit": safe,
            "decision": "quit" if safe else "notify",
            "reasons": reasons, "uncertain": uncertain,
            "signals": signals}


def probe_app_quit_protection(
        candidate: Dict[str, Any], frontmost: str = "",
        runner: Optional[Callable] = None, home: str = HOME,
        now: Optional[float] = None) -> Dict[str, Any]:
    """Live macOS protection probe for one quit candidate.

    Keep stdout separate from diagnostics. Timed-out/denied/partially
    readable input is unknown, never evidence of no work. For a non-document
    app the document probe is explicitly not applicable, not proof of no work.
    """
    now = time.time() if now is None else float(now)
    if runner is None:
        from sys_optimizer.core import run_cmd as run
    else:
        run = runner
    probe: Dict[str, Any] = {"uncertain": [], "signals": {}}
    name = _norm_app(candidate.get("display_name")
                     or candidate.get("name"))
    bundle = str(candidate.get("bundle_id") or "").strip().lower()

    def call(argv, timeout=4.0):
        try:
            result = run(argv,timeout=timeout)
            # Two-tuples are supported for explicitly injected inert/legacy adapters.
            if not isinstance(result,(list,tuple)) or len(result) not in (2,3):
                return None,"","invalid_result"
            rc,out = result[:2];err = result[2] if len(result)==3 else ""
            if type(rc) is not int or not isinstance(out,str) or not isinstance(err,str):
                return None,"","invalid_result"
            return rc,out,err
        except Exception:
            return None,"","probe_unavailable"

    # 1. Descendant processes via one ps snapshot.
    all_pids: List[int] = []
    rc, out, err = call(["ps", "-axo", "pid=,ppid=,pcpu=,command="])
    procs: Dict[int, Dict[str, Any]] = {}
    malformed = False
    if rc == 0 and not err.strip() and out.strip():
        for line in out.splitlines():
            parts = line.strip().split(None, 3)
            if len(parts) < 4:
                malformed = True
                continue
            try:
                pid, ppid = int(parts[0]), int(parts[1])
                cpu = float(parts[2])
            except (ValueError,OverflowError):
                malformed = True
                continue
            if pid <= 0 or ppid < 0 or pid in procs or not math.isfinite(cpu) or cpu < 0:
                malformed = True
                continue
            procs[pid] = {"ppid": ppid, "cpu_pct": cpu,
                          "command": parts[3]}
    if malformed or 1 not in procs or os.getpid() not in procs:
        probe["uncertain"].append("process_census_incomplete")
    if not procs:
        probe["uncertain"].extend(
            ["child_processes_unknown", "network_unknown"])
    else:
        roots = set()
        for pid in candidate.get("pids") or []:
            try:
                if int(pid) in procs:
                    roots.add(int(pid))
            except (TypeError, ValueError):
                continue
        app_marker = "/" + name + ".app/"
        for pid, info in procs.items():
            low = info["command"].lower()
            if app_marker in low or (bundle and bundle in low) or (
                    name == "safari" and "com.apple.webkit" in low):
                roots.add(pid)
        recorded = candidate.get("pids")
        if (not isinstance(recorded,list) or not recorded or any(type(p) is not int or p<=1 or p not in procs for p in recorded)):
            probe["uncertain"].append("recorded_processes_unverified")
        if not roots:
            probe["uncertain"].append("app_process_not_found")
        children_map: Dict[int, List[int]] = {}
        for pid, info in procs.items():
            children_map.setdefault(info["ppid"], []).append(pid)
        seen = set(roots)
        queue = list(roots)
        descendants = []
        while queue:
            parent = queue.pop()
            for child_pid in children_map.get(parent, []):
                if child_pid in seen:
                    continue
                seen.add(child_pid)
                queue.append(child_pid)
                descendants.append({
                    "pid": child_pid,
                    "command": procs[child_pid]["command"],
                    "cpu_pct": procs[child_pid]["cpu_pct"]})
        # Roots matched by bundle path can themselves be tasks
        # (xcodebuild lives inside Xcode.app; a shell job can be in
        # the coalition pid list). Classify every non-main root too;
        # known helpers classify as None and stay exempt.
        # Main bundle executable dir (executable name may differ
        # from the display name); bundle-internal tools such as
        # xcodebuild live outside Contents/MacOS and still classify.
        main_marker = "/{}.app/contents/macos/".format(name)
        descendant_pids = {d["pid"] for d in descendants}
        for pid in sorted(roots):
            if pid in descendant_pids:
                continue
            command = procs[pid]["command"]
            if main_marker in command.lower():
                continue
            if _classify_child_command(
                    command, procs[pid]["cpu_pct"]):
                descendants.append({
                    "pid": pid, "command": command,
                    "cpu_pct": procs[pid]["cpu_pct"]})
        probe["children"] = descendants
        probe["signals"]["descendant_count"] = len(descendants)
        if len(seen) > 200:
            probe["uncertain"].append("process_scope_truncated")
        else:
            all_pids = sorted(seen)

    # 2. Established TCP connections for the app + descendants.
    if all_pids:
        rc, out, err = call(
            ["lsof", "-nP", "-a",
             "-p", ",".join(str(p) for p in all_pids),
             "-iTCP", "-sTCP:ESTABLISHED", "-F", "p"], timeout=5.0)
        fields = out.splitlines()
        pids_with_matches = set()
        valid = bool(fields) and rc == 0 and not err.strip()
        for field in fields:
            if re.fullmatch(r"p[1-9][0-9]{0,9}",field) and int(field[1:]) in all_pids:
                pids_with_matches.add(int(field[1:]))
            elif pids_with_matches and re.fullmatch(r"f[0-9]+[urw]?",field):
                pass  # optional descriptor field; PID records are not socket counts
            else:
                valid = False
        if rc == 1 and not out.strip() and not err.strip():
            probe["established_processes"] = 0  # a clean no-match from this selected lsof query only
        elif valid and pids_with_matches:
            probe["established_processes"] = len(pids_with_matches)
        else:
            probe["uncertain"].append("network_unknown")

    # 3. Recent partial-download files (browser/media candidates).
    if name in _RAM_GUARD_DOWNLOAD_CAPABLE:
        downloads = os.path.join(home, "Downloads")
        try:
            listing = os.listdir(downloads)
            if len(listing) > 500:
                probe["uncertain"].append("download_scope_truncated")
            entries = sorted(listing)[:500]
        except FileNotFoundError:
            entries = []
        except OSError:
            entries = []
            probe["uncertain"].append("download_unknown")
        for entry in entries:
            if not entry.lower().endswith(_RAM_GUARD_PARTIAL_SUFFIXES):
                continue
            try:
                mtime = os.path.getmtime(
                    os.path.join(downloads, entry))
            except OSError:
                probe["uncertain"].append("download_unknown")
                continue
            if not math.isfinite(mtime) or mtime>now+60:
                probe["uncertain"].append("download_unknown")
                continue
            if now - RAM_GUARD_PARTIAL_DOWNLOAD_RECENT_SEC \
                    <= mtime <= now + 60:
                probe["partial_download_active"] = True
                probe["signals"]["recent_partial_download"] = True
                break

    # 4. Unsaved documents where detectable via AppleScript.
    if name not in _RAM_GUARD_NO_DOC_PROBE:
        disp = str(candidate.get("display_name")
                   or candidate.get("name") or "")
        safe = disp.replace("\\", "\\\\").replace('"', '\\"')
        script = ('tell application "{}" to set orbitFlags to modified of every document\n'
                  'if (count of orbitFlags) is 0 then return "orbit-no-documents"\nreturn orbitFlags').format(safe)
        rc,out,err = call(["/usr/bin/osascript","-e",script],timeout=3.0)
        value = out.strip().lower()
        tokens = [part.strip() for part in value.replace("\n",",").split(",")]
        good = (rc==0 and not err.strip() and (value=="orbit-no-documents" or all(flag in ("true","false") for flag in tokens)))
        probe["signals"]["unsaved_detectable"] = good
        if good:
            probe["has_unsaved_changes"] = "true" in tokens
        else:
            probe["uncertain"].append("unsaved_work_unknown")
    else:
        probe["signals"]["unsaved_detectable"] = False
        probe["signals"]["document_probe"] = "not_applicable"
    return probe


# Evidence from the actual guard tick, never a new decision/control surface.
_RAM_REASONS = frozenset((
    "foreground_context_changed", "idle_identity_unavailable", "idle_history_unverified", "idle_observation_window_short",
    "action_gate_changed", "allowlist_unavailable", "not_in_ranked_sample", "memory_gate_not_met", "memory_evidence_incomplete",
    "protected_notify_only", "frontmost", "not_allowlisted", "footprint_below_gate",
    "cpu_above_gate", "measurement_unavailable", "idle_timer_missing", "idle_timer_short",
    "candidate_not_selected", "cooldown", "protection_blocked", "safety_unknown",
    "preview_only", "request_not_accepted", "request_accepted_exit_unverified",
    "notify_only", "action_gate_denied", "disabled_by_config",
))
_RAM_PROTECTIONS = frozenset(("unsaved_work", "download_task", "build_task", "agent_task",
    "active_child_process", "network_activity", "media_playback", "frontmost", "protected_app",
    "frontmost_unknown", "probe_failed", "probe_invalid", "protection_uncertain", "network_unknown",
    "child_processes_unknown", "process_census_incomplete", "recorded_processes_unverified", "process_scope_truncated",
    "download_unknown", "download_scope_truncated", "unsaved_work_unknown", "app_process_not_found",
    "children_unknown", "process_tree_unknown", "socket_probe_unavailable", "safety_unknown"))


_RAM_REASON_LABELS = {
    "foreground_context_changed":"Foreground context changed during the checks. No quit was sent.",
    "idle_identity_unavailable":"No fresh, attributable app-instance sample. No quit.",
    "idle_history_unverified":"Recent samples could not be tied to this app instance. No quit.",
    "idle_observation_window_short":"This app instance has not been sampled as idle across the required window.",
    "action_gate_changed":"Automatic actions were paused before the request. No quit was sent.",
    "allowlist_unavailable":"Allowlist could not be read safely. No automatic quit.",
    "not_in_ranked_sample":"Not in the limited app sample; running state unknown.",
    "memory_gate_not_met":"Memory was not tight enough to request a quit.",
    "memory_evidence_incomplete":"Memory gate did not pass; the pressure evidence was incomplete.",
    "protected_notify_only":"Protected app; no automatic quit.", "frontmost":"Foreground app; no quit.",
    "footprint_below_gate":"Memory footprint did not exceed the app’s cutoff.",
    "cpu_above_gate":"CPU was at or above the idle cutoff.",
    "measurement_unavailable":"An app measurement was unavailable.",
    "idle_timer_missing":"No usable tracked idle timer.",
    "idle_timer_short":"Tracked idle timer was below the cutoff.",
    "not_allowlisted":"Not in this guard’s allowlist; no quit.",
    "candidate_not_selected":"This candidate was not selected for a request in this tick.",
    "cooldown":"The guard was within its quit cooldown.", "protection_blocked":"A workload or protection check blocked quitting.",
    "safety_unknown":"A safety check could not be confirmed; no quit.", "preview_only":"Preview only; no request sent.",
    "request_not_accepted":"The graceful quit request did not return success; exit not verified.",
    "request_accepted_exit_unverified":"Graceful quit request accepted; exit and memory gain not verified.",
    "notify_only":"Guard was in notify-only mode; no quit.", "action_gate_denied":"Safety gate restricted the guard to notifications.",
}


def _ram_display(name):
    # Never publish paths, commands, PIDs or opaque probe payloads from local state.
    if not isinstance(name, str):
        return None
    name = name.strip().removesuffix(".app")
    return name if 0 < len(name) <= 64 and re.fullmatch(r"[\w .()+'-]+", name) else None


def _finite_ram_number(value):
    if type(value) not in (int,float,str):
        return None
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return number if math.isfinite(number) else None


def _valid_ram_metrics(free_pct, pressure):
    free, level = _finite_ram_number(free_pct), _finite_ram_number(pressure)
    return (free if free is not None and 0 <= free <= 100 else None,
            int(level) if level in (1,2,4) else None)


def _ram_gate_from_metrics(free_pct, pressure):
    free, level = _valid_ram_metrics(free_pct,pressure)
    tight = bool((free is not None and free < RAM_GUARD_QUIT_FREE_PCT) or
                 (level is not None and level >= PRESSURE_TRIGGER))
    return tight, ("memory_gate_not_met" if free is not None and level is not None else "memory_evidence_incomplete")


def _ram_note(reasons, name, reason, details=()):
    name = _ram_display(name)
    if reasons is None or not name or reason not in _RAM_REASONS:
        return
    key = _norm_app(name)
    if len(reasons) >= 24 and key not in reasons:
        return
    allowed = list(dict.fromkeys(d if d in _RAM_PROTECTIONS else "safety_unknown"
                                 for d in details if isinstance(d, str)))[:6]
    reasons[key] = {"app": name, "reason": reason, "details": allowed}


def read_ram_guard_decisions(now=None, state_path=None, report=None):
    """Read bounded, historical facts only. Absence of a row never establishes app exit."""
    now = time.time() if now is None else now
    source = "disk_readback" if report is None else "in_process_not_a_disk_receipt"
    if report is None:
        state = _load_state(state_path or RAM_GUARD_STATE_FILE)
        report = state.get("last_decisions") if isinstance(state, dict) else None
    out = {"scope": "last_evaluated_ram_guard_tick", "source":source, "status": "unavailable", "epoch": None,
           "mode": None, "rows": [], "followup": None}
    if not isinstance(report,dict) or type(report.get("schema")) is not int or report["schema"] != 2:
        return out  # old untimed projections do not establish these claims
    ts,mode = report.get("epoch"),report.get("mode")
    if type(ts) is not int or ts<=0 or ts>now or mode not in ("off","notify","full"):
        return out
    raw_rows, allow = report.get("rows"),report.get("allowlist")
    if not isinstance(raw_rows,list) or len(raw_rows)>24 or allow not in ("configured","explicit_empty","unavailable","not_initialized","not_evaluated"):
        return out
    if (mode=="off" and (raw_rows or report.get("followup") or allow!="not_evaluated")) or (mode!="off" and allow=="not_evaluated"):
        return out
    mode_reasons = {"notify_only","action_gate_denied","protected_notify_only"}
    rows={}; attempts=0
    for row in raw_rows:
        if not isinstance(row, dict):return out
        app,reason,details = _ram_display(row.get("app")),row.get("reason"),row.get("details")
        if (not app or _norm_app(app) in rows or type(reason) is not str or reason not in _RAM_REASONS or
                not isinstance(details,list) or len(details)>6 or any(type(x) is not str or x not in _RAM_PROTECTIONS for x in details) or
                (mode=="notify" and reason not in mode_reasons) or (mode=="full" and reason in ("notify_only","action_gate_denied"))):
            return out
        if reason in ("request_accepted_exit_unverified","request_not_accepted"):
            attempts+=1
            if attempts>1 or mode!="full" or allow!="configured":return out
        _ram_note(rows,app,reason,details)
    prior=report.get("followup"); follow=None
    if prior is not None:
        if not isinstance(prior,dict) or not _ram_display(prior.get("app")):return out
        phase=prior.get("state")
        if phase in ("recorded_pids_absent","matching_process_seen"):
            when,asked = prior.get("observed_epoch"),prior.get("request_epoch")
            expected = ("original_recorded_pids_only" if phase=="recorded_pids_absent" else "matching_user_process_only")
            if (prior.get("scope")!=expected or type(when) is not int or type(asked) is not int or
                    not 0<asked<when<=now or not -15<=ts-when<=300):return out
            follow={"app":_ram_display(prior["app"]),"state":phase,"scope":expected,"request_epoch":asked,"observed_epoch":when}
        elif phase=="exit_unverified":follow={"app":_ram_display(prior["app"]),"state":phase}
        else:return out
    out.update(epoch=ts,mode=mode,allowlist=allow,status="recent" if now-ts<=600 else "historical",followup=follow,
               rows=[dict(r,explanation=_RAM_REASON_LABELS.get(r["reason"],"Not evaluated.")) for r in rows.values()])
    return out


def _select_ram_guard_candidates(
        processes: Optional[Dict[str, Any]], idle_state: Optional[Dict],
        now: float, allowlist: Sequence[str], frontmost: str = "",
        free_pct: Any = None, pressure: Any = None,
        idle_sec: int = RAM_GUARD_IDLE_SEC,
        min_mb: float = RAM_GUARD_MIN_MB, reasons=None):
    """(biggest safe candidate, biggest protection-blocked candidate).

    A blocked candidate passed every eligibility gate (allowlisted,
    idle, size, CPU, tight RAM, not protected/frontmost) but carries a
    definite row-level protection signal; the caller notifies about it
    instead of quitting when no safe candidate exists.
    """
    tight, pressure_reason = _ram_gate_from_metrics(free_pct, pressure)
    if reasons is not None:
        # Missing from a limited ranking means unobserved, not that an app exited.
        for name in allowlist:
            if not str(name).lower().startswith(("com.", "org.", "net.", "io.")):
                _ram_note(reasons, name, "not_in_ranked_sample")
        for row in (processes or {}).get("top_coalitions") or []:
            if not isinstance(row,dict):
                continue
            listed = _is_allowlisted(row, allowlist)
            normally_tracked = _is_allowlisted(row, RAM_GUARD_DEFAULT_ALLOWLIST) or _norm_app(row.get("name")) in RAM_GUARD_NOTIFY_ONLY
            if listed or normally_tracked:
                if _is_protected(row):
                    _ram_note(reasons, row.get("name"), "protected_notify_only")
                elif not listed:
                    _ram_note(reasons, row.get("name"), "not_allowlisted")
                elif not tight:
                    _ram_note(reasons, row.get("name"), pressure_reason)
    if not tight or not allowlist:
        return None, None
    idle_state = idle_state or {}
    best = None
    best_blocked = None
    for row in (processes or {}).get("top_coalitions") or []:
        if _is_protected(row):
            continue
        if _is_frontmost(row, frontmost):
            if _is_allowlisted(row, allowlist):
                _ram_note(reasons, row.get("name"), "frontmost")
            continue
        if not _is_allowlisted(row, allowlist):
            continue
        mb = _finite_ram_number(row.get("phys_footprint_mb"))
        cpu = _finite_ram_number(row.get("cpu_pct"))
        if mb is None or cpu is None or mb < 0 or cpu < 0:
            _ram_note(reasons, row.get("name"), "measurement_unavailable")
            continue
        app_min_mb = RAM_GUARD_MIN_MB_BY_APP.get(
            _norm_app(row.get("name")), min_mb)
        if mb <= app_min_mb or cpu >= RAM_GUARD_MAX_CPU_PCT:
            _ram_note(reasons, row.get("name"), "measurement_unavailable" if row.get("phys_footprint_mb") is None else
                      "footprint_below_gate" if mb <= app_min_mb else "cpu_above_gate")
            continue
        key = str(row.get("coalition_key") or row.get("name") or "")
        entry = idle_state.get(key) or {}
        idle_since = entry.get("idle_since")
        if idle_since is None:
            _ram_note(reasons, row.get("name"), "idle_timer_missing")
            continue
        since = _finite_ram_number(idle_since)
        if since is None or not 0 < since <= now:
            _ram_note(reasons, row.get("name"), "idle_timer_missing")
            continue
        idle_for = now - since
        if idle_for < idle_sec:
            _ram_note(reasons, row.get("name"), "idle_timer_short")
            continue
        cand = {"name": str(row.get("name") or "unknown"),
                "display_name": str(row.get("name") or "unknown"),
                "phys_footprint_mb": round(mb, 1), "cpu_pct": cpu,
                "coalition_key": key,
                "idle_sec": int(idle_for),
                "bundle_id": row.get("bundle_id") or "",
                "category": row.get("category") or "",
                "pids": list(row.get("pids") or [])}
        for field in _RAM_GUARD_SIGNAL_FIELDS:
            if field in row:
                cand[field] = row[field]
        # Display name without .app suffix for quit command / logs
        disp = cand["name"]
        if disp.lower().endswith(".app"):
            disp = disp[:-4]
        cand["display_name"] = disp
        assessment = assess_app_quit_protection(row, frontmost=frontmost)
        if assessment["reasons"]:
            _ram_note(reasons, cand["name"], "protection_blocked", assessment["reasons"])
            cand["protection_reasons"] = assessment["reasons"]
            if best_blocked is None \
                    or mb > best_blocked["phys_footprint_mb"]:
                best_blocked = cand
            continue
        _ram_note(reasons, cand["name"], "candidate_not_selected")
        from sys_optimizer.resources import ram_idle_evidence_reason
        evidence_reason = ram_idle_evidence_reason(row,entry,now,idle_sec)
        if evidence_reason:
            _ram_note(reasons,cand["name"],evidence_reason)
            continue
        if best is None or mb > best["phys_footprint_mb"]:
            best = cand
    return best, best_blocked


def select_ram_guard_quit_candidate(
        processes: Optional[Dict[str, Any]], idle_state: Optional[Dict],
        now: float, allowlist: Sequence[str], frontmost: str = "",
        free_pct: Any = None, pressure: Any = None,
        idle_sec: int = RAM_GUARD_IDLE_SEC,
        min_mb: float = RAM_GUARD_MIN_MB) -> Optional[Dict[str, Any]]:
    """All gates must pass; returns the single biggest candidate or None.
    RAM must be tight (free<35% or pressure>=2) — never quit when healthy.
    Row-level protection signals (unsaved/download/build/agent/network/
    active children) exclude a candidate here; the cycle-level live
    probe in ram_guard_cycle is the final pre-quit gate."""
    best, _blocked = _select_ram_guard_candidates(
        processes, idle_state, now, allowlist, frontmost=frontmost,
        free_pct=free_pct, pressure=pressure, idle_sec=idle_sec,
        min_mb=min_mb)
    return best

def build_quit_argv(app_name: str) -> List[str]:
    """Graceful quit via AppleScript. Name escaped; never kill signals."""
    safe = str(app_name or "").replace("\\", "\\\\").replace('"', '\\"')
    return ["/usr/bin/osascript", "-e",
            'tell application "{}" to quit'.format(safe)]


def _default_quit_runner(argv):
    try:
        res = subprocess.run(argv, capture_output=True, text=True,
                             timeout=10.0)
        return res.returncode
    except Exception:
        return 1


def ram_guard_followup_due(state_path=None):
    """Only request a full-view exit observation on a tick with a pending request."""
    state = _load_state(state_path or RAM_GUARD_STATE_FILE)
    pending = state.get("pending_quit") if isinstance(state,dict) else None
    return isinstance(pending,dict) and isinstance(pending.get("name"),str) and bool(pending["name"])


def ram_guard_cycle(now: Optional[float] = None,
                    processes: Optional[Dict[str, Any]] = None,
                    pressure: Any = None, free_pct: Any = None,
                    swap_used_bytes: Optional[int] = None,
                    prev_log_line: str = "", cfg: Optional[Dict] = None,
                    frontmost: str = "",
                    notify_fn: Optional[Callable] = None,
                    quit_runner: Optional[Callable] = None,
                    state_path: str = RAM_GUARD_STATE_FILE,
                    allowlist_path: str = RAM_GUARD_ALLOWLIST_FILE,
                    idle_state_path: str = IDLE_APP_STATE_FILE_PP,
                    dry_run: bool = False,
                    protection_probe: Any = None,
                    protection_runner: Optional[Callable] = None,
                    home: str = HOME) -> Dict[str, Any]:
    """One RAM-guard cycle. Fail-open by caller; pure gates here.
    Returns actions to append to the 5-min log line.

    Before any graceful quit the candidate must clear the
    app-protection gate (frontmost known and not the candidate,
    unsaved work, active children, network activity,
    downloads/builds/agent tasks, protected apps). A blocked or
    uncertain candidate is notified about instead of quit.
    ``protection_probe`` (dict or callable(candidate) -> dict) and
    ``protection_runner`` are injectable for tests; production runs
    the live probe_app_quit_protection.
    """
    now = time.time() if now is None else now
    cfg = cfg or {}
    mode = ram_guard_mode(cfg)
    decision_rows = {}
    allowlist_state = "not_evaluated"
    def decision_payload(followup=None):
        f = None
        if isinstance(followup, dict) and _ram_display(followup.get("name")):
            f = {"app":_ram_display(followup["name"]),"state":"exit_unverified"}
            source,when,asked = followup.get("source"),followup.get("observed_epoch"),followup.get("request_epoch")
            if (type(asked) is int and type(when) is int and 0<asked<when and -15<=now-when<=300):
                if (followup.get("state")=="exit_observed" and source=="ps_absence_and_original_pids_confirmed_gone" and
                        followup.get("verified_scope")=="recorded_processes_at_observation_only"):
                    f.update(state="recorded_pids_absent",scope="original_recorded_pids_only",request_epoch=asked,observed_epoch=when)
                elif followup.get("state")=="still_running" and source=="observed_current_user_process":
                    f.update(state="matching_process_seen",scope="matching_user_process_only",request_epoch=asked,observed_epoch=when)
        return {"schema":2, "epoch":int(now), "mode":mode, "rows":list(decision_rows.values()), "followup":f,"allowlist":allowlist_state}

    if mode == "off":
        return {"decision_report":decision_payload(), "ran": False, "reason": "disabled_by_config", "actions": []}
    blocked = _destructive_blocked(cfg)
    if blocked and mode == "full":
        mode = "notify"  # fail-closed: alert, never quit
    quiet = int(cfg.get("QUIET_ALERTS", 0) or 0) != 0
    state = _load_state(state_path)
    actions: List[str] = []
    notes: List[str] = []

    # An accepted graceful-quit request is not an observed exit. Ranked
    # lists and JSON (possibly cached) never establish process absence.
    pending = state.get("pending_quit") or {}
    followup = None
    if isinstance(pending, dict) and pending.get("name"):
        from sys_optimizer.resources import _ObservedProcesses
        followup = (processes.observe_quit(pending, now) if isinstance(processes, _ObservedProcesses)
                    else {"state":"unavailable", "reason":"no_fresh_process_census"})
        followup = dict(followup, name=pending["name"], request_epoch=pending.get("epoch"),
                        request_footprint_mb=pending.get("mb"), memory_gain_attributed_mb=None)
        phase = followup["state"]
        tag = {"exit_observed":"ram_guard_exit_observed", "still_running":"ram_guard_still_running",
               "unavailable":"ram_guard_quit_unverified"}[phase]
        actions.append("{}:{}".format(tag,_clean_name(pending["name"])))
        state["last_quit_observation"] = followup
        if phase in ("exit_observed", "still_running"):
            state.pop("pending_quit", None)

    prev_swap = parse_swap_bytes(prev_log_line or "")
    swap_delta = 0
    if prev_swap is not None and swap_used_bytes is not None:
        swap_delta = int(swap_used_bytes) - prev_swap
    alert = should_ram_guard_alert(pressure, free_pct, swap_delta)
    observed_rows = [r for r in (processes or {}).get("top_coalitions") or [] if isinstance(r,dict)
                     and _finite_ram_number(r.get("phys_footprint_mb")) is not None
                     and _finite_ram_number(r.get("cpu_pct")) is not None]
    culprit = culprit_payload({"top_coalitions":observed_rows})

    # Idle auto-quit candidate (full mode only)
    candidate = None
    blocked_candidate = None
    protection = None
    if mode == "full":
        idle_state = _load_state(idle_state_path)
        allowlist, allowlist_state = _ram_allowlist_record(allowlist_path,create_default=not dry_run)
        candidate, blocked_candidate = _select_ram_guard_candidates(
            processes, idle_state, now, allowlist, frontmost=frontmost,
            free_pct=free_pct, pressure=pressure, reasons=decision_rows)
        if allowlist_state == "unavailable":
            for evidence in list(decision_rows.values()):
                if evidence["reason"] == "not_allowlisted":
                    _ram_note(decision_rows,evidence["app"],"allowlist_unavailable")
        last_quit = float(state.get("last_quit_epoch") or 0)
        if candidate and now - last_quit < RAM_GUARD_QUIT_COOLDOWN_SEC:
            # 30-min cooldown between quits; no protection notify
            # either -- one quit/notify action per cooldown window.
            _ram_note(decision_rows, candidate["name"], "cooldown")
            candidate = None
            blocked_candidate = None
        if candidate:
            # Final pre-quit app-protection gate (live probe).
            try:
                if callable(protection_probe):
                    probe = protection_probe(candidate)
                elif protection_probe is not None:
                    probe = protection_probe
                else:
                    probe = probe_app_quit_protection(
                        candidate, frontmost=frontmost,
                        runner=protection_runner, home=home, now=now)
            except Exception:
                probe = {"uncertain": ["probe_failed"]}
            if not isinstance(probe,dict):
                probe = {"uncertain":["probe_invalid"]}
            else:
                probe = dict(probe)
                gaps = []
                if not isinstance(probe.get("children"),list):
                    gaps.append("child_processes_unknown")
                measured = next((probe[k] for k in ("established_processes","established_connections","established_count","tcp_established") if k in probe),None)
                if type(measured) is not int or measured<0:
                    gaps.append("network_unknown")
                if (_norm_app(candidate.get("name")) not in _RAM_GUARD_NO_DOC_PROBE and
                        type(probe.get("has_unsaved_changes")) is not bool):
                    gaps.append("unsaved_work_unknown")
                if gaps:
                    previous = probe.get("uncertain",[])
                    probe["uncertain"] = list(previous) + gaps if isinstance(previous,(tuple,list)) else ["probe_invalid"]+gaps
            protection = assess_app_quit_protection(
                candidate, frontmost=frontmost, probe=probe,
                require_known_frontmost=True)
            if not protection["safe_to_quit"]:
                blocked_candidate = candidate
                blocked_candidate["protection_reasons"] = (
                    protection["reasons"] + protection["uncertain"])
                _ram_note(decision_rows, candidate["name"], "protection_blocked" if protection["reasons"] else "safety_unknown",
                          blocked_candidate["protection_reasons"])
                candidate = None  # notify instead of quit
        elif blocked_candidate:
            protection = assess_app_quit_protection(
                blocked_candidate, frontmost=frontmost,
                require_known_frontmost=True)

    else:
        display_allowlist, allowlist_state = _ram_allowlist_record(allowlist_path,create_default=False)
        for row in (processes or {}).get("top_coalitions") or []:
            if isinstance(row,dict) and _is_allowlisted(row, display_allowlist + RAM_GUARD_DEFAULT_ALLOWLIST + list(RAM_GUARD_NOTIFY_ONLY)):
                _ram_note(decision_rows, row.get("name"), "action_gate_denied" if blocked else "notify_only")

    if candidate and not dry_run:
        # The early foreground reading may have changed while the checks ran. This
        # second lookup can only veto the existing request; it cannot authorize one.
        try:
            from sys_optimizer.resources import _get_frontmost_app_name
            fresh_front = _get_frontmost_app_name(strict=True)
        except Exception:
            fresh_front = ""
        if not _ram_display(fresh_front):
            _ram_note(decision_rows,candidate["name"],"safety_unknown",["frontmost_unknown"])
            candidate = None
        elif _is_frontmost(candidate,fresh_front):
            _ram_note(decision_rows,candidate["name"],"frontmost")
            candidate = None
        elif _norm_app(frontmost) != _norm_app(fresh_front):
            _ram_note(decision_rows,candidate["name"],"foreground_context_changed")
            candidate = None

    if candidate and not dry_run:
        # Existing security checks/probes can take seconds. A late revocation/unknown
        # consent or pause must veto the request, even if the earlier check passed.
        final_allowlist, allowlist_state = _ram_allowlist_record(allowlist_path, create_default=False)
        if allowlist_state not in ("configured","explicit_empty"):
            _ram_note(decision_rows,candidate["name"],"allowlist_unavailable")
            candidate = None
        elif not _is_allowlisted(candidate,final_allowlist):
            _ram_note(decision_rows,candidate["name"],"not_allowlisted")
            candidate = None
        elif ram_guard_mode(cfg) != "full" or _destructive_blocked(cfg):
            _ram_note(decision_rows,candidate["name"],"action_gate_changed")
            candidate = None
        else:
            from sys_optimizer.resources import ram_idle_evidence_reason
            # No second census/extra process query. Re-check that the original
            # observation and its receipt have not aged out during safety probes.
            matching = [r for r in (processes or {}).get("top_coalitions") or [] if isinstance(r,dict) and
                        (r.get("coalition_key") or r.get("name")) == candidate["coalition_key"]]
            final_idle = _load_state(idle_state_path)
            entry = final_idle.get(candidate["coalition_key"]) if isinstance(final_idle,dict) else None
            why = ram_idle_evidence_reason(matching[0],entry,now,RAM_GUARD_IDLE_SEC) if len(matching)==1 else "idle_identity_unavailable"
            if why:
                _ram_note(decision_rows,candidate["name"],why)
                candidate=None

    quit_done = None
    if candidate and not dry_run:
        runner = quit_runner or _default_quit_runner
        rc = runner(build_quit_argv(candidate["display_name"]))
        _ram_note(decision_rows, candidate["name"], "request_accepted_exit_unverified" if rc == 0 else "request_not_accepted")
        if rc != 0:
            # App may prompt (unsaved changes / running processes).
            # Log and back off; never force-kill.
            state["last_quit_epoch"] = int(now)
            actions.append("ram_guard_quit_failed:{}".format(
                _clean_name(candidate["display_name"])))
        if rc == 0:
            quit_done = candidate
            state["last_quit_epoch"] = int(now)
            if isinstance(state.get("pending_quit"), dict) and followup:
                # Do not attribute or silently lose the previous unresolved
                # request if normal policy later selects another candidate.
                state["last_superseded_unverified_quit"] = followup
            state["pending_quit"] = {
                "name": candidate["display_name"], "epoch": int(now),
                "bundle_id":candidate.get("bundle_id"),
                "pids":[p for p in candidate.get("pids",[]) if type(p) is int and p>0],
                "mb": candidate["phys_footprint_mb"]}
            actions.append("ram_guard_quit_requested:{}:{}MB".format(
                _clean_name(candidate["display_name"]),
                int(round(candidate["phys_footprint_mb"]))))
    elif candidate and dry_run:
        _ram_note(decision_rows, candidate["name"], "preview_only")
        actions.append("ram_guard_would_quit:{}:{}MB".format(
            _clean_name(candidate["display_name"]),
            int(round(candidate["phys_footprint_mb"]))))

    # Protection-blocked/uncertain candidate: notify instead of quit
    # (30-min cooldown per app+reason so it cannot spam every cycle).
    protect_note = None
    if blocked_candidate and not quit_done:
        reasons = list(blocked_candidate.get("protection_reasons")
                       or [])
        if not reasons and protection:
            reasons = protection["reasons"] + protection["uncertain"]
        primary = reasons[0] if reasons else "uncertain"
        protect_key = "{}:{}".format(
            _norm_app(blocked_candidate["display_name"]), primary)
        last_protect = float(
            state.get("last_protect_notify_epoch") or 0)
        suppressed = (
            not dry_run
            and state.get("last_protect_notify_key") == protect_key
            and now - last_protect
            < RAM_GUARD_PROTECT_NOTIFY_COOLDOWN_SEC)
        if not suppressed:
            actions.append("{}:{}:{}".format(
                "ram_guard_would_protect_notify" if dry_run
                else "ram_guard_protect_notify",
                _clean_name(blocked_candidate["display_name"]),
                _clean_name(primary)))
            human = {
                "unsaved_work": "unsaved work lag raha hai",
                "download_task": "download chal raha hai",
                "build_task": "build/task chal raha hai",
                "agent_task": "agent task chal raha hai",
                "active_child_process": "background process chal raha hai",
                "network_activity": "network activity hai",
                "media_playback": "playback chal raha hai",
                "frontmost": "app frontmost hai",
                "protected_app": "app protected hai",
            }.get(primary, "safety check clear nahi hua ({})".format(
                primary))
            protect_note = (
                "{} idle hai ({} MB) lekin {} -- band nahi kiya, "
                "khud check kar lo.".format(
                    blocked_candidate["display_name"],
                    int(round(
                        blocked_candidate["phys_footprint_mb"])),
                    human))
            if not dry_run:
                state["last_protect_notify_epoch"] = int(now)
                state["last_protect_notify_key"] = protect_key

    # Sensitive alert (10-min cooldown), combined with quit in one message
    last_alert = float(state.get("last_alert_epoch") or 0)
    alert_due = alert and (now - last_alert >= RAM_GUARD_ALERT_COOLDOWN_SEC)
    if alert_due:
        measured_free, measured_pressure = _valid_ram_metrics(free_pct,pressure)
        free_int = int(round(measured_free)) if measured_free is not None else None
        actions.append("ram_guard_alert:{}".format("{}%".format(free_int) if free_int is not None else "unavailable"))
        state["last_alert_epoch"] = int(now)
        culprit_txt = ""
        if culprit:
            culprit_txt = " Top: {} ({} MB).".format(
                culprit["display_name"],
                int(round(culprit["phys_footprint_mb"])))
        body = "Free RAM {}, pressure p={}.{}".format(
            "{}%".format(free_int) if free_int is not None else "unavailable",
            measured_pressure if measured_pressure is not None else "unavailable", culprit_txt)
        if quit_done:
            body += " {}: graceful quit requested; exit and memory gain not yet verified.".format(
                quit_done["display_name"])
        if protect_note:
            body += " " + protect_note
        notes.append(body)
    elif quit_done:
        notes.append(
            "{}: graceful quit requested under memory pressure; exit and memory gain not yet verified.".format(
                quit_done["display_name"]))
    elif protect_note:
        notes.append(protect_note)

    if notify_fn and notes and not quiet and not dry_run:
        for body in notes:
            notify_fn("Orbit RAM Guard", body)

    report = decision_payload(followup)
    if not dry_run:
        state["last_decisions"] = report
        _save_state(state_path, state)
    return {"decision_report":report, "ran": True, "mode": mode, "alert": alert,
            "alert_due": bool(alert_due), "candidate": candidate,
            "blocked_candidate": blocked_candidate,
            "protection": protection,
            "quit": quit_done, "quit_requested": quit_done is not None, "quit_followup": followup,
            "actions": actions, "notes": notes,
            "quiet": quiet, "dry_run": dry_run}


# ------------------------------------------------------- duplicate cleaner
# Exact duplicates (SHA-256 same-to-same) + visually identical images
# (dHash, strict). All file types, all non-hidden user folders. Trash +
# undo only, never unlink. Weekly deep scan, budgeted, kill-switch.
import hashlib as _hashlib

# No minimum size (Aryan 2026-12-18: KB files bhi scan honge).
# Only 0-byte files excluded: all empty files are trivially identical
# and often act as markers/placeholders.
DUP_MIN_BYTES = 1
DUP_IMAGE_MIN_BYTES = 1
DUP_MAX_BYTES_PER_RUN = 2 * 1024 ** 3
DUP_MAX_FILES_PER_RUN = 1000
DUP_INTERVAL_SEC = 7 * 86400
DUP_SCAN_BUDGET_SEC = 90.0
DUP_IMAGE_EXTS = {".jpg", ".jpeg", ".png", ".heic", ".heif", ".webp",
                  ".gif", ".bmp", ".tiff", ".tif"}
DUP_EXCLUDE_DIRS = {"Library", "Applications", "node_modules", ".git",
                    ".Trash", ".local", ".cache", ".config"}
DUP_FOLDER_PRIORITY = {"Documents": 0, "Pictures": 1, "Desktop": 2,
                       "Movies": 3, "Music": 4, "Downloads": 5}
DUP_DHASH_MAX_HAMMING = 3


def _dup_folder_rank(path: str, home: str) -> int:
    try:
        top = os.path.relpath(path, home).split(os.sep)[0]
    except ValueError:
        return 9
    return DUP_FOLDER_PRIORITY.get(top, 6)


def _sha256_file(path: str) -> Optional[str]:
    h = _hashlib.sha256()
    try:
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                h.update(chunk)
    except OSError:
        return None
    return h.hexdigest()


_PROJECT_MARKERS = (".git", "package.json", "Cargo.toml", "go.mod",
                    "pyproject.toml", "composer.json", "Gemfile")


def _is_project_dir(path: str, onerror=None) -> bool:
    """Source/project tree: .git dir OR file (worktree), manifests,
    Xcode projects. Never scanned for duplicates."""
    for marker in _PROJECT_MARKERS:
        if os.path.lexists(os.path.join(path, marker)):
            return True
    try:
        return any(fn.endswith((".xcodeproj", ".xcworkspace"))
                   for fn in os.listdir(path))
    except FileNotFoundError as exc:
        if onerror is not None:
            onerror(exc)
        return False
    except OSError as exc:
        if onerror is not None:
            onerror(exc)
        # Unreadable directory: cannot prove it is NOT a project.
        # Treat as protected (fail-closed).
        return os.path.isdir(path)


def scan_duplicate_candidates(home: str = HOME,
                              deadline: Optional[float] = None, *,
                              observations=None) -> List[Dict[str, Any]]:
    """Walk existing eligible roots. Observe only events from this attempt, not paths."""
    def note(event):
        if observations is not None:
            observations.add(event)

    def read_error(_exc):
        note("read_error_seen")

    out = []
    try:
        top_entries = sorted(os.listdir(home))
    except OSError:
        note("home_list_unavailable")
        return out
    roots = []
    for name in top_entries:
        if name.startswith(".") or name in DUP_EXCLUDE_DIRS:
            continue
        p = os.path.join(home, name)
        # The same type probe as isdir(), without losing its read failure.
        try:
            is_dir = stat.S_ISDIR(os.stat(p).st_mode)
        except (OSError, ValueError) as exc:
            read_error(exc)
            continue
        if is_dir and not os.path.islink(p):
            roots.append(p)
    for root in roots:
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False, onerror=read_error):
            dirnames[:] = [
                d for d in dirnames
                if not d.startswith(".")
                and d not in DUP_EXCLUDE_DIRS
                and not d.endswith(".app")
                and not d.endswith(".photoslibrary")
                and not os.path.islink(os.path.join(dirpath, d))
                and not _is_project_dir(os.path.join(dirpath, d), read_error)]
            if _is_project_dir(dirpath, read_error):
                dirnames[:] = []
                continue
            for fn in filenames:
                if fn.startswith("."):
                    continue
                fp = os.path.join(dirpath, fn)
                if os.path.islink(fp):
                    continue
                ext = os.path.splitext(fn)[1].lower()
                try:
                    st = os.lstat(fp)
                except OSError as exc:
                    read_error(exc)
                    continue
                min_b = (DUP_IMAGE_MIN_BYTES if ext in DUP_IMAGE_EXTS
                         else DUP_MIN_BYTES)
                if st.st_size < min_b:
                    continue
                out.append({"path": fp, "size_bytes": st.st_size,
                            "mtime": st.st_mtime, "ext": ext,
                            "is_image": ext in DUP_IMAGE_EXTS,
                            "rank": _dup_folder_rank(fp, home)})
            if deadline and time.monotonic() > deadline:
                note("walk_deadline")
                return out
    note("walk_returned")
    return out


def find_exact_duplicates(candidates, hash_fn=None, *, observations=None):
    """Group by size first (cheap), SHA-256 only size-collisions."""
    hash_fn = hash_fn or _sha256_file
    by_size: Dict[int, list] = {}
    for c in candidates or []:
        by_size.setdefault(int(c["size_bytes"]), []).append(c)
    groups = []
    for size, rows in by_size.items():
        if len(rows) < 2:
            continue
        by_hash: Dict[str, list] = {}
        for r in rows:
            digest = hash_fn(r["path"])
            if digest:
                by_hash.setdefault(digest, []).append(r)
            elif observations is not None:
                observations.add("hash_unavailable")
        for digest, dup_rows in by_hash.items():
            if len(dup_rows) >= 2:
                groups.append({"sha256": digest, "size_bytes": size,
                               "files": dup_rows})
    return groups


def plan_exact_dup_removal(groups):
    """Keep one: folder priority, then oldest mtime. Trash the rest."""
    keep, remove = [], []
    for g in groups or []:
        rows = sorted(g["files"],
                      key=lambda r: (r.get("rank", 9), r.get("mtime", 0)))
        keep.append(rows[0])
        for r in rows[1:]:
            remove.append(dict(r, keep_path=rows[0]["path"],
                               sha256=g.get("sha256")))
    return keep, remove


def dhash_from_gray(gray_rows) -> Optional[int]:
    """9x8 grayscale matrix -> 64-bit difference hash."""
    try:
        if len(gray_rows) != 8 or any(len(r) != 9 for r in gray_rows):
            return None
        bits = 0
        for row in gray_rows:
            for x in range(8):
                bits = (bits << 1) | (1 if row[x] > row[x + 1] else 0)
        return bits
    except Exception:
        return None


def hamming(a: int, b: int) -> int:
    return bin(int(a) ^ int(b)).count("1")


def _parse_bmp_gray(data: bytes):
    """Parse uncompressed BMP -> 9x8 grayscale (nearest sample)."""
    import struct  # lazy: weekly image-dup path only
    try:
        if data[:2] != b"BM":
            return None
        offset = struct.unpack_from("<I", data, 10)[0]
        width = struct.unpack_from("<i", data, 18)[0]
        height = struct.unpack_from("<i", data, 22)[0]
        bpp = struct.unpack_from("<H", data, 28)[0]
        if width <= 0 or height == 0 or bpp not in (24, 32):
            return None
        top_down = height < 0
        height = abs(height)
        bytes_pp = bpp // 8
        row_size = ((width * bytes_pp + 3) // 4) * 4
        rows = []
        for oy in range(8):
            sy = min(height - 1, int(oy * height / 8))
            src_y = sy if top_down else (height - 1 - sy)
            row = []
            for ox in range(9):
                sx = min(width - 1, int(ox * width / 9))
                i = offset + src_y * row_size + sx * bytes_pp
                b, g, r = data[i], data[i + 1], data[i + 2]
                row.append(int(0.299 * r + 0.587 * g + 0.114 * b))
            rows.append(row)
        return rows
    except Exception:
        return None


def image_dhash(path: str, decoder: Optional[Callable] = None
                ) -> Optional[int]:
    """dHash via injectable decoder, else macOS sips -> BMP. None if
    decode unavailable (caller falls back to exact-hash only)."""
    if decoder is not None:
        gray = decoder(path)
        return dhash_from_gray(gray) if gray else None
    if not shutil.which("sips"):
        return None
    import tempfile
    tmp = None
    try:
        fd, tmp = tempfile.mkstemp(suffix=".bmp")
        os.close(fd)
        res = subprocess.run(
            ["sips", "-s", "format", "bmp", "-z", "8", "9", path,
             "--out", tmp], capture_output=True, timeout=15)
        if res.returncode != 0:
            return None
        with open(tmp, "rb") as fh:
            gray = _parse_bmp_gray(fh.read())
        return dhash_from_gray(gray) if gray else None
    except Exception:
        return None
    finally:
        if tmp and os.path.exists(tmp):
            try:
                os.remove(tmp)
            except OSError:
                pass


def image_gray(path: str):
    """9x8 grayscale via macOS sips -> BMP; None if unavailable."""
    if not shutil.which("sips"):
        return None
    import tempfile
    tmp = None
    try:
        fd, tmp = tempfile.mkstemp(suffix=".bmp")
        os.close(fd)
        res = subprocess.run(
            ["sips", "-s", "format", "bmp", "-z", "8", "9", path,
             "--out", tmp], capture_output=True, timeout=15)
        if res.returncode != 0:
            return None
        with open(tmp, "rb") as fh:
            return _parse_bmp_gray(fh.read())
    except Exception:
        return None
    finally:
        if tmp and os.path.exists(tmp):
            try:
                os.remove(tmp)
            except OSError:
                pass


def image_dimensions(path: str, runner=None):
    run = runner or _run
    rc, out = run(["sips", "-g", "pixelWidth", "-g", "pixelHeight", path])
    if rc != 0:
        return (0, 0)
    w = re.search(r"pixelWidth:\s*([0-9]+)", out or "")
    h = re.search(r"pixelHeight:\s*([0-9]+)", out or "")
    return (int(w.group(1)) if w else 0, int(h.group(1)) if h else 0)


def plan_image_dup_removal(images, dhash_fn=None, dims_fn=None,
                           max_hamming: int = DUP_DHASH_MAX_HAMMING,
                           gray_fn=None):
    """Visually same: hamming<=3/64 AND same aspect AND mean-gray
    diff<=4 (similar-layout screenshots must NOT match). Keep highest
    res, largest, priority."""
    dims_fn = dims_fn or image_dimensions
    hashed = []
    for img in images or []:
        gray = gray_fn(img["path"]) if gray_fn else None
        if gray:
            dh = dhash_from_gray(gray)
            mean = sum(sum(r) for r in gray) / 72.0
        elif dhash_fn is not None:
            dh = dhash_fn(img["path"])
            mean = None
        else:
            dh = image_dhash(img["path"])
            mean = None
        if dh is None:
            continue
        w, h = dims_fn(img["path"])
        hashed.append(dict(img, dhash=dh, width=w, height=h,
                           pixels=int(w) * int(h), mean_gray=mean))
    used = set()
    keep, remove = [], []
    for i, a in enumerate(hashed):
        if i in used:
            continue
        group = [a]
        used.add(i)
        for j in range(i + 1, len(hashed)):
            if j in used:
                continue
            b = hashed[j]
            if hamming(a["dhash"], b["dhash"]) > max_hamming:
                continue
            if a.get("width") and b.get("width") and a.get("height") \
                    and b.get("height"):
                aspect_a = a["width"] / a["height"]
                aspect_b = b["width"] / b["height"]
                if abs(aspect_a - aspect_b) / max(aspect_a, aspect_b) > 0.01:
                    continue
            if a.get("mean_gray") is not None and \
                    b.get("mean_gray") is not None and \
                    abs(a["mean_gray"] - b["mean_gray"]) > 4:
                continue
            if a.get("mean_gray") is None and \
                    hamming(a["dhash"], b["dhash"]) > 2:
                continue
            group.append(b)
            used.add(j)
        if len(group) < 2:
            continue
        group.sort(key=lambda r: (-r.get("pixels", 0),
                                  -int(r.get("size_bytes") or 0),
                                  r.get("rank", 9), r.get("mtime", 0)))
        keep.append(group[0])
        for r in group[1:]:
            remove.append(dict(r, keep_path=group[0]["path"]))
    return keep, remove, len(hashed)


DUP_STAGE_PENDING = "dup-stage-inflight.json"
DUP_STAGE_FORMAT = "orbit-exact-stage-v1"


def _fsync_folder(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _create_dup_intent(path, record):
    """Claim an immutable, complete pre-move journal without overwriting one."""
    folder = os.path.dirname(path)
    fd, tmp = tempfile.mkstemp(prefix=".dup-intent-", dir=folder)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(record, fh, separators=(",", ":"))
            fh.flush()
            os.fsync(fh.fileno())
        os.link(tmp, path)
        _fsync_folder(folder)
    finally:
        os.unlink(tmp)


def _durable_dup_directories(path, anchor):
    """Sync every path link below the trusted home/fixture root, even on retry.

    A directory can exist in memory after a preceding parent fsync failed;
    existence by itself is not evidence that its containing entry persisted.
    """
    target, base = os.path.abspath(path), os.path.abspath(anchor)
    if (base == os.path.dirname(base) or os.path.commonpath((target, base)) != base
            or not os.path.isdir(base) or os.path.islink(base)):
        raise OSError("unverified directory anchor")
    current = base
    parts = os.path.relpath(target, base).split(os.sep)
    for part in parts:
        if part == os.curdir:
            continue
        child = os.path.join(current, part)
        try:
            os.mkdir(child, 0o700)
        except FileExistsError:
            if not stat.S_ISDIR(os.lstat(child).st_mode):
                raise OSError("unverified directory ancestor")
        _fsync_folder(current)
        current = child


def _published_stage_matches(data):
    """A matching journal link proves provenance, not present file outcomes."""
    planned = {row["from"]: row for row in data["planned"]}
    moved = data.get("moved")
    if not isinstance(moved, list) or len(moved) > len(planned):
        return False
    recorded = data.get("restore_expected")
    if not isinstance(recorded, dict) or len(recorded) != len(moved):
        return False
    seen = set()
    for index, row in enumerate(moved):
        if not isinstance(row, dict):
            return False
        src, dst = row.get("from"), row.get("to")
        if not isinstance(src, str) or not isinstance(dst, str):
            return False
        known = planned.get(src)
        if (not known or src in seen or recorded.get(str(index)) != known.get("file_identity")
                or any(row.get(k) != known.get(k)
                for k in ("to", "sha256", "file_identity", "keep_path", "size_bytes", "kind"))
                or (row.get("postcheck") or {}).get("ok") is not True
                or os.path.lexists(src) or _path_identity(dst) != tuple(known["file_identity"])
                or _sha256_file(dst) != known["sha256"]
                or not os.path.isfile(known["keep_path"]) or os.path.islink(known["keep_path"])
                or _sha256_file(known["keep_path"]) != known["sha256"]):
            return False
        seen.add(src)
    # Missing or truncated moved rows are not proof that those candidates
    # stayed put. Account for every pre-move identity, not just listed wins.
    for src, known in planned.items():
        if src not in seen and (_path_identity(src) != tuple(known["file_identity"])
                or _sha256_file(src) != known["sha256"]
                or _path_identity(known["to"]) == tuple(known["file_identity"])):
            return False
    return True


def _same_dup_journal(first, second):
    try:
        a, b = os.lstat(first), os.lstat(second)
        return (stat.S_ISREG(a.st_mode) and stat.S_ISREG(b.st_mode)
                and a.st_uid == os.getuid() and (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino))
    except OSError:
        return False


def _link_dup_archive(pending, final):
    # Never give up the discoverable intent until the final directory
    # entry has been confirmed. Retry an interrupted hard-link publish
    # only when it is demonstrably the same entry, never a name collision.
    try:
        os.link(pending, final)
    except FileExistsError:
        if not _same_dup_journal(pending, final):
            raise
    _fsync_folder(os.path.dirname(final))


def _retire_dup_marker(pending, final):
    # At this point the archive is known durable. A late marker deletion
    # error is a separate status: after a crash any surviving marker can
    # reconcile against the same published inode without undoing a commit.
    if not _same_dup_journal(pending, final):
        return False
    try:
        os.unlink(pending)
        _fsync_folder(os.path.dirname(pending))
        return True
    except OSError:
        return False


def _sync_dup_move_directories(rows, trash):
    # Renames entail two directory updates, separate from the undo journal.
    # Include the Trash root since it contains our newly-created batch slot.
    directories = {os.path.abspath(trash)}
    for row in rows:
        directories.update((os.path.dirname(row["from"]), os.path.dirname(row["to"])))
    for directory in sorted(directories):
        _fsync_folder(directory)


def _clean_dup_path(path, root):
    """Within an explicitly supplied root, no relative/symlink path components."""
    if not isinstance(path, str) or not os.path.isabs(path) or chr(0) in path:
        return False
    base = os.path.abspath(root)
    if path != os.path.normpath(path) or os.path.commonpath((path, base)) != base or path == base:
        return False
    parent = os.path.dirname(path)
    return os.path.realpath(parent) == os.path.normpath(os.path.join(os.path.realpath(base), os.path.relpath(parent, base)))


DUP_BATCH_NAME = re.compile(r"dup-undo-Orbit-dup-[A-Za-z0-9_-]{1,64}\.json")


def _dup_parent_identity(path):
    try:
        st = os.lstat(os.path.dirname(path))
    except OSError:
        return None
    if not stat.S_ISDIR(st.st_mode):
        return None
    return [st.st_dev, st.st_ino, st.st_uid]


def _bound_dup_rename(src, dst, source_parent, target_parent, source_root, target_root):
    """Use verified, non-symlink parent directory handles for the atomic rename."""
    if not _clean_dup_path(src, source_root) or not _clean_dup_path(dst, target_root):
        raise ValueError("outside_verified_scope")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY
    a = os.open(os.path.dirname(src), flags)
    try:
        b = os.open(os.path.dirname(dst), flags)
        try:
            for fd, path, expected in ((a, src, source_parent), (b, dst, target_parent)):
                st = os.fstat(fd)
                if [st.st_dev, st.st_ino, st.st_uid] != expected or _dup_parent_identity(path) != expected:
                    raise ValueError("parent_directory_changed")
            _rename_dup_restore_exclusive(src, dst, dir_fds=(a,b))
        finally:
            os.close(b)
    finally:
        os.close(a)


def _read_dup_intent(path, home, trash):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "r", encoding="utf-8") as fh:
        st = os.fstat(fd)
        if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o022
                or st.st_size > 16 * 1024 ** 2):
            raise ValueError("invalid journal")
        data = json.load(fh)
    name = data.get("batch") if isinstance(data, dict) else None
    if (not isinstance(name, str) or not re.fullmatch(r"Orbit-dup-[A-Za-z0-9_-]+", name)
            or data.get("format") != DUP_STAGE_FORMAT or not isinstance(data.get("planned"), list)
            or not 0 < len(data["planned"]) <= DUP_MAX_FILES_PER_RUN):
        raise ValueError("invalid journal")
    slot = os.path.join(os.path.abspath(trash), name)
    seen = set()
    for i, row in enumerate(data["planned"]):
        if not isinstance(row, dict):
            raise ValueError("invalid entry")
        src, dst, identity, digest = (row.get(k) for k in ("from", "to", "file_identity", "sha256"))
        keeper = row.get("keep_path")
        if (not _clean_dup_path(src, home) or _protected_parent_hit(src, home)
                or not _clean_dup_path(keeper, home) or _protected_parent_hit(keeper, home)
                or not _clean_dup_path(dst, trash)
                or dst != os.path.join(slot, "{}-{}".format(i, os.path.basename(src)))
                or src in seen or not isinstance(identity, list) or len(identity) != 5
                or not all(type(n) is int for n in identity) or not stat.S_ISREG(identity[2])
                or not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest)):
            raise ValueError("unverified entry")
        if (_dup_parent_identity(src) != row.get("original_parent") or not row.get("original_parent")
                or _dup_parent_identity(dst) != row.get("trash_parent") or not row.get("trash_parent")):
            raise ValueError("parent_directory_changed")
        seen.add(src)
    return data


def _duplicate_restore_blocked(cfg=None):
    try:
        from sys_optimizer.cli import _auto_actions_paused
        shared = _auto_actions_paused(cfg)
        if not isinstance(shared, dict) or shared.get("paused") is not False:
            return ((shared.get("reason") if isinstance(shared, dict) else None)
                    or "recovery_safety_unverified")
        return _destructive_blocked(cfg)
    except Exception:
        return "recovery_safety_unverified"


def recover_pending_dup_stage(undo_dir=UNDO_DIR, home=HOME, trash_dir=None, dry_run=False, cfg=None):
    """Resolve only this writer's persistent exact-copy intents. Never replace a path."""
    pending = os.path.join(undo_dir, DUP_STAGE_PENDING)
    trash = os.path.abspath(trash_dir or os.path.join(home, ".Trash"))
    result = {"ok": True, "changed": 0, "unresolved": 0, "actions": []}
    try:
        os.lstat(pending)
    except FileNotFoundError:
        return dict(result, reason="no_pending")
    except OSError:
        return dict(result, ok=False, unresolved=1, reason="stage_journal_unavailable")
    try:
        data = _read_dup_intent(pending, home, trash)
    except (OSError, ValueError, TypeError):
        return dict(result, ok=False, unresolved=1, reason="stage_journal_unavailable")
    if dry_run:
        return dict(result, reason="would_check_stage", pending=len(data["planned"]))
    blocked = _duplicate_restore_blocked(cfg)
    if blocked:
        return dict(result, ok=False, unresolved=1, reason="stage_recovery_paused", safety_gate=blocked)
    final = os.path.join(undo_dir, "dup-undo-" + data["batch"] + ".json")
    if data.get("stage_status") == "verified" and _same_dup_journal(pending, final):
        if not _published_stage_matches(data):
            return dict(result, ok=False, unresolved=1, reason="stage_commit_data_unverified")
        try:
            # Both links refer to the exact final manifest. The original
            # publisher already synced the move dirs before linking; recheck
            # the final metadata barrier in case it was the interrupted step.
            _fsync_folder(os.path.abspath(undo_dir))
        except OSError:
            return dict(result, ok=False, unresolved=1, reason="stage_publication_unconfirmed")
        clean = _retire_dup_marker(pending, final)
        return dict(result, ok=clean, unresolved=0 if clean else 1,
                    reason="stage_commit_reconciled" if clean else "stage_marker_cleanup_unconfirmed")
    problems = []
    for row in data["planned"]:
        orig, stage = row["from"], row["to"]
        expected = tuple(row["file_identity"])
        try:
            original_id, staged_id = _path_identity(orig), _path_identity(stage)
            if original_id == expected and _sha256_file(orig) == row["sha256"]:
                # The stage was not attempted, conflicted, or has already been
                # rolled back. Never unlink an unrelated occupied stage path.
                if staged_id == expected:
                    raise ValueError("both_paths_occupied")
                continue
            if os.path.lexists(orig):
                raise ValueError("original_occupied")
            if staged_id != expected or _sha256_file(stage) != row["sha256"]:
                raise ValueError("staged_item_unverified")
            if not os.path.isdir(os.path.dirname(orig)):
                raise ValueError("original_parent_missing")
            blocked = _duplicate_restore_blocked(cfg)
            if blocked:
                raise ValueError("recovery_paused:" + str(blocked))
            _bound_dup_rename(stage, orig, row["trash_parent"], row["original_parent"], trash, home)
            if (_path_identity(orig) != expected or _sha256_file(orig) != row["sha256"]
                    or os.path.lexists(stage)):
                raise ValueError("restore_unverified")
            result["changed"] += 1
        except (OSError, ValueError) as exc:
            problems.append({"from": orig, "reason": str(exc)})
    if result["changed"]:
        result["actions"] = ["dup_stage_rollback:{}files".format(result["changed"])]
    if problems:
        return dict(result, ok=False, unresolved=len(problems), reason="stage_recovery_incomplete", errors=problems)
    try:
        # Persist both sides of all possible prior moves before retiring
        # this sole recovery record. The private slot must still exist.
        _sync_dup_move_directories(data["planned"], trash)
        archive = os.path.join(undo_dir, "dup-recovered-" + data["batch"] + ".json")
        _link_dup_archive(pending, archive)
    except OSError:
        return dict(result, ok=False, unresolved=1, reason="stage_recovery_archive_failed")
    if not _retire_dup_marker(pending, archive):
        return dict(result, ok=False, unresolved=1, reason="stage_marker_cleanup_unconfirmed")
    return dict(result, reason="stage_recovered")


def _stage_exact_candidates(rows, home, trash, undo_dir, now, hash_fn, cfg):
    """Write the complete source/destination identity map before the first move."""
    out = {"ok": False, "staged_bytes": 0, "committed_staged_bytes": 0, "journal_complete": False,
           "moved": [], "errors": [], "crosscheck_skips": [], "actions": []}
    pending = os.path.join(undo_dir, DUP_STAGE_PENDING)
    def stop(reason, exc=None):
        out.update(reason=reason)
        if exc is not None:
            out["errors"].append({"reason": reason, "error": str(exc)})
        out["actions"].append("dup_stage_blocked:" + reason)
        return out
    if not _cp.mutation_allowed():
        return stop("automatic_cleanup_opt_out")
    try:
        undo_dir, trash, home = (os.path.abspath(p) for p in (undo_dir, trash, home))
        pending = os.path.join(undo_dir, DUP_STAGE_PENDING)
        anchor = os.path.commonpath((home, undo_dir, trash))
        _durable_dup_directories(undo_dir, anchor)
        parent_stat = os.lstat(undo_dir)
        if (not stat.S_ISDIR(parent_stat.st_mode) or parent_stat.st_uid != os.getuid()
                or parent_stat.st_mode & 0o022 or os.path.lexists(pending)):
            return stop("stage_journal_pending_or_unverified")
        _durable_dup_directories(trash, anchor)
        if os.path.islink(trash):
            return stop("trash_directory_unverified")
        slot = tempfile.mkdtemp(prefix="Orbit-dup-", dir=trash)
        _fsync_folder(trash)
        device = os.stat(slot).st_dev
        planned = []
        for r in rows[:DUP_MAX_FILES_PER_RUN]:
            src, keeper, digest = r["path"], r.get("keep_path"), r.get("sha256")
            identity = _path_identity(src)
            if (not identity or not stat.S_ISREG(identity[2]) or identity[0] != device
                    or type(r.get("size_bytes")) is not int or r["size_bytes"] != identity[3]
                    or not _clean_dup_path(src, home) or not _clean_dup_path(keeper, home)
                    or not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest)):
                out["crosscheck_skips"].append({"path": src, "reason": "plan_unverified"})
                continue
            stage_path = os.path.join(slot, "{}-{}".format(len(planned), os.path.basename(src)))
            planned.append({"from": src, "to": stage_path,
                            "original_parent": _dup_parent_identity(src), "trash_parent": _dup_parent_identity(stage_path),
                            "keep_path": keeper, "file_identity": list(identity), "sha256": digest,
                            "size_bytes": r.get("size_bytes"), "kind": "exact"})
        if not planned:
            os.rmdir(slot)  # only our fresh, empty staging directory
            return dict(out, ok=True)
        record = {"format": DUP_STAGE_FORMAT, "batch": os.path.basename(slot), "epoch": int(now),
                  "stage_status": "prepared", "planned": planned, "moved": []}
        _create_dup_intent(pending, record)
    except (OSError, ValueError, TypeError) as exc:
        return stop("stage_journal_prepare_failed", exc)
    scheduled = [entry["from"] for entry in planned]
    for entry in planned:
        src, dst, keep = entry["from"], entry["to"], entry["keep_path"]
        try:
            gate = crosscheck_removal(src, expected_size=entry["size_bytes"], expected_hash=entry["sha256"],
                                      keep_path=keep, scheduled_paths=scheduled, now=now, home=home,
                                      scope="dup", hash_fn=hash_fn)
            if not gate["ok"]:
                out["crosscheck_skips"].append({"path": src, "reason": gate["skip_reason"], "checks": gate["checks"]})
                continue
            blocked = _destructive_blocked(cfg) or (None if _cp.mutation_allowed() else "automatic_cleanup_opt_out")
            if blocked or list(gate["file_identity"]) != entry["file_identity"] or _path_identity(src) != gate["file_identity"]:
                out["crosscheck_skips"].append({"path": src, "reason": blocked or "identity_changed_before_move"})
                if blocked:
                    break
                continue
            try:
                _bound_dup_rename(src, dst, entry["original_parent"], entry["trash_parent"], home, trash)
            except FileExistsError:
                out["crosscheck_skips"].append({"path": src, "reason": "trash_destination_occupied"})
                continue
            post = crosscheck_postcheck(dst, src, keep, expected_identity=gate["file_identity"],
                                        expected_hash=entry["sha256"], keep_hash=entry["sha256"], hash_fn=hash_fn,
                                        rollback_move=lambda a, b: _bound_dup_rename(
                                            a, b, entry["trash_parent"], entry["original_parent"], trash, home))
            if not post["ok"]:
                return stop("postcheck_failed_recovery_pending")
            out["moved"].append(dict(entry, crosscheck=gate["checks"], postcheck=post))
            out["staged_bytes"] += entry["size_bytes"]  # observed, even if later commit fails
        except (OSError, ValueError, TypeError) as exc:
            return stop("stage_move_unresolved", exc)
    try:
        _sync_dup_move_directories(out["moved"], trash)
        record.update(stage_status="verified", moved=out["moved"], crosscheck_skips=out["crosscheck_skips"],
                      restore_expected={str(i): row["file_identity"] for i, row in enumerate(out["moved"])})
        # A crash before the final exclusive rename leaves the original
        # pre-move identity map discoverable under its single well-known name.
        _write_cache_undo(pending, record)
        _fsync_folder(undo_dir)
        final = os.path.join(undo_dir, "dup-undo-" + record["batch"] + ".json")
        _link_dup_archive(pending, final)
    except OSError as exc:
        return stop("final_journal_unconfirmed", exc)
    clean = _retire_dup_marker(pending, final)
    out.update(ok=True, undo_manifest=final, undo_batch=os.path.basename(final),
               journal_complete=True, committed_staged_bytes=out["staged_bytes"],
               marker_cleanup_verified=clean)
    if not clean:
        out["actions"].append("dup_stage_marker_cleanup_unconfirmed")
    if out["moved"]:
        out["actions"].append("dup_staged:exact:{}files:{}bytes".format(len(out["moved"]), out["staged_bytes"]))
        out["actions"].append("dup_undo_batch:" + os.path.basename(final))
    return out


def dup_clean_cycle(now: Optional[float] = None, cfg: Optional[Dict] = None,
                    home: str = HOME,
                    state_path: str = PERF_PLUS_STATE,
                    scan_fn: Optional[Callable] = None,
                    hash_fn: Optional[Callable] = None,
                    dhash_fn: Optional[Callable] = None,
                    dims_fn: Optional[Callable] = None,
                    trash_dir: Optional[str] = None,
                    undo_dir: str = UNDO_DIR,
                    dry_run: bool = False) -> Dict[str, Any]:
    """Weekly byte-exact duplicates (Trash+undo) and report-only similarity.
    PERF_PLUS_DUP_CLEAN=0 disables, =report report-only."""
    now = time.time() if now is None else now
    cfg = cfg or {}
    consent = _cp.Gate(cfg)
    policy = consent.admission("duplicates")
    if policy["mode"] == "off":
        return {"ran":False,"reason":"disabled_by_config","cleanup_policy":policy,"actions":[]}
    state = _load_state(state_path)
    last = float(state.get("last_dup_clean_epoch") or 0)
    if last and now - last < DUP_INTERVAL_SEC and not dry_run:
        return {"ran": False, "reason": "not_due", "actions": [],
                "next_due_epoch": int(last + DUP_INTERVAL_SEC)}
    deadline = time.monotonic() + DUP_SCAN_BUDGET_SEC
    # Observational only: never used for cadence, planning or staging decisions.
    scan_notes = {"walk_not_recorded"} if scan_fn else set()
    candidates = (scan_fn(home=home, deadline=deadline) if scan_fn
                  else scan_duplicate_candidates(home=home, deadline=deadline,
                                                 observations=scan_notes))
    groups = find_exact_duplicates(candidates, hash_fn=hash_fn, observations=scan_notes)
    _keep, exact_remove = plan_exact_dup_removal(groups)
    removed_paths = {r["path"] for r in exact_remove}
    images = [c for c in candidates
              if c.get("is_image") and c["path"] not in removed_paths]
    _ikeep, img_remove, hashed_count = plan_image_dup_removal(
        images, dhash_fn=dhash_fn, dims_fn=dims_fn,
        gray_fn=None if dhash_fn is not None else image_gray)
    # Budgets across both kinds
    def budget(rows):
        kept_rows, total = [], 0
        for r in sorted(rows, key=lambda x: -int(x.get("size_bytes") or 0)):
            size = int(r.get("size_bytes") or 0)
            if len(kept_rows) >= DUP_MAX_FILES_PER_RUN:
                break
            if total + size > DUP_MAX_BYTES_PER_RUN:
                continue
            kept_rows.append(r)
            total += size
        return kept_rows, total
    exact_remove, exact_bytes = budget(exact_remove)
    img_remove, img_bytes = budget(img_remove)
    # Keep legacy config readable but never enable actions on perceptual
    # similarity. Only exact/independently verified copies can enter staging.
    first_run = not state.get("dup_crosscheck_v1")
    blocked = _destructive_blocked(cfg)
    latest = consent.admission("duplicates")
    if latest["mode"] == "off":
        return {"ran":False,"reason":"disabled_by_config","cleanup_policy":latest,"actions":[]}
    report_only = (dry_run or policy["mode"] == "report" or latest["mode"] == "report" or first_run or bool(blocked))
    img_report = img_remove
    # Audio/video/document similarity: REPORT ONLY, never auto-delete.
    # Wired into the weekly cycle so it is integrated, not standalone.
    similar_groups = []
    try:
        from sys_optimizer import similarity as _sim
        media_paths = [c["path"] for c in candidates
                       if _sim.classify_kind(c["path"]) != "other"
                       and c["path"] not in removed_paths]
        if media_paths:
            similar_groups = _sim.find_similar_groups(media_paths)
    except Exception:
        similar_groups = []
    # Similarity analysis can span a preference change. Never start a
    # new staging ledger from an earlier permitted state.
    final_policy = consent.admission("duplicates")
    if final_policy["mode"] == "off":
        return {"ran":False,"reason":"disabled_by_config","cleanup_policy":final_policy,"actions":[]}
    report_only = report_only or final_policy["mode"] == "report"
    latest = final_policy
    result = {"ran": True, "report_only": report_only, "cleanup_policy":latest,
              "similar_groups": similar_groups,
              "similar_report_only": True,
              "candidates": len(candidates), "scan_observations": sorted(scan_notes),
              "exact_groups": len(groups),
              "exact_remove": exact_remove, "exact_bytes": exact_bytes,
              "image_remove": img_report, "image_bytes": img_bytes,
              "visual_auto": False, "visual_report_only": True, "first_run_report_only": first_run,
              "images_hashed": hashed_count,
              "image_decode_available": hashed_count > 0 or not images,
              "staged_bytes": 0, "freed_bytes": 0, "actions": [],
              "stage_safety_blocked": bool(blocked), "dry_run": bool(dry_run)}
    for kind, rows, size in (("exact", exact_remove, exact_bytes),
                             ("image", img_report, img_bytes)):
        if rows:
            result["actions"].append("dup_plan:{}:{}files:{}bytes".format(kind, len(rows), size))
    if exact_remove and not report_only:
        with _cp.automatic(consent,"duplicates"):
            staged = _stage_exact_candidates(exact_remove, home, trash_dir or os.path.join(home, ".Trash"),
                                             undo_dir, now, hash_fn, cfg)
        for key, value in staged.items():
            if key != "actions":
                result[key] = value
        result["actions"].extend(staged["actions"])
        if staged["crosscheck_skips"]:
            result["actions"].append("crosscheck_skip:{}".format(len(staged["crosscheck_skips"])))
        after = consent.admission("duplicates")
        if after["mode"] != latest["mode"]:
            result["cleanup_policy_at_start"] = policy
            result["cleanup_policy"] = after
            result["policy_changed_during_work"] = True
            if after["mode"] != "apply":
                return result  # do not discard a previously verified move
        if not staged["ok"]:
            return result  # failed/unresolved work must not consume the weekly cadence
    if not dry_run:
        state["last_dup_clean_epoch"] = int(now)
        state["dup_crosscheck_v1"] = int(now)
        state["dup_sightings"] = sorted(
            {r["path"] for r in exact_remove + img_report})
        _save_state(state_path, state)
    return result


# ---------------------------------------------------------- security guard
# Security guard (2026-12-18, Aryan approved): baseline+diff watch for
# things Aryan did not install, notify on new/suspicious, network watch
# for unknown listeners/outbound. Strictly additive; existing security
# audit module untouched. Honest limit: no sudo/pf, not a full antivirus.
# NEVER touches Codex/ChatGPT/Cursor/Antigravity/Muse/Safari/Xcode/
# Terminal/Postgres, Apple system/signed binaries, or user-installed apps.
# Confidence enforcement (v2.5 audit fix): per-item tiers are computed
# INSIDE security_guard_cycle before any kill/quarantine. Only
# "verified" (>=2 hard signals, or hard+medium) may kill/quarantine;
# a single hard signal is "high" = notify + pending-approval record
# only; "medium" = notify; "low" = record. Kill happens only after
# the cross-check removal gate passes for the quarantine targets and
# the PID identity (exe/start) is re-validated.
SEC_BASELINE_FILE = os.path.join(
    SHARE_DIR, "sys-optimizer", "security_baseline.json")
SEC_ALERT_COOLDOWN_SEC = 86400
SEC_MAX_QUARANTINE_PER_CYCLE = 5
SEC_PROTECTED_NAMES = {
    "codex", "chatgpt", "cursor", "antigravity", "Muse", "safari",
    "xcode", "terminal", "postgres", "postgres.app", "finder", "dock",
    "windowserver", "kernel_task", "launchd", "loginwindow", "siri",
    "control centre", "control center", "coreaudiod", "xprotectservice",
    "distnoted", "cfprefsd", "assistantd", "notification centre",
    "notification center", "sys-auto-optimize", "orbit", "orbit-ui",
    "activity monitor", "system settings", "colima", "limactl", "docker",
    "mds", "mdworker", "spotlight", "syspolicyd", "trustd", "securityd",
    "opendirectoryd", "configd", "airportd", "bluetoothd", "usbd",
}
SEC_KNOWN_NETWORK_NAMES = set(SEC_PROTECTED_NAMES) | {
    "music", "tv", "podcasts", "stremio", "google chrome", "chrome",
    "spotify", "node", "python", "python3", "git", "ssh", "curl",
    "softwareupdated", "nsurlsessiond", "apsd", "cloudd", "bird",
}
SEC_BAD_PATTERNS = [
    (re.compile(r"curl[^\n|]*\|\s*(sh|bash|zsh)\b"), "curl_pipe_shell"),
    (re.compile(r"wget[^\n|]*\|\s*(sh|bash|zsh)\b"), "wget_pipe_shell"),
    (re.compile(r"\bnc\b[^\n]*\s-e\s"), "netcat_exec"),
    (re.compile(r"bash\s+-i[^\n]*/dev/tcp/"), "reverse_shell"),
    (re.compile(r"/dev/tcp/[0-9]"), "reverse_shell"),
    (re.compile(r"\b(xmrig|minerd|cpuminer|cryptonight)\b", re.I),
     "crypto_miner"),
    (re.compile(r"base64\s+(-d|--decode)[^\n]*\|\s*(sh|bash)"),
     "base64_pipe_shell"),
]
# Shell interpreters are the attack vector for bad patterns, so an Apple
# system shell running 'curl|sh' in its args is NOT pattern-exempt;
# every other protected/dev identity is checked BEFORE pattern matching.
SEC_SHELL_BASENAMES = {"sh", "bash", "zsh", "dash", "ksh"}
# Developer tool locations: hidden, but not "hidden suspicious". An
# unsigned binary here with network activity is medium (notify), not a
# hard signal; persistence from here is likewise not risky-location.
SEC_DEV_HOME_DIRS = {
    ".cache", ".cargo", ".nvm", ".pyenv", ".local", ".config",
    ".rustup", ".volta", ".bun", ".deno", ".npm", ".yarn", ".gradle",
    ".m2", ".vscode", ".cursor", ".antigravity", ".pyenv", ".rbenv",
    ".asdf", ".mise", ".sdkman", ".jabba", ".fnm",
}
SEC_DEV_TOOL_BASENAMES = {
    "python", "python3", "node", "deno", "bun", "cargo", "rustc",
    "go", "java", "ruby", "perl", "php", "git", "npm", "npx", "yarn",
    "pnpm", "pip", "pip3", "uv", "poetry", "code", "cursor", "make",
    "cmake", "gradle", "mvn", "swift", "xcodebuild",
}
# Browsers legitimately open their own credential stores (Cookies /
# Login Data / logins.json ...); never a credential-theft signal.
SEC_BROWSER_NAMES = {
    "safari", "google chrome", "chrome", "chromium", "firefox",
    "mozilla firefox", "arc", "brave", "brave browser",
    "microsoft edge", "edge", "opera", "vivaldi", "zen", "webkit",
    "com.apple.webkit", "google chrome helper", "firefox helper",
}
SEC_BROWSER_TOKENS = {"firefox", "chrome", "chromium", "safari",
                      "brave", "vivaldi", "opera", "webkit"}
# Credential store files themselves are NEVER quarantine targets.
SEC_CREDENTIAL_FILE_BASENAMES = {
    "cookies", "login data", "logins.json", "key4.db", "web data",
    "local state", "cert9.db", "cookies.binarycookies",
}
# Confidence signal vocabulary. Hard/medium sets mirror
# intelligence.security_confidence (intelligence.py) exactly for the
# canonical signals; the extra medium names are observations that
# module does not know yet and count as medium under the same rules
# (see _sec_tier_from_signals). Parity is covered by tests.
SEC_HARD_SIGNALS = {"miner_pattern", "reverse_shell",
                    "credential_access", "tmp_persistence",
                    "unsigned_plus_network"}
SEC_MEDIUM_SIGNALS = {"new_launch_agent", "new_listening_port",
                      "dns_change", "hosts_change", "proxy_change",
                      "new_browser_extension", "shell_profile_change",
                      "ssh_keys_change",
                      # extensions (medium under the same counting):
                      "unsigned_dev_network", "unsigned_downloads_network",
                      "unknown_outbound", "tor_proxy_process",
                      "port_scan_like", "exfil_suspect",
                      "high_cpu_unknown", "unsigned_app"}
SEC_REASON_SIGNALS = {
    "reverse_shell": "reverse_shell",
    "curl_pipe_shell": "reverse_shell",
    "wget_pipe_shell": "reverse_shell",
    "base64_pipe_shell": "reverse_shell",
    "netcat_exec": "reverse_shell",
    "crypto_miner": "miner_pattern",
    "credential_theft_path_access": "credential_access",
    "unsigned_tmp_process_network": "unsigned_plus_network",
}


def _sec_run(argv, timeout=6.0):
    """(rc, stdout+stderr) — codesign/spctl write to stderr."""
    try:
        res = subprocess.run(argv, capture_output=True, text=True,
                             timeout=timeout)
        return res.returncode, (res.stdout or "") + (res.stderr or "")
    except Exception:
        return 1, ""


def security_guard_mode(cfg: Optional[Dict] = None) -> str:
    """'off' | 'notify' | 'full'. PERF_PLUS_SECURITY=0/notify."""
    cfg = cfg or {}
    raw = cfg.get("PERF_PLUS_SECURITY")
    if raw is None:
        raw = os.environ.get("PERF_PLUS_SECURITY", "1")
    v = str(raw).strip().lower()
    if v in ("0", "off", "false", "no"):
        return "off"
    if v in ("notify", "notify-only", "notify_only", "report"):
        return "notify"
    return "full"


def _sec_path(p: Any) -> str:
    return os.path.expanduser(str(p or "")).strip()


def _sec_is_tmp(path: str, home: str = HOME) -> bool:
    # A path under the user's home is never "tmp" even when home
    # itself lives under /tmp (test fixtures, some CI setups).
    if home and path.startswith(home.rstrip("/") + "/"):
        return False
    return path.startswith(("/tmp/", "/private/tmp/", "/var/tmp/",
                            "/private/var/tmp/")) or path in (
                                "/tmp", "/private/tmp")


def _sec_rel_parts(path: str, home: str = HOME) -> List[str]:
    rel = path[len(home):] if path.startswith(home + "/") else ""
    return [x for x in rel.split("/") if x]


def _sec_is_dev_tool_path(path: str, home: str = HOME) -> bool:
    """Developer toolchain location (~/.cargo, ~/.cache, ~/.nvm,
    ~/.pyenv, ~/.local, ~/.config, any .venv/node_modules, ...).
    Hidden, but a normal place for unsigned dev binaries to live."""
    if not path:
        return False
    parts = _sec_rel_parts(path, home)
    if parts and parts[0] in SEC_DEV_HOME_DIRS:
        return True
    if ".venv" in parts or "node_modules" in parts:
        return True
    if parts[:2] == ["Library", "Caches"]:
        return True
    return False


def _sec_is_hidden(path: str, home: str = HOME) -> bool:
    """Risky hidden location. Narrowed (v2.5): dev-tool dirs
    (~/.cache, ~/.cargo, .venv, ~/.local, ~/.config, ...) are not
    'hidden suspicious'; a generic ~/.hidden or ~/.evil still is."""
    if _sec_is_dev_tool_path(path, home):
        return False
    rel = path[len(home):] if path.startswith(home + "/") else path
    parts = [x for x in rel.split("/") if x]
    return any(x.startswith(".") and x not in (".", "..") for x in parts)


def _sec_is_known_browser(name: Any) -> bool:
    norm = _norm_app(name)
    if norm in SEC_BROWSER_NAMES:
        return True
    return bool(set(re.split(r"[^a-z0-9]+", norm)) & SEC_BROWSER_TOKENS)


def _sec_is_downloads(path: str, home: str = HOME) -> bool:
    return path.startswith(os.path.join(home, "Downloads") + "/")


def _sec_is_apple_system(path: str) -> bool:
    return path.startswith(("/System/", "/usr/libexec/", "/usr/sbin/",
                            "/usr/bin/", "/bin/", "/sbin/",
                            "/Library/Apple/"))


def _sec_is_user_app(path: str, home: str = HOME) -> bool:
    return (path.startswith("/Applications/")
            or path.startswith(os.path.join(home, "Applications") + "/")) \
        and ".app/" in path + "/"


def sec_is_protected(item: Dict[str, Any], home: str = HOME) -> bool:
    name = _norm_app(item.get("name") or
                     os.path.basename(_sec_path(item.get("path"))))
    prog = _sec_path(item.get("program") or item.get("path"))
    base = _norm_app(os.path.basename(prog))
    if name in SEC_PROTECTED_NAMES or base in SEC_PROTECTED_NAMES:
        return True
    if any(k in name for k in ("codex", "chatgpt", "antigravity")):
        return True
    if "sys_optimizer" in prog or "sys-optimizer" in prog:
        return True
    if _sec_is_apple_system(prog) or _sec_is_user_app(prog, home):
        return True
    if item.get("apple_signed"):
        return True
    return False


def _sec_name_protected(item: Dict[str, Any]) -> bool:
    name = _norm_app(item.get("name") or
                     os.path.basename(_sec_path(item.get("path"))))
    if name in SEC_PROTECTED_NAMES:
        return True
    return any(k in name for k in ("codex", "chatgpt", "antigravity"))


def _sec_pattern_exempt(item: Dict[str, Any], home: str = HOME) -> bool:
    """Protected/dev identity check, run BEFORE bad-pattern matching
    (v2.5): a pattern string inside a protected app's or dev tool's
    arguments (docs, test fixtures, script source) is not an attack.
    Sole exception: a bare shell interpreter (sh/bash/zsh) whose args
    ARE the command -- 'sh -c curl|sh' stays a hard signal."""
    if _sec_name_protected(item):
        return True
    prog = _sec_path(item.get("program") or item.get("path"))
    base = _norm_app(os.path.basename(prog))
    name = _norm_app(item.get("name"))
    if base in SEC_PROTECTED_NAMES:
        return True
    if "sys_optimizer" in prog or "sys-optimizer" in prog:
        return True
    if item.get("apple_signed"):
        return True
    if _sec_is_user_app(prog, home):
        return True
    if _sec_is_apple_system(prog) and base not in SEC_SHELL_BASENAMES:
        return True
    if (base in SEC_DEV_TOOL_BASENAMES
            or name in SEC_DEV_TOOL_BASENAMES) and (
            _sec_is_dev_tool_path(prog, home)
            or prog.startswith(("/opt/homebrew/", "/usr/local/"))
            or not prog.startswith("/")):
        return True
    return False


def _sec_tier_from_signals(signals: Sequence[str]) -> Dict[str, Any]:
    """Tier counting replicated faithfully from
    intelligence.security_confidence (verified needs >=2 hard or
    hard+medium; single hard = high/approval; medium = notify;
    else low/record), extended only with the extra medium signal
    names in SEC_MEDIUM_SIGNALS. Replicated rather than imported so
    perf_plus stays standalone-importable; parity with intelligence
    for canonical signals is test-covered."""
    sig = set(signals or [])
    hard_hits = sig & SEC_HARD_SIGNALS
    med_hits = sig & SEC_MEDIUM_SIGNALS
    if len(hard_hits) >= 2 or (hard_hits and med_hits):
        tier, action = "verified", "quarantine"
    elif hard_hits or len(med_hits) >= 2:
        tier, action = "high", "approval"
    elif med_hits:
        tier, action = "medium", "notify"
    else:
        tier, action = "low", "record"
    return {"tier": tier, "action": action,
            "hard_signals": sorted(hard_hits),
            "medium_signals": sorted(med_hits)}


def sec_confidence(item: Dict[str, Any],
                   home: str = HOME) -> Dict[str, Any]:
    """Per-item confidence: ALL independent signals for one item,
    computed before any kill/quarantine decision.

    Persistence from a risky location contributes hard
    tmp_persistence + medium new_launch_agent (the guard only
    evaluates non-baseline items), so it stays verified, as does
    risky persistence + quarantined. A single hard signal
    (reverse_shell, miner, curl|sh, credential access, unsigned
    tmp/hidden network) is high/approval-only. Network presence
    that is part of a hard signal's own definition is not counted
    again as a medium corroboration."""
    kind = str(item.get("kind") or "")
    prog = _sec_path(item.get("program") or item.get("path"))
    name = _norm_app(item.get("name"))
    protected = sec_is_protected(item, home)
    reasons: List[str] = []
    signals: List[str] = []

    def add(reason: str, *sigs: str) -> None:
        if reason not in reasons:
            reasons.append(reason)
        for s in sigs:
            if s not in signals:
                signals.append(s)

    # 1. Protected/dev identity BEFORE bad-pattern matching.
    blob = " ".join([prog, str(item.get("args") or ""),
                     str(item.get("plist_text") or "")])
    pattern_hits = [reason for rx, reason in SEC_BAD_PATTERNS
                    if rx.search(blob)]
    pattern_exempt = _sec_pattern_exempt(item, home)
    if pattern_hits and not pattern_exempt:
        for reason in pattern_hits:
            add(reason, SEC_REASON_SIGNALS[reason])

    risky_loc = bool(prog) and (_sec_is_tmp(prog, home)
                                 or _sec_is_hidden(prog, home)
                                 or _sec_is_downloads(prog, home))
    persistence = kind in ("launch_agent", "launch_daemon", "login_item")
    if not protected:
        # 2. Persistence from a risky location (+ quarantined).
        if persistence and risky_loc:
            add("persistence_from_risky_location",
                "tmp_persistence", "new_launch_agent")
        if persistence and item.get("quarantine") \
                and item.get("executable"):
            add("quarantined_persistence",
                "tmp_persistence", "new_launch_agent")
        # 3. Unsigned binary with network activity. Tmp / risky
        # hidden = hard; dev-tool dir or Downloads = medium only.
        outbound = bool(item.get("outbound")) or kind == "outbound"
        if kind in ("process", "outbound", "listening",
                    "credential_access") and outbound \
                and item.get("signed") is False and prog:
            if _sec_is_tmp(prog, home) or _sec_is_hidden(prog, home):
                add("unsigned_tmp_process_network",
                    "unsigned_plus_network")
            elif _sec_is_dev_tool_path(prog, home):
                if name not in SEC_KNOWN_NETWORK_NAMES \
                        and name not in SEC_DEV_TOOL_BASENAMES:
                    add("unsigned_dev_process_network",
                        "unsigned_dev_network")
            elif _sec_is_downloads(prog, home):
                add("unsigned_downloads_process_network",
                    "unsigned_downloads_network")
        # 4. Credential-store access by a non-browser unknown.
        if kind == "credential_access" \
                and name not in SEC_KNOWN_NETWORK_NAMES \
                and not _sec_is_known_browser(item.get("name")):
            add("credential_theft_path_access", "credential_access")

    # 5. Medium observations (new vs baseline). Network mediums are
    # dropped when a hard signal already covers that observation,
    # so one observation never corroborates itself into verified.
    has_hard = bool(set(signals) & SEC_HARD_SIGNALS)
    kind_medium = {
        "launch_agent": "new_launch_agent",
        "launch_daemon": "new_launch_agent",
        "login_item": "new_launch_agent",
        "dns_servers": "dns_change",
        "etc_hosts": "hosts_change",
        "proxy_config": "proxy_change",
        "browser_extension": "new_browser_extension",
        "shell_profile": "shell_profile_change",
        "ssh_authorized_keys": "ssh_keys_change",
        "tor_proxy_process": "tor_proxy_process",
        "port_scan_like": "port_scan_like",
        "exfil_suspect": "exfil_suspect",
        "high_cpu_unknown": "high_cpu_unknown",
        "app_unsigned": "unsigned_app",
    }
    if kind in kind_medium and kind_medium[kind] not in signals:
        signals.append(kind_medium[kind])
    # Likewise, an unsigned-network medium already covers the
    # network observation; do not stack unknown_outbound on it.
    unsigned_net = bool(set(signals) & {"unsigned_dev_network",
                                        "unsigned_downloads_network"})
    if not has_hard and not unsigned_net and not protected:
        if kind == "listening" \
                and name not in SEC_KNOWN_NETWORK_NAMES:
            if "new_listening_port" not in signals:
                signals.append("new_listening_port")
        if kind == "outbound" \
                and name not in SEC_KNOWN_NETWORK_NAMES:
            if "unknown_outbound" not in signals:
                signals.append("unknown_outbound")

    tier = _sec_tier_from_signals(signals)
    # Known-noise suppression: record silently, never alert. Browser
    # credential access, protected processes, and pattern strings in
    # protected/dev process args.
    suppressed = False
    if kind == "credential_access" and (
            _sec_is_known_browser(item.get("name")) or protected
            or name in SEC_KNOWN_NETWORK_NAMES):
        suppressed = True
    elif kind in ("process", "outbound", "listening") and (
            protected or (pattern_hits and pattern_exempt)):
        suppressed = not signals
    return {"tier": tier["tier"], "action": tier["action"],
            "signals": signals,
            "hard_signals": tier["hard_signals"],
            "medium_signals": tier["medium_signals"],
            "reason": reasons[0] if reasons else None,
            "reasons": reasons,
            "suppressed": suppressed,
            "pattern_exempt": bool(pattern_hits and pattern_exempt)}


def sec_hard_signal(item: Dict[str, Any],
                    home: str = HOME) -> Optional[str]:
    """Primary hard-signal reason, else None (medium/low included).
    Protected/dev identity is checked before bad patterns; a bare
    shell running 'curl|sh' in its args is still flagged."""
    conf = sec_confidence(item, home)
    if conf["hard_signals"]:
        for reason in conf["reasons"]:
            if SEC_REASON_SIGNALS.get(reason) in conf["hard_signals"] \
                    or reason in ("persistence_from_risky_location",
                                  "quarantined_persistence"):
                return reason
    return None


def _sec_item_key(item: Dict[str, Any]) -> str:
    return "|".join([str(item.get("kind") or ""),
                     _norm_app(item.get("name")),
                     _sec_path(item.get("program") or item.get("path")),
                     str(item.get("port") or ""),
                     str(item.get("value") or item.get("hash") or "")])


def _sec_parse_lsof(text: str) -> List[Dict[str, Any]]:
    items = []
    for ln in (text or "").splitlines()[1:]:
        parts = ln.split()
        if len(parts) < 9:
            continue
        cmd, pid, name = parts[0], parts[1], parts[-2] if \
            parts[-1].startswith("(") else parts[-1]
        state = parts[-1].strip("()")
        try:
            pid_i = int(pid)
        except ValueError:
            continue
        if state == "LISTEN":
            port = name.rsplit(":", 1)[-1]
            items.append({"kind": "listening", "name": cmd, "pid": pid_i,
                          "port": port, "path": "", "listening": True})
        elif state == "ESTABLISHED" and "->" in name:
            remote = name.split("->", 1)[1]
            if remote.startswith(("127.", "[::1]", "192.168.", "10.",
                                  "172.16.", "172.17.", "172.18.",
                                  "172.19.", "172.2", "172.30.", "172.31.")):
                continue
            items.append({"kind": "outbound", "name": cmd, "pid": pid_i,
                          "remote": remote, "path": "", "outbound": True})
    # de-dup by key
    seen, out = set(), []
    for it in items:
        k = _sec_item_key(it) + str(it.get("remote") or "")
        if k not in seen:
            seen.add(k)
            out.append(it)
    return out


def _collect_security_snapshot_base(home: str = HOME,
                                    runner: Optional[Callable] = None
                                    ) -> List[Dict[str, Any]]:
    """Real Mac snapshot; every probe fail-open. Injectable in tests."""
    run = runner or _sec_run
    items: List[Dict[str, Any]] = []
    # Persistence plists
    for kind, folder in (
            ("launch_agent", os.path.join(home, "Library", "LaunchAgents")),
            ("launch_agent", "/Library/LaunchAgents"),
            ("launch_daemon", "/Library/LaunchDaemons")):
        try:
            names = sorted(os.listdir(folder))
        except OSError:
            continue
        for fn in names:
            if not fn.endswith(".plist"):
                continue
            path = os.path.join(folder, fn)
            prog, blob = "", ""
            try:
                import plistlib
                with open(path, "rb") as fh:
                    data = plistlib.load(fh)
                args = data.get("ProgramArguments") or []
                prog = str(data.get("Program") or
                           (args[0] if args else ""))
                blob = " ".join(str(a) for a in args)
            except Exception:
                pass
            items.append({"kind": kind, "name": fn[:-6], "path": path,
                          "program": prog, "args": blob})
    # Login items (names only, fail-open)
    try:
        rc, out = run(["osascript", "-e",
                          'tell application "System Events" to get name '
                          'of every login item'], timeout=6.0)
        if rc == 0:
            for nm in [x.strip() for x in out.split(",") if x.strip()]:
                items.append({"kind": "login_item", "name": nm,
                              "path": "", "program": ""})
    except Exception:
        pass
    # Network: listeners + established outbound
    try:
        rc, out = run(["lsof", "-nP", "-iTCP", "-sTCP:LISTEN,ESTABLISHED"],
                         timeout=10.0)
        if rc == 0:
            items.extend(_sec_parse_lsof(out))
    except Exception:
        pass
    # Enrich network/process items with executable path + args (ps).
    # lstart is captured so a later kill can re-validate PID identity
    # (exe + start) against PID reuse; parse is tolerant of ps
    # variants without lstart.
    try:
        rc, out = run(["ps", "-axo", "pid=,lstart=,command="],
                      timeout=8.0)
        procs, starts = {}, {}
        if rc == 0:
            for ln in out.splitlines():
                ln = ln.strip()
                if not ln:
                    continue
                pid_s, _, rest = ln.partition(" ")
                rest = rest.strip()
                toks = rest.split(None, 5)
                start = None
                if len(toks) == 6 and ":" in toks[3] \
                        and toks[4].isdigit() and len(toks[4]) == 4:
                    start = " ".join(toks[:5])
                    rest = toks[5]
                try:
                    procs[int(pid_s)] = rest
                    if start:
                        starts[int(pid_s)] = start
                except ValueError:
                    continue
        for it in items:
            cmd = procs.get(it.get("pid") or -1, "")
            if cmd:
                it["args"] = cmd
                first = cmd.split()[0]
                if first.startswith("/"):
                    it["program"] = first
                    it["path"] = first
            if it.get("pid") in starts:
                it["pid_start"] = starts[it["pid"]]
        # Standalone bad-pattern / tmp processes even without network
        for pid, cmd in procs.items():
            first = cmd.split()[0] if cmd.split() else ""
            probe = {"kind": "process", "name": os.path.basename(first),
                     "pid": pid, "program": first, "path": first,
                     "args": cmd}
            if pid in starts:
                probe["pid_start"] = starts[pid]
            if sec_hard_signal(probe, home) and \
                    not any(i.get("pid") == pid for i in items):
                items.append(probe)
    except Exception:
        pass
    # Signature + quarantine only for risky/dev-location candidates
    # (cheap); dev locations included so unsigned dev binaries with
    # network activity can be downgraded to medium, not missed.
    for it in items:
        prog = _sec_path(it.get("program") or it.get("path"))
        if prog and (_sec_is_tmp(prog, home) or _sec_is_hidden(prog, home)
                     or _sec_is_downloads(prog, home)
                     or _sec_is_dev_tool_path(prog, home)):
            try:
                rc, out = run(["codesign", "-dv", prog], timeout=5.0)
                it["signed"] = (rc == 0)
                it["apple_signed"] = "Authority=Apple" in (out or "")
            except Exception:
                pass
            try:
                rc, out = run(["xattr", "-p", "com.apple.quarantine",
                                  prog], timeout=3.0)
                it["quarantine"] = (rc == 0 and bool((out or "").strip()))
            except Exception:
                pass
            it["executable"] = os.access(prog, os.X_OK)
    # New executables: Downloads + /tmp (top levels, bounded)
    for folder, depth in ((os.path.join(home, "Downloads"), 2),
                          ("/tmp", 1), ("/private/tmp", 1)):
        try:
            for root, dirs, files in os.walk(folder):
                dirs[:] = [d for d in dirs if not d.startswith(".")]
                if root[len(folder):].count(os.sep) >= depth:
                    dirs[:] = []
                for fn in files[:200]:
                    p = os.path.join(root, fn)
                    try:
                        if os.path.isfile(p) and not os.path.islink(p) \
                                and os.access(p, os.X_OK):
                            items.append({"kind": "exec_file", "name": fn,
                                          "path": p, "program": p,
                                          "executable": True})
                    except OSError:
                        continue
        except OSError:
            continue
    # Application Support folders (unknown-folder watch)
    appsup = os.path.join(home, "Library", "Application Support")
    try:
        for fn in sorted(os.listdir(appsup))[:300]:
            items.append({"kind": "appsupport", "name": fn,
                          "path": os.path.join(appsup, fn), "program": ""})
    except OSError:
        pass
    return items


def _default_kill(pid: int, sig: int) -> bool:
    import signal as _signal
    try:
        os.kill(int(pid), sig)
        return True
    except (OSError, ValueError):
        return False


def _sec_process_alive(pid: int) -> Optional[bool]:
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except (OSError, ValueError):
        return None


def _probe_process_alive(pid: int, alive_fn: Optional[Callable]) -> Optional[bool]:
    try:
        observed = (alive_fn or _sec_process_alive)(pid)
    except Exception:
        return None
    return observed if isinstance(observed, bool) else None


def _sec_default_pid_probe(pid: int,
                           runner: Optional[Callable] = None
                           ) -> Optional[Dict[str, Any]]:
    """Live identity of a PID: {exe, name, start} via ps, or None if
    the process is gone / ps is unavailable (unknown => never kill)."""
    run = runner or _sec_run
    try:
        rc, out = run(["ps", "-p", str(int(pid)),
                       "-o", "lstart=", "-o", "comm="], timeout=5.0)
    except Exception:
        return None
    lines = [ln.strip() for ln in (out or "").splitlines() if ln.strip()]
    if rc != 0 or not lines:
        return None
    line = lines[0]
    # lstart is a fixed 24-char field ("Wed Dec 18 20:30:55 2026").
    start, comm = line[:24].strip(), line[24:].strip()
    if not comm:
        return {"exe": line, "name": os.path.basename(line),
                "start": None}
    return {"exe": comm, "name": os.path.basename(comm),
            "start": start or None}


def _sec_validate_pid_identity(item: Dict[str, Any], pid: int,
                               probe_fn: Optional[Callable] = None
                               ) -> Dict[str, Any]:
    """Re-validate that pid still is the flagged process before any
    signal is sent (PID-reuse guard). Fail-closed: mismatch OR
    unknown identity => do not kill. Compares exe (basename-tolerant,
    ps comm may be a bare name) and start time when the snapshot
    recorded one."""
    probe = probe_fn or _sec_default_pid_probe
    try:
        live = probe(int(pid))
    except Exception:
        live = None
    if isinstance(live, str):
        live = {"exe": live}
    if not live or not isinstance(live, dict):
        return {"ok": False, "reason": "pid_identity_unknown"}
    live_exe = _sec_path(live.get("exe") or live.get("program")
                         or live.get("path") or live.get("comm"))
    live_name = _norm_app(live.get("name")
                          or os.path.basename(live_exe))
    live_start = live.get("start") or live.get("start_time") \
        or live.get("lstart")
    expected_exe = _sec_path(item.get("program"))
    if not expected_exe and str(item.get("kind") or "") \
            != "credential_access":
        expected_exe = _sec_path(item.get("path"))
    expected_name = _norm_app(item.get("name")
                              or os.path.basename(expected_exe))
    expected_start = item.get("pid_start") or item.get("start_time") \
        or item.get("lstart")
    if expected_start:
        if not live_start:
            return {"ok": False, "reason": "pid_identity_unknown"}
        if " ".join(str(live_start).split()) != \
                " ".join(str(expected_start).split()):
            return {"ok": False, "reason": "pid_start_mismatch"}
    if expected_exe:
        if not live_exe:
            return {"ok": False, "reason": "pid_identity_unknown"}
        if live_exe != expected_exe and _norm_app(
                os.path.basename(live_exe)) != _norm_app(
                os.path.basename(expected_exe)):
            return {"ok": False, "reason": "pid_exe_mismatch"}
        return {"ok": True, "reason": "exe_match", "live": live}
    if expected_name:
        if not live_name:
            return {"ok": False, "reason": "pid_identity_unknown"}
        if live_name != expected_name:
            return {"ok": False, "reason": "pid_name_mismatch"}
        return {"ok": True, "reason": "name_match", "live": live}
    return {"ok": False, "reason": "pid_identity_unknown"}


def _sec_is_credential_file(path: str) -> bool:
    return os.path.basename(path or "").lower() \
        in SEC_CREDENTIAL_FILE_BASENAMES


def _sec_quarantine_targets(item: Dict[str, Any],
                            home: str = HOME) -> List[str]:
    """Files a verified item may quarantine. Credential-access items
    target ONLY the process/program -- the credential file at
    item['path'] is never a target (nor is any credential store,
    for any kind)."""
    kind = str(item.get("kind") or "")
    if kind == "credential_access":
        candidates = [_sec_path(item.get("program"))]
    else:
        candidates = [_sec_path(item.get("path")),
                      _sec_path(item.get("program"))]
    targets = []
    for target in dict.fromkeys(candidates):
        if not target or _sec_is_credential_file(target):
            continue
        if os.path.exists(target) and not os.path.islink(target) \
                and not _sec_is_apple_system(target) \
                and not _sec_is_user_app(target, home):
            targets.append(target)
    return targets


def _sec_open_by_other(path: str, pid: Optional[int],
                       runner: Optional[Callable] = None
                       ) -> Optional[bool]:
    """True if a process OTHER than the flagged pid holds the file
    open; None if lsof is unavailable. The flagged process holding
    its own executable must not deadlock the gate that now runs
    before the kill."""
    run = runner or _sec_run
    try:
        rc, out = run(["lsof", "-nP", "--", path], timeout=5.0)
    except Exception:
        return None
    if rc not in (0, 1):
        return None
    for ln in (out or "").splitlines()[1:]:
        parts = ln.split()
        if len(parts) >= 2 and parts[1].isdigit():
            if pid is None or int(parts[1]) != int(pid):
                return True
    return False


_SEC_RECEIPT_RANK = {"low":0, "medium":1, "high":2, "verified":3}
_SEC_NOTICE_STATUS = ("accepted_by_notifier", "not_confirmed", "suppressed_cooldown", "not_configured")


def _security_observation_notice(notify, item, conf, identity, *, review_only=False):
    """Reporting only. A notice, even one the OS accepts, is not an action or a malware verdict."""
    tier = conf["tier"]
    name = _ram_display(item.get("name"))
    evidence = [sig.replace("_", " ") for sig in conf.get("signals") or []
                if sig in SEC_MEDIUM_SIGNALS or sig in SEC_HARD_SIGNALS]
    subject = name or {"dns_servers":"DNS settings", "app_unsigned":"Unsigned app",
                       "proxy_config":"Proxy settings", "etc_hosts":"Hosts configuration"}.get(item.get("kind"),"Unnamed item")
    title = "Orbit Security: " + {"medium":"medium observation", "high":"high-confidence observation; review needed",
                                  "verified":"multiple signals; review needed"}.get(tier,"review needed")
    body = "{}: {}. {}".format(subject, "; ".join(evidence[:4]) or "new observation",
             "Review only. This is not a malware verdict. Nothing was blocked or removed."
             if tier == "medium" or review_only else "Review the evidence. No containment is claimed by this notice.")
    level = "critical" if tier == "verified" else tier
    if notify is None:
        return {"status":"not_configured","severity":level}
    try:
        sender = getattr(notify,"receipt",None)
        if callable(sender):
            result=sender(title,body,event_key=identity,event_severity=level)
            if isinstance(result,dict) and result.get("status") in _SEC_NOTICE_STATUS:
                return {"status":result["status"],"severity":level}
        else:
            if notify(title,body) is True:
                return {"status":"accepted_by_notifier","severity":level}
    except Exception:
        pass
    return {"status":"not_confirmed","severity":level}


def _valid_notice_receipt(row, now):
    if (not isinstance(row,dict) or type(row.get("tier")) is not str or row["tier"] not in _SEC_RECEIPT_RANK or
            row.get("status") not in _SEC_NOTICE_STATUS or _finite_ram_number(now) is None):
        return False
    last,start,attempts = row.get("last_attempt_epoch"),row.get("window_epoch"),row.get("attempts")
    return (all(type(v) is int for v in (last,start,attempts)) and 0<=start<=last<=int(now) and 1<=attempts<=3)


def _notice_admission(prior, tier, now, *, baseline_only):
    if not _valid_notice_receipt(prior,now):
        return True
    if _SEC_RECEIPT_RANK[tier] > _SEC_RECEIPT_RANK[prior["tier"]]:
        return True
    if tier != prior["tier"]:
        return False
    last = prior.get("last_attempt_epoch")
    start = prior.get("window_epoch")
    attempts = prior.get("attempts")
    if not all(type(i) is int and i>=0 for i in (last,start,attempts)):
        return False
    if prior.get("status") in ("accepted_by_notifier", "suppressed_cooldown"):
        return not baseline_only and now-last >= SEC_ALERT_COOLDOWN_SEC
    # Unconfirmed OS submissions have their own bounded retry budget, not the delivery cooldown.
    return now-last >= 300 and (attempts < 3 or now-start >= SEC_ALERT_COOLDOWN_SEC)


def security_guard_cycle(now: Optional[float] = None,
                         cfg: Optional[Dict] = None,
                         snapshot: Optional[List[Dict[str, Any]]] = None,
                         baseline_path: str = SEC_BASELINE_FILE,
                         notify_fn: Optional[Callable] = None,
                         trash_dir: Optional[str] = None,
                         undo_dir: str = UNDO_DIR,
                         kill_fn: Optional[Callable] = None,
                         alive_fn: Optional[Callable] = None,
                         home: str = HOME,
                         pid_probe_fn: Optional[Callable] = None
                         ) -> Dict[str, Any]:
    """Baseline+diff security watch. First run: baseline only, removes
    NOTHING. Per-item confidence is enforced here, before any action:
    only verified items (see sec_confidence) may be killed/quarantined
    (Trash+undo, max 5/cycle, full mode); high = notify + pending
    approval record, no kill, no quarantine; medium = notify; low =
    record. Kill only after the cross-check gate passes for every
    quarantine target and PID identity re-validates.
    Protected/Apple/user apps never touched."""
    import signal as _signal
    now = time.time() if now is None else now
    mode = security_guard_mode(cfg)
    if _destructive_blocked(cfg) and mode == "full":
        mode = "notify"  # fail-closed: alert/record, never kill/quarantine
    if mode == "off":
        return {"ran": False, "reason": "disabled_by_config",
                "actions": [], "alerts": [], "quarantined": [],
                "approvals": [], "pending_approvals": [],
                "records": [], "tiers": []}
    baseline = _load_state(baseline_path)
    heavy = (not baseline.get("created_epoch")
             or now - float(baseline.get("last_heavy_epoch") or 0)
             >= SEC_HEAVY_INTERVAL_SEC)
    items = snapshot if snapshot is not None else \
        collect_security_snapshot(home=home, heavy=heavy)
    if not baseline.get("created_epoch"):
        _save_state(baseline_path, {
            "created_epoch": int(now), "last_heavy_epoch": int(now),
            "items": sorted({_sec_item_key(i) for i in items}),
            "alerted": {}, "pending_approvals": []})
        return {"ran": True, "baseline_created": True,
                "items": len(items), "alerts": [], "quarantined": [],
                "approvals": [], "pending_approvals": [],
                "records": [], "tiers": [],
                "actions": ["sec_baseline:{}".format(len(items))]}
    known = set(baseline.get("items") or [])
    alerted = dict(baseline.get("alerted") or {})
    raw_receipts = baseline.get("notice_receipts")
    receipts = {k:v for k,v in raw_receipts.items() if (isinstance(k,str) and re.fullmatch(r"[0-9a-f]{64}",k)
                and isinstance(v,dict))} if isinstance(raw_receipts,dict) else {}
    pending: Dict[str, Dict[str, Any]] = {}
    for entry in baseline.get("pending_approvals") or []:
        if isinstance(entry, dict) and entry.get("key"):
            pending[str(entry["key"])] = entry
    alerts, quarantined, actions, moved = [], [], [], []
    approvals, records, tiers = [], [], []
    snapshot_keys = set()
    kill = kill_fn or _default_kill

    def report_notice(identity, it, name, conf, *, baseline_only=False):
        tier = conf["tier"]
        previous = receipts.get(identity,{})
        if not _valid_notice_receipt(previous,now):
            previous = {}
        if previous.get("tier") in _SEC_RECEIPT_RANK and _SEC_RECEIPT_RANK[tier] < _SEC_RECEIPT_RANK[previous["tier"]]:
            return None
        evidence = sorted(set(conf.get("signals") or []) & (set(SEC_MEDIUM_SIGNALS) | set(SEC_HARD_SIGNALS)))
        signature = _hashlib.sha256(json.dumps([tier,evidence],separators=(",",":")).encode()).hexdigest()
        raw_variants = previous.get("evidence_receipts")
        variants = ({k:v for k,v in raw_variants.items() if isinstance(k,str) and re.fullmatch(r"[0-9a-f]{64}",k)
                     and _valid_notice_receipt(v,now)} if isinstance(raw_variants, dict) else {})
        prior = variants.get(signature,{})
        if not _notice_admission(prior,tier,now,baseline_only=baseline_only):
            return None
        receipt = _security_observation_notice(notify_fn,it,conf,identity+":"+signature,review_only=baseline_only)
        same_window = (prior.get("tier") == tier and type(prior.get("window_epoch")) is int
                       and 0 <= now-prior["window_epoch"] < SEC_ALERT_COOLDOWN_SEC and type(prior.get("attempts")) is int)
        attempt = {"tier":tier,"status":receipt["status"],"last_attempt_epoch":int(now),
                   "window_epoch":prior["window_epoch"] if same_window else int(now),
                   "attempts":prior["attempts"]+1 if same_window else 1}
        variants[signature] = attempt
        variants = dict(sorted(variants.items(),key=lambda kv: kv[1].get("last_attempt_epoch",0)
                             if type(kv[1].get("last_attempt_epoch")) is int else 0)[-16:])
        receipts[identity] = dict(attempt, evidence_receipts=variants)
        row = {"name":name,"kind":it.get("kind"),"reason":conf["reason"] or "new_item", "reasons":conf["reasons"],
               "tier":tier,"signals":conf["signals"],"path":_sec_path(it.get("path")),"notification":receipt,
               "advisory_only":baseline_only or tier == "medium"}
        alerts.append(row)
        actions.append("sec_alert:{}:{}".format(it.get("kind"),name))
        return row

    def record_approval(key, it, name, conf, why):
        entry = pending.get(key) or {
            "key": key, "first_seen_epoch": int(now)}
        entry.update({
            "name": name, "kind": it.get("kind"),
            "reason": conf["reason"], "reasons": conf["reasons"],
            "signals": conf["signals"], "tier": conf["tier"],
            "path": _sec_path(it.get("path")),
            "program": _sec_path(it.get("program")),
            "pid": it.get("pid"), "why": why,
            "last_seen_epoch": int(now),
            "action": "approval"})
        is_new = key not in pending
        pending[key] = entry
        if is_new:
            approvals.append(entry)
        return entry, is_new

    for it in items:
        key = _sec_item_key(it)
        snapshot_keys.add(key)
        identity = _hashlib.sha256(key.encode("utf-8", "surrogatepass")).hexdigest()
        if key in known and identity not in receipts:
            continue
        name = _clean_name(it.get("name") or
                           os.path.basename(_sec_path(it.get("path"))))
        conf = sec_confidence(it, home)
        reason, tier = conf["reason"], conf["tier"]
        if key in known:
            # Already baselined: re-check prior observation notices ONLY. Never pass known
            # identities into approval, process/file action, or other enforcement paths.
            if not conf["suppressed"] and tier in ("medium","high","verified"):
                report_notice(identity,it,name,conf,baseline_only=True)
            continue
        tiers.append({"name": name, "kind": it.get("kind"),
                      "reason": reason, "reasons": conf["reasons"],
                      "tier": tier, "action": conf["action"],
                      "signals": conf["signals"],
                      "hard_signals": conf["hard_signals"],
                      "medium_signals": conf["medium_signals"]})
        if conf["suppressed"]:
            # Known noise (browser credential access, protected/dev
            # process): record + baseline, never alert/kill/remove.
            records.append({"name": name, "kind": it.get("kind"),
                            "reason": "known_noise", "tier": tier,
                            "path": _sec_path(it.get("path"))})
            known.add(key)
            pending.pop(key, None)
            continue
        # Unknown network activity by non-known app = alert-worthy
        net_unknown = it.get("kind") in ("listening", "outbound") and \
            _norm_app(it.get("name")) not in SEC_KNOWN_NETWORK_NAMES and \
            not sec_is_protected(it, home)
        if tier == "verified" and mode == "full" and \
                len(quarantined) < SEC_MAX_QUARANTINE_PER_CYCLE:
            pid = it.get("pid")
            targets = _sec_quarantine_targets(it, home)
            # 1. Cross-check gate FIRST, for every quarantine target.
            gate_results = []
            for target in targets:
                gate = crosscheck_removal(
                    target, now=now, home=home, scope="security",
                    security_verified=True,
                    security_kind=str(it.get("kind") or ""),
                    open_fn=(lambda p, _pid=pid:
                             _sec_open_by_other(p, _pid)))
                gate_results.append((target, gate))
                if not gate["ok"]:
                    moved.append({"from": target, "to": None,
                                  "reason": reason, "name": name,
                                  "tier": tier,
                                  "signals": conf["signals"],
                                  "crosscheck_skip":
                                      gate["skip_reason"],
                                  "checks": gate["checks"]})
            blocked = [t for t, g in gate_results if not g["ok"]]
            passed = [(t, g) for t, g in gate_results if g["ok"]]
            # 2. Kill only after the gate passes for all targets
            #    (or there is no file target), and only after PID
            #    identity re-validation. Mismatch/unknown: no kill.
            terminated = False
            kill_blocked = None
            if pid:
                stop = _destructive_blocked(cfg)
                if blocked or stop:
                    kill_blocked = "crosscheck_blocked" if blocked else stop
                else:
                    ident = _sec_validate_pid_identity(
                        it, int(pid), pid_probe_fn)
                    if not ident["ok"]:
                        kill_blocked = ident["reason"]
                    elif _destructive_blocked(cfg):
                        kill_blocked = "destructive_blocked_before_signal"
                    elif not kill(int(pid), _signal.SIGTERM):
                        kill_blocked = "signal_not_sent"
                    else:
                        # Delivery is not proof of exit. Do not escalate if
                        # process liveness or the emergency gate is unknown.
                        if alive_fn is None:
                            time.sleep(0.10)
                        alive = _probe_process_alive(int(pid), alive_fn)
                        if alive is True:
                            ident2 = _sec_validate_pid_identity(
                                it, int(pid), pid_probe_fn)
                            if not ident2["ok"]:
                                kill_blocked = ident2["reason"]
                            elif _destructive_blocked(cfg):
                                kill_blocked = "destructive_blocked_before_signal"
                            elif kill(int(pid), _signal.SIGKILL):
                                if alive_fn is None:
                                    time.sleep(0.10)
                                alive = _probe_process_alive(int(pid), alive_fn)
                            else:
                                kill_blocked = "signal_not_sent"
                        terminated = alive is False
                        if not terminated and not kill_blocked:
                            kill_blocked = ("process_still_running" if alive
                                            else "process_exit_unverified")
            # 3. Only now move gate-passed targets to Trash+undo.
            moved_any = False
            move_failures = []
            for target, gate in passed:
                dest = None
                try:
                    stop = _destructive_blocked(cfg)
                    if stop or _path_identity(target) != gate.get("file_identity"):
                        move_failures.append({"path": target, "reason": stop or "identity_changed_before_move"})
                        continue
                    dest = _trash_move(target, trash_dir or os.path.join(HOME, ".Trash"))
                    post = crosscheck_postcheck(dest, target, expected_hash=gate.get("sha256"))
                    if not post["ok"]:
                        move_failures.append({"path": target, "reason": "postcheck_failed",
                                              "recovery_path": dest if not post["restored"] else None,
                                              "postcheck": post})
                        continue
                    moved.append({"from": target, "to": dest,
                                  "reason": reason, "name": name,
                                  "tier": tier,
                                  "signals": conf["signals"],
                                  "crosscheck": gate["checks"],
                                  "postcheck": post})
                    moved_any = True
                except OSError as exc:
                    move_failures.append({"path": target, "reason": str(exc), "recovery_path": dest})
            effect_verified = moved_any or terminated
            needs_review = bool(blocked or kill_blocked or move_failures or not effect_verified)
            quarantined.append({
                "name": name, "reason": reason,
                "reasons": conf["reasons"], "tier": tier,
                "signals": conf["signals"],
                "path": _sec_path(it.get("path")),
                "program": _sec_path(it.get("program")),
                "terminated": terminated,
                "kill_blocked": kill_blocked,
                "gate_blocked": blocked,
                "move_failures": move_failures,
                "effect_verified": effect_verified,
                "blocked": needs_review and not effect_verified})
            if moved_any:
                actions.append("sec_quarantine:{}:{}".format(name, reason))
            if terminated:
                actions.append("sec_process_exit_verified:{}".format(name))
            if needs_review:
                # Verified but not fully remediated: user approval
                # record, re-checked next cycle (not baselined).
                _, is_new_approval = record_approval(
                    key, it, name, conf, "verified_gate_blocked")
                if is_new_approval:
                    actions.append("sec_approval:{}:{}".format(
                        name, reason))
            else:
                pending.pop(key, None)
            if notify_fn:
                if moved_any or terminated:
                    notify_fn(
                        "Orbit Security",
                        "{} ({}): {}{} Reason: {}{}".format(
                            name, it.get("kind"),
                            "Verified Trash staging. " if moved_any else "",
                            "Process exit verified. " if terminated else "",
                            reason, ". Some checks remain unresolved." if needs_review else "."))
                elif now - float(alerted.get(key) or 0) \
                        >= SEC_ALERT_COOLDOWN_SEC:
                    # Fully blocked items persist across cycles;
                    # notify on the alert cooldown, not every cycle.
                    alerted[key] = int(now)
                    notify_fn(
                        "Orbit Security",
                        "Verified suspicious cheez mili lekin safety "
                        "gate ne remove/kill rok diya: {} ({}) "
                        "reason={} gate_blocked={} kill_blocked={}. "
                        "Approval pending hai.".format(
                            name, it.get("kind"), reason,
                            blocked, kill_blocked))
            continue  # not added to baseline: re-check until gone
        # ---- Not quarantined: high/verified-deferred approval,
        # medium notify, low record. No kill, no removal here.
        deferred = tier == "high" or (
            tier == "verified" and mode == "full")
        if deferred:
            why = "single_hard_signal" if tier == "high" \
                else "quarantine_cap_reached"
            _, is_new_approval = record_approval(
                key, it, name, conf, why)
            if is_new_approval:
                actions.append("sec_approval:{}:{}".format(
                    name, reason))
        if reason or net_unknown or tier in ("medium", "high",
                                             "verified") or \
                it.get("kind") not in ("listening", "outbound"):
            if tier == "low":
                row = {"name":name,"kind":it.get("kind"),"reason":reason or "new_item", "reasons":conf["reasons"],
                       "tier":tier,"signals":conf["signals"],"path":_sec_path(it.get("path")),
                       "notification":{"status":"record_only"}, "advisory_only":True}
                records.append(row); alerts.append(row)
                actions.append("sec_alert:{}:{}".format(it.get("kind"),name))
            else:
                row = report_notice(identity,it,name,conf)
                if row and row["notification"]["status"] == "accepted_by_notifier":
                    alerted[key] = int(now)
        if tier in ("low", "medium"):
            known.add(key)
            pending.pop(key, None)
        # high / verified-deferred: not baselined, re-check until
        # a second signal verifies it or it disappears.
    # Prune approvals for items no longer present; cap the record.
    pending = {k: v for k, v in pending.items()
               if k in snapshot_keys}
    pending_list = sorted(
        pending.values(),
        key=lambda e: int(e.get("first_seen_epoch") or 0))[-100:]
    undo_path = None
    if moved:
        try:
            os.makedirs(undo_dir, exist_ok=True)
            undo_path = os.path.join(
                undo_dir, "sec-undo-{}.json".format(time.strftime(
                    "%Y%m%d-%H%M%S", time.localtime(now))))
            with open(undo_path, "w", encoding="utf-8") as fh:
                json.dump({"epoch": int(now), "moved": moved,
                           "restore": "Move each 'to' back to 'from'."},
                          fh, indent=2)
        except OSError:
            undo_path = None
    baseline["items"] = sorted(known)
    baseline["notice_receipts"] = dict(sorted(receipts.items(),key=lambda e: e[1].get("last_attempt_epoch",0) if type(e[1].get("last_attempt_epoch")) is int else 0)[-512:])
    baseline["alerted"] = alerted
    baseline["pending_approvals"] = pending_list
    if heavy:
        baseline["last_heavy_epoch"] = int(now)
    _save_state(baseline_path, baseline)
    return {"ran": True, "baseline_created": False, "items": len(items),
            "alerts": alerts, "quarantined": quarantined,
            "approvals": approvals,
            "pending_approvals": pending_list,
            "records": records, "tiers": tiers,
            "verified_effects": [q for q in quarantined if q["effect_verified"]],
            "moved": moved, "undo_manifest": undo_path,
            "actions": actions}


# ------------------------------------------- security guard: all categories
# Comprehensive scan (2026-12-18, Aryan: "har ek type ki cheez scan karo").
# Light diff every 5-min cycle; heavy scan (apps signing/hash, user-file
# walk, browser extensions) weekly + first baseline. Baseline+diff,
# notify new/unknown, quarantine ONLY verified-confidence items
# (see sec_confidence); single hard signal = approval-only.
SEC_HEAVY_INTERVAL_SEC = 7 * 86400
SEC_SCRIPT_EXTS = {".sh", ".py", ".js", ".command", ".workflow", ".scpt",
                   ".app", ".dmg", ".pkg", ".zip", ".zsh", ".bash", ".rb",
                   ".pl", ".php", ".jar", ".bin", ".run"}
SEC_CREDENTIAL_MARKERS = ("Cookies", "Login Data", "logins.json",
                          "key4.db", "Web Data", "Local State")
SEC_USER_FOLDERS = ("Downloads", "Desktop", "Documents", "Pictures",
                    "Movies", "Music")


def _sec_file_hash(path: str) -> str:
    try:
        return _sha256_file(path) or ""
    except Exception:
        return ""


def _sec_cmd_item(run, kind, name, argv, timeout=6.0):
    try:
        rc, out = run(argv, timeout=timeout)
        val = " ".join((out or "").split())[:300]
        if val:
            return {"kind": kind, "name": name, "path": "", "program": "",
                    "value": val}
    except Exception:
        pass
    return None


def collect_security_snapshot(home: str = HOME,
                              runner: Optional[Callable] = None,
                              heavy: bool = False
                              ) -> List[Dict[str, Any]]:
    """All-category snapshot. Light every cycle, heavy weekly."""
    run = runner or _sec_run
    items = _collect_security_snapshot_base(home=home, runner=run)

    def add(it):
        if it:
            items.append(it)

    # --- light: shell profiles, ssh keys, hosts (hash = change watch)
    for fn in (".zshrc", ".zprofile", ".bash_profile", ".bashrc",
               ".profile"):
        p = os.path.join(home, fn)
        if os.path.isfile(p):
            add({"kind": "shell_profile", "name": fn, "path": p,
                 "program": "", "hash": _sec_file_hash(p)})
    ak = os.path.join(home, ".ssh", "authorized_keys")
    if os.path.isfile(ak):
        try:
            with open(ak, encoding="utf-8", errors="ignore") as fh:
                nkeys = sum(1 for ln in fh if ln.strip()
                            and not ln.startswith("#"))
        except OSError:
            nkeys = -1
        add({"kind": "ssh_authorized_keys", "name": "authorized_keys",
             "path": ak, "program": "", "hash": _sec_file_hash(ak),
             "value": str(nkeys)})
    if os.path.isfile("/etc/hosts"):
        add({"kind": "etc_hosts", "name": "hosts", "path": "/etc/hosts",
             "program": "", "hash": _sec_file_hash("/etc/hosts")})
    # --- light: DNS / proxy / remote access / firewall / SIP / Gatekeeper
    add(_sec_cmd_item(run, "dns_servers", "dns", ["scutil", "--dns"]))
    add(_sec_cmd_item(run, "proxy_config", "proxy", ["scutil", "--proxy"]))
    add(_sec_cmd_item(run, "remote_login", "ssh",
                      ["systemsetup", "-getremotelogin"]))
    add(_sec_cmd_item(run, "screen_sharing", "screensharing",
                      ["launchctl", "list", "com.apple.screensharing"]))
    add(_sec_cmd_item(run, "firewall_status", "firewall",
                      ["/usr/libexec/ApplicationFirewall/socketfilterfw",
                       "--getglobalstate"]))
    add(_sec_cmd_item(run, "sip_status", "sip", ["csrutil", "status"]))
    add(_sec_cmd_item(run, "gatekeeper_status", "gatekeeper",
                      ["spctl", "--status"]))
    add(_sec_cmd_item(run, "xprotect_version", "xprotect",
                      ["defaults", "read",
                       "/Library/Apple/System/Library/CoreServices/"
                       "XProtect.bundle/Contents/Info",
                       "CFBundleShortVersionString"]))
    # --- light: cron / at
    add(_sec_cmd_item(run, "cron_jobs", "crontab", ["crontab", "-l"]))
    for folder in ("/usr/lib/cron/tabs", "/var/at/jobs",
                   "/private/var/at/jobs"):
        try:
            for fn in sorted(os.listdir(folder))[:50]:
                add({"kind": "cron_jobs", "name": fn,
                     "path": os.path.join(folder, fn), "program": ""})
        except OSError:
            continue
    # --- light: hidden top-level in home
    try:
        for fn in sorted(os.listdir(home))[:200]:
            if fn.startswith(".") and fn not in (".Trash",):
                add({"kind": "hidden_home", "name": fn,
                     "path": os.path.join(home, fn), "program": ""})
    except OSError:
        pass
    # --- light: process-based attack signals (ps already in base for
    # patterns; here CPU + tor/proxy + credential-path access + exfil)
    try:
        rc, out = run(["ps", "-axo", "pid=,pcpu=,comm="], timeout=8.0)
        if rc == 0:
            for ln in out.splitlines():
                parts = ln.strip().split(None, 2)
                if len(parts) < 3:
                    continue
                pid_s, cpu_s, comm = parts
                name = os.path.basename(comm)
                low = _norm_app(name)
                if low in ("tor", "obfs4proxy", "snowflake-client"):
                    add({"kind": "tor_proxy_process", "name": name,
                         "pid": int(pid_s), "program": comm, "path": comm})
                try:
                    cpu = float(cpu_s)
                except ValueError:
                    cpu = 0
                if cpu >= 80 and low not in SEC_KNOWN_NETWORK_NAMES \
                        and not _sec_is_apple_system(comm):
                    add({"kind": "high_cpu_unknown", "name": name,
                         "pid": int(pid_s), "program": comm, "path": comm,
                         "value": str(int(cpu // 20 * 20))})
    except Exception:
        pass
    try:
        rc, out = run(["lsof", "-nP"], timeout=12.0)
        if rc == 0:
            for ln in out.splitlines()[1:]:
                if any(m in ln for m in SEC_CREDENTIAL_MARKERS):
                    # NAME is the 9th lsof field and may contain
                    # spaces ("Login Data"); keep it whole.
                    parts = ln.split(None, 8)
                    if len(parts) >= 2:
                        cmd = parts[0]
                        # Browsers opening their own credential
                        # stores are known noise, never a signal.
                        if _sec_is_known_browser(cmd):
                            continue
                        add({"kind": "credential_access", "name": cmd,
                             "pid": int(parts[1]) if parts[1].isdigit()
                             else None,
                             # path = credential file (evidence
                             # only, NEVER a quarantine target);
                             # program filled in below.
                             "path": parts[8].strip()
                             if len(parts) > 8 else parts[-1],
                             "program": ""})
    except Exception:
        pass
    # Credential-access items: resolve the process/program so a
    # verified item targets the program, never the credential file.
    for it in items:
        if it.get("kind") == "credential_access" and it.get("pid") \
                and not it.get("program"):
            live = _sec_default_pid_probe(it["pid"], runner=run)
            if live and str(live.get("exe") or "").startswith("/"):
                it["program"] = live["exe"]
                if live.get("start"):
                    it["pid_start"] = live["start"]
    # port-scan-like: many distinct outbound remotes from one pid
    by_pid: Dict[Any, set] = {}
    for it in items:
        if it.get("kind") == "outbound" and it.get("pid"):
            by_pid.setdefault(it["pid"], set()).add(it.get("remote"))
    for pid, remotes in by_pid.items():
        if len(remotes) >= 50:
            nm = next((i.get("name") for i in items
                       if i.get("pid") == pid), "unknown")
            add({"kind": "port_scan_like", "name": nm, "pid": pid,
                 "path": "", "program": "",
                 "value": str(len(remotes) // 50 * 50)})
    if not heavy:
        return items

    # ================= heavy (weekly + first baseline) =================
    # User folders: every file type, bounded; scripts/installers flagged
    count = 0
    for folder_name in SEC_USER_FOLDERS:
        folder = os.path.join(home, folder_name)
        try:
            for root, dirs, files in os.walk(folder):
                dirs[:] = [d for d in dirs
                           if not d.startswith(".")
                           and d not in DUP_EXCLUDE_DIRS
                           and not _is_project_dir(os.path.join(root, d))]
                if root[len(folder):].count(os.sep) >= 3:
                    dirs[:] = []
                for fn in files:
                    if count >= 3000:
                        break
                    count += 1
                    p = os.path.join(root, fn)
                    ext = os.path.splitext(fn)[1].lower()
                    kind = "script_file" if ext in SEC_SCRIPT_EXTS \
                        else "user_file"
                    add({"kind": kind, "name": fn, "path": p,
                         "program": p if kind == "script_file" else ""})
        except OSError:
            continue
    # /var/tmp executables/scripts
    for folder in ("/var/tmp", "/private/var/tmp"):
        try:
            for fn in sorted(os.listdir(folder))[:200]:
                p = os.path.join(folder, fn)
                if os.path.isfile(p) and (os.access(p, os.X_OK)
                                          or os.path.splitext(fn)[1].lower()
                                          in SEC_SCRIPT_EXTS):
                    add({"kind": "exec_file", "name": fn, "path": p,
                         "program": p, "executable": True})
        except OSError:
            continue
    # Apps: new / unsigned / quarantine / bundle-hash change
    for folder in ("/Applications", os.path.join(home, "Applications")):
        try:
            names = sorted(os.listdir(folder))
        except OSError:
            continue
        for fn in names[:200]:
            if not fn.endswith(".app"):
                continue
            app = os.path.join(folder, fn)
            add({"kind": "app_installed", "name": fn[:-4], "path": app,
                 "program": ""})
            try:
                rc, out = run(["codesign", "-dv", app], timeout=6.0)
                blob = out or ""
                if rc != 0 or "adhoc" in blob.lower():
                    add({"kind": "app_unsigned", "name": fn[:-4],
                         "path": app, "program": "", "signed": False})
                elif "Authority=Apple" in blob:
                    pass  # Apple app: installed item is enough
            except Exception:
                pass
            try:
                rc, out = run(["xattr", "-p", "com.apple.quarantine",
                                  app], timeout=3.0)
                if rc == 0 and (out or "").strip():
                    add({"kind": "app_quarantine", "name": fn[:-4],
                         "path": app, "program": "", "quarantine": True})
            except Exception:
                pass
            macos_dir = os.path.join(app, "Contents", "MacOS")
            try:
                bins = sorted(os.listdir(macos_dir))
                if bins:
                    bp = os.path.join(macos_dir, bins[0])
                    add({"kind": "app_bundle_hash", "name": fn[:-4],
                         "path": bp, "program": "",
                         "hash": _sec_file_hash(bp)})
            except OSError:
                continue
    # Browser extensions (Chrome + Safari containers)
    ext_roots = [
        os.path.join(home, "Library", "Application Support",
                     "Google", "Chrome", "Default", "Extensions"),
        os.path.join(home, "Library", "Containers",
                     "com.apple.Safari", "Data", "Library", "Safari",
                     "Extensions"),
        os.path.join(home, "Library", "Safari", "Extensions"),
    ]
    for root in ext_roots:
        try:
            for fn in sorted(os.listdir(root))[:200]:
                add({"kind": "browser_extension", "name": fn,
                     "path": os.path.join(root, fn), "program": ""})
        except OSError:
            continue
    # Kernel/system extensions + TCC snapshot (report only)
    add(_sec_cmd_item(run, "system_extensions", "sysext",
                      ["systemextensionsctl", "list"], timeout=8.0))
    tcc = os.path.join(home, "Library", "Application Support",
                       "com.apple.TCC", "TCC.db")
    if os.path.isfile(tcc):
        add({"kind": "tcc_snapshot", "name": "TCC.db", "path": tcc,
             "program": "", "hash": _sec_file_hash(tcc)})
    # Exfil signal: unknown process with high outbound bytes (nettop)
    try:
        rc, out = run(["nettop", "-P", "-L", "1", "-J", "bytes_out",
                          "-x"], timeout=10.0)
        if rc == 0:
            for ln in out.splitlines()[1:]:
                parts = ln.rsplit(",", 2)
                if len(parts) < 2:
                    continue
                try:
                    bout = int(parts[-1].strip() or 0)
                except ValueError:
                    continue
                proc = parts[0].split(".")[0]
                if bout >= 50 * 1024 * 1024 and \
                        _norm_app(proc) not in SEC_KNOWN_NETWORK_NAMES:
                    add({"kind": "exfil_suspect", "name": proc, "path": "",
                         "program": "",
                         "value": str(bout // (50 * 1024 * 1024))})
    except Exception:
        pass
    return items


# ------------------------------------------- cross-check removal gate
# Cross-Check Removal Gate (2026-12-18, Aryan: "remove to kare but
# cross check ke saath"). ALL removal paths pass through here:
# duplicates, SSD Tier-A clean, security quarantine.
CROSSCHECK_RECENT_SEC = 600
DUP_INCIDENT_MANIFESTS = ("dup-undo-20261218-192853.json",
                          "dup-undo-20261218-193407.json")


def _file_open_by_process(path: str, runner=None) -> Optional[bool]:
    """True/False, None if in-use status cannot be verified.

    None BLOCKS removal in crosscheck_removal (fail-closed): an
    unavailable lsof must never be read as "not open". On Linux
    without lsof, /proc/*/fd is scanned as an equivalent check.
    """
    run = runner or _sec_run
    try:
        rc, out = run(["lsof", "-nP", "--", path], timeout=5.0)
        if rc == 0 and len((out or "").splitlines()) > 1:
            return True
        if rc in (0, 1):
            return False
    except Exception:
        pass
    # Fallback: Linux /proc fd scan (equivalent in-use evidence).
    try:
        target = os.path.realpath(path)
        if os.path.isdir("/proc"):
            for pid in os.listdir("/proc"):
                if not pid.isdigit():
                    continue
                fd_dir = os.path.join("/proc", pid, "fd")
                try:
                    fds = os.listdir(fd_dir)
                except OSError:
                    continue
                for fd in fds:
                    try:
                        if os.path.realpath(os.path.join(
                                fd_dir, fd)) == target:
                            return True
                    except OSError:
                        continue
            return False
    except Exception:
        pass
    return None


def _protected_parent_hit(path: str, home: str = HOME) -> Optional[str]:
    p = os.path.abspath(path)
    parts = p.split(os.sep)
    if ".app" in p or "Photos Library" in p or ".photoslibrary" in p:
        return "app_or_photos_bundle"
    if p.startswith(("/System/", "/usr/", "/bin/", "/sbin/",
                     "/Library/Apple/")):
        return "system_path"
    rel = p[len(home):] if p.startswith(home + "/") else ""
    rel_parts = [x for x in rel.split("/") if x]
    if rel_parts and rel_parts[0] == "Library":
        return "library_path"
    if any(x.startswith(".") and x not in (".", "..")
           for x in rel_parts[:-1]):
        return "hidden_parent"
    cur = os.path.dirname(p)
    while cur and cur != "/" and len(cur) >= len(home):
        if _is_project_dir(cur):
            return "project_parent"
        if cur == home:
            break
        cur = os.path.dirname(cur)
    return None


def _path_identity(path: str) -> Optional[Tuple[int, int, int, int, int]]:
    try:
        st = os.lstat(path)
    except OSError:
        return None
    # Same-volume atomic rename preserves identity, mtime and size.
    return (st.st_dev, st.st_ino, st.st_mode, st.st_size, st.st_mtime_ns)


def _equal_regular_bytes(source, keeper):
    """Compare independent descriptors without following final symlinks."""
    def checked_open(path, flags):
        return os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        with open(source, "rb", opener=checked_open) as a, open(keeper, "rb", opener=checked_open) as b:
            if not all(stat.S_ISREG(os.fstat(f.fileno()).st_mode) for f in (a, b)):
                return False
            while True:
                chunk = a.read(1024 * 1024)
                if chunk != b.read(1024 * 1024):
                    return False
                if not chunk:
                    return True
    except OSError:
        return False


def crosscheck_removal(path: str, expected_size=None, expected_hash=None,
                       keep_path: Optional[str] = None,
                       scheduled_paths=(), now: Optional[float] = None,
                       home: str = HOME, scope: str = "dup",
                       hash_fn: Optional[Callable] = None,
                       open_fn: Optional[Callable] = None,
                       security_verified: bool = False,
                       security_kind: str = ""
                       ) -> Dict[str, Any]:
    """All checks must pass. Returns audit record either way.

    Security scope (v2.5): removal requires a verified-confidence
    item, and protects ~/Library, project dirs, hidden parents,
    credential stores and protected names. Sole Library exception:
    the persistence plist itself in ~/Library/LaunchAgents (or
    /Library/LaunchAgents|LaunchDaemons) for a verified item."""
    now = time.time() if now is None else now
    hash_fn = hash_fn or _sha256_file
    checks: Dict[str, Any] = {}
    def fail(reason):
        checks[reason] = False
        return {"ok": False, "skip_reason": reason, "checks": checks,
                "path": path, "keep_path": keep_path}
    # 0. Emergency-stop / safe-mode fail-closed gate. Every removal
    # path in every subsystem routes through here, so no caller can
    # bypass it by forgetting its own check.
    try:
        from sys_optimizer.core import destructive_blocked_reason
        blocked = destructive_blocked_reason()
    except Exception:
        blocked = "safety_unverified:gate_unavailable"
    checks["destructive_gate"] = blocked or "clear"
    if blocked:
        return fail("destructive_blocked:" + blocked)
    # 3. Protected cross-check (re-run at removal time)
    if scope == "dup":
        hit = _protected_parent_hit(path, home)
        if hit:
            return fail("protected:" + hit)
    elif scope == "security":
        if not security_verified:
            return fail("protected:unverified_security_removal")
        if _sec_is_credential_file(path):
            return fail("protected:credential_file")
        if _norm_app(os.path.basename(path)) in SEC_PROTECTED_NAMES:
            return fail("protected:protected_name")
        if _sec_is_apple_system(path) or _sec_is_user_app(path, home):
            return fail("protected:apple_or_user_app")
        apath = os.path.abspath(path)
        parent = os.path.dirname(apath)
        launch_plist = apath.endswith(".plist") and parent in (
            os.path.join(home, "Library", "LaunchAgents"),
            "/Library/LaunchAgents", "/Library/LaunchDaemons") \
            and security_kind in ("launch_agent", "launch_daemon")
        if not launch_plist:
            # Library / project / hidden-parent / app-bundle / system
            hit = _protected_parent_hit(path, home)
            if hit:
                return fail("protected:" + hit)
            rel_parts = _sec_rel_parts(apath, home)
            if rel_parts and rel_parts[0].startswith("."):
                return fail("protected:hidden_path")
            if os.path.isdir(apath) and _is_project_dir(apath):
                return fail("protected:project_dir")
        checks["security_verified"] = True
        checks["launch_plist_exception"] = bool(launch_plist)
    elif scope != "cache":
        return fail("unknown_removal_scope")
    checks["protected"] = True
    # 1. Identity cross-check
    if os.path.islink(path) or not os.path.exists(path):
        return fail("missing_or_symlink")
    try:
        st = os.stat(path)
    except OSError:
        return fail("stat_failed")
    if expected_size is not None and os.path.isfile(path) \
            and st.st_size != int(expected_size):
        return fail("identity_size_changed")
    digest = None
    if os.path.isfile(path):
        digest = hash_fn(path)
        if not digest:
            return fail("identity_hash_unavailable")
        if expected_hash and digest != expected_hash:
            return fail("identity_hash_changed")
    checks["identity"] = True
    checks["sha256"] = digest
    # 2. Duplicate storage actions require a distinct, regular, byte-exact
    # retained file even if the caller did not supply its own scan digest.
    if scope == "dup" and not keep_path:
        return fail("keep_copy_missing")
    if scope == "dup" and not stat.S_ISREG(st.st_mode):
        return fail("not_regular_duplicate")
    if keep_path:
        if keep_path in set(scheduled_paths or ()):
            return fail("keep_copy_scheduled")
        keep_identity = _path_identity(keep_path)
        if (not keep_identity or not stat.S_ISREG(keep_identity[2])
                or not os.access(keep_path, os.R_OK)):
            return fail("keep_copy_missing")
        if scope == "dup" and keep_identity[:2] == (st.st_dev, st.st_ino):
            return fail("keep_copy_same_file")
        keep_digest = hash_fn(keep_path)
        checks["keep_sha256"] = keep_digest
        if not keep_digest:
            return fail("keep_copy_hash_unavailable")
        if (expected_hash and keep_digest != expected_hash) or (scope == "dup" and digest != keep_digest):
            return fail("keep_copy_hash_mismatch")
        if scope == "dup" and not _equal_regular_bytes(path, keep_path):
            return fail("keep_copy_bytes_unverified")
        if _path_identity(keep_path) != keep_identity:
            return fail("keep_copy_changed")
        checks["keep_copy"] = True
    # 4. In-use cross-check
    if now - st.st_mtime < CROSSCHECK_RECENT_SEC and scope == "dup":
        return fail("recently_modified")
    try:
        is_open = open_fn(path) if open_fn else _file_open_by_process(path)
    except Exception:
        is_open = None
    checks["open_check"] = ("unavailable" if is_open is None
                            else not is_open)
    if is_open is None:
        return fail("open_check_unavailable")
    if is_open:
        return fail("open_by_process")
    checks["in_use"] = True
    # 5. Second-scan confirm = immediate re-verify pass
    if os.path.isfile(path) and digest:
        if hash_fn(path) != digest:
            return fail("second_scan_mismatch")
    identity = (st.st_dev, st.st_ino, st.st_mode, st.st_size, st.st_mtime_ns)
    if _path_identity(path) != identity:
        return fail("identity_changed")
    if scope == "dup" and _path_identity(keep_path) != keep_identity:
        return fail("keep_copy_changed")
    checks["second_scan"] = True
    return {"ok": True, "skip_reason": None, "checks": checks,
            "path": path, "keep_path": keep_path, "sha256": digest,
            "file_identity": identity}


def crosscheck_postcheck(trash_dest: str, original: str,
                         keep_path: Optional[str] = None,
                         expected_identity=None, expected_hash=None,
                         keep_hash=None, hash_fn=None, rollback_move=None) -> Dict[str, Any]:
    """Verify the actual staged entry and never overwrite a live original."""
    hash_fn = hash_fn or _sha256_file
    staged_identity = _path_identity(trash_dest)
    trash_ok = staged_identity is not None and not stat.S_ISLNK(staged_identity[2])
    original_gone = not os.path.lexists(original)
    identity_ok = trash_ok and (expected_identity is None or
                                staged_identity == expected_identity)
    content_ok = trash_ok and (not expected_hash or
                               hash_fn(trash_dest) == expected_hash)
    keep_ok = keep_path is None or (
        os.path.isfile(keep_path) and not os.path.islink(keep_path) and
        (not keep_hash or hash_fn(keep_path) == keep_hash))
    if original_gone and identity_ok and content_ok and keep_ok:
        return {"ok": True, "restored": False}
    restored = False
    if identity_ok and content_ok and original_gone:
        try:
            # An original parent disappearing is an unexpected path change.
            # Do not recreate it or replace a new original.
            if (os.path.isdir(os.path.dirname(original)) and
                    _path_identity(trash_dest) == staged_identity):
                (rollback_move or _rename_dup_restore_exclusive)(trash_dest, original)
                restored = (_path_identity(original) == staged_identity and
                            not os.path.lexists(trash_dest) and
                            (not expected_hash or hash_fn(original) == expected_hash))
        except OSError:
            restored = False
    return {"ok": False, "restored": restored, "original_gone": original_gone,
            "trash_exists": trash_ok, "keep_exists": keep_ok,
            "identity_ok": identity_ok, "content_ok": content_ok}


def _rename_dup_restore_exclusive(src: str, dst: str, *, dir_fds=None) -> None:
    """Restore on the same volume without replacing a destination entry.

    Python's POSIX os.rename and shutil.move may replace a file that appears
    between checking and moving. Never fall back to either of them here.
    """
    import ctypes
    import errno
    import sys

    libc = ctypes.CDLL(None, use_errno=True)
    try:
        if dir_fds is not None:
            # Darwin XNU syscalls.master: renameatx_np(fromfd, from, tofd, to, flags).
            # Anchoring filenames avoids following an exchanged destination parent.
            if sys.platform == "darwin":
                rename, flags = libc.renameatx_np, 0x00000004
            elif sys.platform.startswith("linux"):
                rename, flags = libc.renameat2, 1
            else:
                raise AttributeError("exclusive directory-relative rename unsupported")
            rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
            args = (dir_fds[0], os.fsencode(os.path.basename(src)), dir_fds[1], os.fsencode(os.path.basename(dst)), flags)
        elif sys.platform == "darwin":
            rename = libc.renamex_np
            rename.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint]
            args = (os.fsencode(src), os.fsencode(dst), 0x00000004)  # RENAME_EXCL
        elif sys.platform.startswith("linux"):
            rename = libc.renameat2
            rename.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int,
                               ctypes.c_char_p, ctypes.c_uint]
            args = (-100, os.fsencode(src), -100, os.fsencode(dst), 1)
            # Linux AT_FDCWD and RENAME_NOREPLACE.
        else:
            raise AttributeError("exclusive rename not available")
    except AttributeError as exc:
        raise OSError(errno.ENOTSUP, "Exclusive restore is not supported", dst) from exc
    rename.restype = ctypes.c_int
    if rename(*args) != 0:
        error = ctypes.get_errno() or errno.EIO
        raise OSError(error, os.strerror(error), dst)


def restore_selected_dup_batch(batch, *, home=HOME, confirm=False, cfg=None):
    """Read-only by default. One app-owned committed exact-copy batch, never a supplied path."""
    empty = {"ok": False, "dry_run": not confirm, "restored": [], "actions": [], "pending": 0}
    def stop(why, **extra):
        return dict(empty, reason=why, **extra)
    if not isinstance(batch, str) or not DUP_BATCH_NAME.fullmatch(batch):
        return stop("invalid_batch_id")
    undo_dir = os.path.join(home, ".local", "share", "sys-optimizer", "dev-cache-undo")
    trash = os.path.join(home, ".Trash")
    path = os.path.join(undo_dir, batch)
    if not _clean_dup_path(path, home) or not _clean_dup_path(os.path.join(trash,"item"), home):
        return stop("batch_scope_unverified")
    try:
        folder = os.lstat(undo_dir)
        if not stat.S_ISDIR(folder.st_mode) or folder.st_uid != os.getuid() or folder.st_mode & 0o022:
            return stop("batch_directory_unverified")
        try:
            os.lstat(os.path.join(undo_dir, DUP_STAGE_PENDING))
        except FileNotFoundError:
            pass
        else:
            return stop("staging_journal_unsettled")
        receipt_stat = os.lstat(path)
        if not stat.S_ISREG(receipt_stat.st_mode) or receipt_stat.st_nlink != 1:
            return stop("batch_receipt_aliased_or_unverified")
        data = _read_dup_intent(path, home, trash)
        if (data.get("stage_status") != "verified" or batch != "dup-undo-" + data["batch"] + ".json"):
            return stop("batch_not_committed")
        plans = {row["from"]: row for row in data["planned"]}
        moved, expected = data.get("moved"), data.get("restore_expected")
        if not isinstance(moved, list) or not isinstance(expected, dict) or len(expected) != len(moved):
            return stop("batch_receipt_unverified")
        seen = set()
        for index, row in enumerate(moved):
            known = plans.get(row["from"]) if isinstance(row, dict) and isinstance(row.get("from"),str) else None
            if (not known or row["from"] in seen or expected.get(str(index)) != known.get("file_identity")
                    or any(row.get(k) != v for k,v in known.items())
                    or (row.get("postcheck") or {}).get("ok") is not True):
                return stop("batch_receipt_unverified")
            seen.add(row["from"])
        for src, known in plans.items():
            if (src not in seen and _path_identity(known["to"]) == tuple(known["file_identity"])):
                return stop("batch_receipt_unverified")
    except (OSError, TypeError, ValueError, KeyError):
        return stop("batch_scope_or_receipt_unverified")

    def inspect(row):
        orig, staged = row["from"], row["to"]
        expected_id = tuple(row["file_identity"])
        if (not _clean_dup_path(orig, home) or not _clean_dup_path(staged, trash)
                or _protected_parent_hit(orig, home)
                or _dup_parent_identity(orig) != row["original_parent"]
                or _dup_parent_identity(staged) != row["trash_parent"]):
            return "parent_directory_changed"
        if _path_identity(orig) == expected_id and not os.path.lexists(staged) and _sha256_file(orig) == row["sha256"]:
            return "at_original"
        if os.path.lexists(orig):
            return "original_occupied"
        if _path_identity(staged) != expected_id or _sha256_file(staged) != row["sha256"]:
            return "staged_item_unverified"
        return "eligible"

    states = [inspect(row) for row in moved]
    blocked = [{"index": i, "reason": st} for i,st in enumerate(states) if st not in ("eligible","at_original")]
    ready = [i for i,st in enumerate(states) if st == "eligible"]
    out = dict(empty, batch=batch, restored=[], blocked=blocked, eligible=len(ready), pending=len(blocked)+len(ready),
               at_original=states.count("at_original"))
    if blocked:
        return dict(out, reason="batch_incomplete")
    if not confirm:
        return dict(out, ok=True, reason="batch_preview")
    from sys_optimizer import hardening
    if os.path.lexists(hardening.JOURNAL_FILE) or _duplicate_restore_blocked(cfg):
        return dict(out, reason="recovery_or_safety_gate")
    if data.get("selected_undo",{}).get("state") == "complete" and not ready:
        # The receipt rename may be visible even when its final directory
        # barrier failed. A confirmed retry must repair that barrier; the
        # preceding preview branch deliberately performs no writes or fsync.
        try:
            _sync_dup_move_directories(moved,trash)
            _fsync_folder(undo_dir)
        except OSError as exc:
            return dict(out, reason="batch_restore_unconfirmed", error=str(exc))
        return dict(out, ok=True, reason="already_restored")
    try:
        # The known exact file identities are preserved through every status
        # write, so interrupted user-approved undo is safely retryable.
        data["selected_undo"] = {"state":"in_progress", "epoch":int(time.time())}
        _write_cache_undo(path, data)
        _fsync_folder(undo_dir)
        for i in ready:
            row = moved[i]
            if _duplicate_restore_blocked(cfg) or inspect(row) != "eligible":
                raise ValueError("restore_recheck_failed")
            _bound_dup_rename(row["to"],row["from"],row["trash_parent"],row["original_parent"],trash,home)
            if inspect(row) != "at_original":
                raise ValueError("restore_unverified")
            out["restored"].append({"from":row["from"],"to":row["to"]})
        if any(inspect(row) != "at_original" for row in moved):
            raise ValueError("restore_unverified")
        _sync_dup_move_directories(moved,trash)
        data["selected_undo"] = {"state":"complete", "epoch":int(time.time()),"confirmed_at_original":len(moved)}
        _write_cache_undo(path,data)
        _fsync_folder(undo_dir)
    except (OSError,ValueError,TypeError) as exc:
        return dict(out, reason="batch_restore_unconfirmed", error=str(exc))
    return dict(out, ok=True, reason="restored", pending=0, actions=(
        ["dup_restore:{}files".format(len(out["restored"]))] if out["restored"] else []))


def restore_dup_manifest(manifest_path: str,
                         notify_fn: Optional[Callable] = None,
                         dry_run: bool = False, home: str = HOME, cfg=None
                         ) -> Dict[str, Any]:
    """Legacy incident recovery; generated batch receipts always use strict scope."""
    manifest_path = os.path.abspath(manifest_path)
    name = os.path.basename(manifest_path)
    if DUP_BATCH_NAME.fullmatch(name):
        if manifest_path != os.path.join(home,".local","share","sys-optimizer","dev-cache-undo",name):
            return {"ok":False,"reason":"batch_scope_unverified","restored":[],"actions":[],"pending":0}
        return restore_selected_dup_batch(name,home=home,confirm=not dry_run,cfg=cfg)
    empty = {"restored": [], "reconciled": [], "skipped": [], "actions": []}
    try:
        if not stat.S_ISREG(os.lstat(manifest_path).st_mode):
            raise ValueError("manifest is not a regular file")
        with open(manifest_path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return {"ok": False, "reason": "manifest_unreadable", **empty}
    if not isinstance(data, dict):
        return {"ok": False, "reason": "manifest_invalid", **empty}
    if data.get("format") == DUP_STAGE_FORMAT:  # renamed receipts cannot opt into the legacy route
        return {"ok": False, "reason": "batch_scope_unverified", **empty}
    history = data.get("restore_result")
    history = history if isinstance(history, dict) else {}
    prior_restored = history.get("restored", [])
    prior_skipped = history.get("skipped", [])
    if not isinstance(prior_restored, list) or not isinstance(prior_skipped, list):
        return {"ok": False, "reason": "manifest_invalid", **empty}
    if data.get("restored_epoch"):
        return {"ok": True, "complete": not prior_skipped, "pending": 0,
                "reason": "already_restored", "previous_skips": len(prior_skipped), **empty}
    entries = data.get("moved", [])
    if not isinstance(entries, list):
        return {"ok": False, "reason": "manifest_invalid", **empty}
    pending = data.get("restore_pending", list(range(len(entries))))
    if (not isinstance(pending, list) or
            any(type(idx) is not int or not 0 <= idx < len(entries) for idx in pending)
            or len(set(pending)) != len(pending)):
        return {"ok": False, "reason": "manifest_invalid", **empty}

    expected = data.get("restore_expected", {})
    if not isinstance(expected, dict) or any(
            not isinstance(parts, list) or len(parts) != 5 or
            not all(type(component) is int for component in parts)
            for parts in expected.values()):
        return {"ok": False, "reason": "manifest_invalid", **empty}
    if dry_run:
        # Pending means entries to *check*, not a promise that they can all be moved.
        return {"ok": True, "pending": len(pending), "dry_run": True,
                "reason": "would_check_pending", **empty}

    # Persist evidence BEFORE the first rename, not after. When the final
    # journal write is interrupted, a retry compares both paths to this
    # immutable pre-move identity instead of guessing that a move happened.
    for idx in pending:
        entry = entries[idx]
        src = entry.get("to") if isinstance(entry, dict) else None
        if str(idx) in expected or not isinstance(src, str) or not src or chr(0) in src:
            continue
        seen = _path_identity(src)
        if seen and (stat.S_ISREG(seen[2]) or stat.S_ISDIR(seen[2])):
            expected[str(idx)] = list(seen)
    data["restore_expected"] = expected
    data["restore_pending"] = pending
    try:
        _write_cache_undo(manifest_path, data)
    except OSError:
        return {"ok": False, "reason": "manifest_update_failed",
                "phase": "before_restore", "pending": len(pending), **empty}

    restored, reconciled, skipped, retry_entries, retryable = [], [], [], [], []

    def queue_retry(idx: int, dst: str, reason: str, error=None) -> None:
        retry_entries.append(idx)
        item = {"from": dst, "reason": reason}
        if error is not None:
            item["error"] = str(error)
        retryable.append(item)

    for idx in pending:
        entry = entries[idx]
        src = entry.get("to") if isinstance(entry, dict) else None
        dst = entry.get("from") if isinstance(entry, dict) else None
        if not all(isinstance(path, str) and path and chr(0) not in path
                   for path in (src, dst)):
            skipped.append({"from": dst if isinstance(dst, str) else None,
                            "reason": "bad_entry"})
            continue
        evidence = expected.get(str(idx))
        recorded = tuple(evidence) if evidence is not None else None
        try:
            staged = os.lstat(src)
        except FileNotFoundError:
            if recorded is not None:
                if _path_identity(dst) == recorded:
                    reconciled.append({"from": dst, "to": src})
                else:
                    queue_retry(idx, dst, "previous_move_unverified")
            else:
                skipped.append({"from": dst, "reason": "original_exists"
                                if os.path.lexists(dst) else "trash_missing"})
            continue
        except OSError as exc:
            queue_retry(idx, dst, "move_failed", exc)
            continue
        if not (stat.S_ISREG(staged.st_mode) or stat.S_ISDIR(staged.st_mode)):
            if recorded is not None:
                queue_retry(idx, dst, "staged_identity_changed")
            else:
                skipped.append({"from": dst, "reason": "unsupported_staged_type"})
            continue
        if recorded is None or _path_identity(src) != recorded:
            queue_retry(idx, dst, "staged_identity_changed")
            continue
        if os.path.lexists(dst):
            skipped.append({"from": dst, "reason": "original_exists"})
            continue
        try:
            os.makedirs(os.path.dirname(dst) or ".", exist_ok=True)
            if _path_identity(src) != recorded:
                queue_retry(idx, dst, "staged_identity_changed")
                continue
            try:
                _rename_dup_restore_exclusive(src, dst)
            except FileExistsError:
                skipped.append({"from": dst, "reason": "original_exists"})
                continue
            if _path_identity(dst) != recorded or os.path.lexists(src):
                queue_retry(idx, dst, "previous_move_unverified")
                continue
        except OSError as exc:
            queue_retry(idx, dst, "move_failed", exc)
            continue
        restored.append({"from": dst, "to": src})

    data["restore_pending"] = retry_entries
    data["restore_expected"] = {str(i): expected[str(i)] for i in retry_entries if str(i) in expected}
    data["restore_result"] = {
        "restored": prior_restored + restored + reconciled,
        "skipped": prior_skipped + skipped,
        "retryable": retryable,
    }
    if not retry_entries:
        data["restored_epoch"] = int(time.time())
    result = {"restored": restored, "reconciled": reconciled, "skipped": skipped + retryable,
              "pending": len(retry_entries),
              "actions": ["dup_restore:{}files".format(len(restored))] if restored else []}
    try:
        _write_cache_undo(manifest_path, data)
    except OSError:
        return {"ok": False, "reason": "manifest_update_failed",
                **result, "phase": "after_restore", "pending": len(pending)}
    if restored and notify_fn:
        notify_fn("Orbit",
                  "Duplicate scan wali {} files wapas rakh di.".format(
                      len(restored)))
    return {"ok": not retry_entries, "complete": not (prior_skipped or skipped or retry_entries),
            "reason": ("partial_restore" if retry_entries else
                       "complete_with_skips" if prior_skipped or skipped else "restored"),
            **result}


def dup_restore_cycle(undo_dir: str = UNDO_DIR,
                      notify_fn: Optional[Callable] = None,
                      dry_run: bool = False, home: str = HOME, trash_dir=None
                      ) -> Dict[str, Any]:
    """Preview/restore known incident manifests; distinguish skipped from complete."""
    actions, results = [], []
    ok = True
    stage = recover_pending_dup_stage(undo_dir=undo_dir, home=home, trash_dir=trash_dir, dry_run=dry_run)
    if stage["reason"] != "no_pending":
        results.append({"manifest": DUP_STAGE_PENDING, "result": stage})
        actions.extend(stage["actions"])
        ok = stage["ok"]
    for name in DUP_INCIDENT_MANIFESTS:
        path = os.path.join(undo_dir, name)
        try:
            os.lstat(path)
        except FileNotFoundError:
            continue
        except OSError:
            r = {"ok": False, "reason": "manifest_unreadable", "actions": []}
        else:
            r = restore_dup_manifest(path, notify_fn=notify_fn, dry_run=dry_run)
        results.append({"manifest": name, "result": r})
        actions.extend(r.get("actions") or [])
        if not r.get("ok") or r.get("complete") is False:
            ok = False
    return {"ok": ok, "ran": not dry_run, "dry_run": dry_run,
            "results": results, "actions": actions}
