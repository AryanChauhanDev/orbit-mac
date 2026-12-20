"""One path-free observation of an existing scheduled exact-copy evaluation.

The move journal remains authoritative for stage/undo. This bounded local
view is neither an instruction, an undo readiness check, nor a measurement
of physical space reclaimed.
"""
import json
import os
import re
import sqlite3
import time

from sys_optimizer.core import set_cached
from sys_optimizer.perf_plus import (DUP_BATCH_NAME, DUP_INTERVAL_SEC,
                                     DUP_MAX_BYTES_PER_RUN, DUP_MAX_FILES_PER_RUN)

_KEY = "orbit_exact_duplicate_stage_v1"
_TTL_SEC = 4 * DUP_INTERVAL_SEC
_MAX_JSON_BYTES = 2048
_SCOPE = "scheduled_exact_copy_staging"
_REASONS = {
    "no_plan": {"no_exact_plan"},
    "planned": {"first_evaluation", "report_only"},
    "blocked": {"safety_gate", "journal_not_ready", "journal_prepare_failed", "entries_not_staged"},
    "pending": {"postcheck_failed_recovery_pending", "stage_move_unresolved", "final_journal_unconfirmed"},
    "staged": {"journal_verified"},
}
_FIELDS = {"schema", "scope", "epoch", "outcome", "reason", "planned_files", "planned_bytes",
           "committed_files", "committed_bytes", "observed_uncommitted_files",
           "observed_uncommitted_bytes", "reported_skips", "undo_batch",
           "marker_cleanup_pending", "capacity_gained_bytes"}


_WALK_STATES = {"walk_returned", "walk_deadline", "home_list_unavailable", "walk_not_recorded"}
_SCAN_FLAGS = {"read_error_seen", "hash_unavailable"}


def _valid_scan_notes(notes):
    # Exactly one termination observation; no raw path, exception or free text.
    if (not isinstance(notes, list) or not 1 <= len(notes) <= 3
            or any(type(item) is not str for item in notes)):
        return False
    flags = set(notes)
    if (notes != sorted(flags) or len(flags & _WALK_STATES) != 1
            or flags - _WALK_STATES - _SCAN_FLAGS):
        return False
    if "home_list_unavailable" in flags and len(flags) != 1:
        return False
    return not ("walk_not_recorded" in flags and "read_error_seen" in flags)


def _pair(count, size):
    return (type(count) is int and type(size) is int
            and 0 <= count <= DUP_MAX_FILES_PER_RUN
            and count <= size <= DUP_MAX_BYTES_PER_RUN
            and (size != 0 if count else size == 0))


def _valid(receipt, now):
    if not isinstance(receipt, dict) or type(receipt.get("schema")) is not int:
        return False
    schema = receipt["schema"]
    if schema == 1:
        if set(receipt) != _FIELDS:
            return False  # historical receipts never measured discovery coverage
    elif schema == 2:
        if set(receipt) != _FIELDS | {"scan_observations"} or not _valid_scan_notes(receipt["scan_observations"]):
            return False
    else:
        return False
    epoch = receipt["epoch"]
    if (receipt["scope"] != _SCOPE
            or type(epoch) is not int or not 0 < epoch <= now <= epoch + _TTL_SEC
            or receipt["capacity_gained_bytes"] is not None):
        return False
    outcome, reason = receipt["outcome"], receipt["reason"]
    if (type(outcome) is not str or type(reason) is not str
            or reason not in _REASONS.get(outcome, ())):
        return False
    files, size = receipt["planned_files"], receipt["planned_bytes"]
    if schema == 2 and "home_list_unavailable" in receipt["scan_observations"] and files != 0:
        return False
    committed, csize = receipt["committed_files"], receipt["committed_bytes"]
    observed, osize = receipt["observed_uncommitted_files"], receipt["observed_uncommitted_bytes"]
    skips, batch, marker = (receipt[k] for k in ("reported_skips", "undo_batch", "marker_cleanup_pending"))
    if (not _pair(files, size) or not _pair(observed, osize)
            or type(skips) is not int or not 0 <= skips <= files
            or observed + skips > files or osize > size or type(marker) is not bool):
        return False
    if outcome == "pending":
        return files > 0 and committed is None and csize is None and batch is None and not marker
    if not _pair(committed, csize) or committed + skips > files or csize > size or observed or osize:
        return False
    if outcome == "staged":
        return (committed > 0 and type(batch) is str and bool(DUP_BATCH_NAME.fullmatch(batch)))
    if committed or csize or batch is not None or marker:
        return False
    if outcome == "no_plan":
        return files == skips == 0
    if outcome == "planned":
        return files > 0 and skips == 0
    return files > 0 and (reason != "entries_not_staged" or skips > 0)


def from_scheduled_cycle(result, epoch):
    """Project only the result from the existing locked writer, not legacy tokens."""
    if (not isinstance(result, dict) or result.get("ran") is not True
            or type(epoch) is not int or epoch <= 0 or result.get("dry_run") is not False):
        return None
    plan = result.get("exact_remove")
    if not isinstance(plan, list) or len(plan) > DUP_MAX_FILES_PER_RUN:
        return None
    sources = {}
    for item in plan:
        if not isinstance(item, dict):
            return None
        key, size, content = item.get("path"), item.get("size_bytes"), item.get("sha256")
        if (type(key) is not str or not key or key in sources or not _pair(1, size)
                or type(content) is not str or not re.fullmatch("[0-9a-f]{64}", content)):
            return None
        sources[key] = (size, content)
    files, size = len(sources), sum(x[0] for x in sources.values())
    if type(result.get("exact_bytes")) is not int or result["exact_bytes"] != size or not _pair(files, size):
        return None
    notes = result.get("scan_observations", ["walk_not_recorded"])
    if not _valid_scan_notes(notes) or (files and "home_list_unavailable" in notes):
        return None
    out = {"schema": 2, "scope": _SCOPE, "epoch": epoch, "scan_observations": list(notes),
           "planned_files": files, "planned_bytes": size, "reported_skips": 0,
           "committed_files": 0, "committed_bytes": 0, "undo_batch": None,
           "observed_uncommitted_files": 0, "observed_uncommitted_bytes": 0,
           "marker_cleanup_pending": False, "capacity_gained_bytes": None}
    if (not files or result.get("report_only") is True) and (
            type(result.get("staged_bytes")) is not int or result["staged_bytes"] != 0
            or result.get("moved") or result.get("undo_batch") or result.get("journal_complete")):
        return None
    if not files:
        out.update(outcome="no_plan", reason="no_exact_plan")
    elif result.get("report_only") is True:
        if result.get("stage_safety_blocked") is True:
            out.update(outcome="blocked", reason="safety_gate")
        else:
            out.update(outcome="planned", reason="first_evaluation" if result.get("first_run_report_only") is True else "report_only")
    elif result.get("report_only") is False:
        moved, skips = result.get("moved"), result.get("crosscheck_skips")
        if not isinstance(moved, list) or not isinstance(skips, list) or len(moved) + len(skips) > files:
            return None
        bytes_moved, seen = 0, set()
        for item in moved:
            postcheck = item.get("postcheck") if isinstance(item, dict) else None
            if (not isinstance(postcheck, dict) or postcheck.get("ok") is not True
                    or postcheck.get("restored") is not False or item.get("kind") != "exact"):
                return None
            key, nbytes = item.get("from"), item.get("size_bytes")
            if (type(key) is not str or key in seen or not _pair(1, nbytes)
                    or sources.get(key) != (nbytes, item.get("sha256"))):
                return None
            seen.add(key)
            bytes_moved += nbytes
        if type(result.get("staged_bytes")) is not int or result["staged_bytes"] != bytes_moved:
            return None
        for skip in skips:
            key = skip.get("path") if isinstance(skip, dict) else None
            if type(key) is not str or key not in sources or key in seen:
                return None
            seen.add(key)
        out["reported_skips"] = len(skips)
        if (type(result.get("committed_staged_bytes")) is not int
                or type(result.get("journal_complete")) is not bool):
            return None
        if result.get("ok") is True and moved:
            batch, marker = result.get("undo_batch"), result.get("marker_cleanup_verified")
            actions, manifest = result.get("actions"), result.get("undo_manifest")
            if (result.get("journal_complete") is not True
                    or result["committed_staged_bytes"] != bytes_moved
                    or type(batch) is not str or not DUP_BATCH_NAME.fullmatch(batch)
                    or type(manifest) is not str or not os.path.isabs(manifest)
                    or os.path.basename(manifest) != batch
                    or type(marker) is not bool or not isinstance(actions, list)
                    or f"dup_staged:exact:{len(moved)}files:{bytes_moved}bytes" not in actions
                    or "dup_undo_batch:" + batch not in actions):
                return None
            out.update(outcome="staged", reason="journal_verified",
                       committed_files=len(moved), committed_bytes=bytes_moved,
                       undo_batch=batch, marker_cleanup_pending=not marker)
        elif result["committed_staged_bytes"]:
            return None
        elif result.get("ok") is True:
            out.update(outcome="blocked", reason="entries_not_staged")
        elif (result.get("ok") is False and result.get("journal_complete") is False
              and not result.get("undo_batch")):
            why = result.get("reason")
            if type(why) is str and why in _REASONS["pending"]:
                out.update(outcome="pending", reason=why, committed_files=None, committed_bytes=None,
                           observed_uncommitted_files=len(moved), observed_uncommitted_bytes=bytes_moved)
            elif not moved and why in ("stage_journal_pending_or_unverified", "stage_journal_prepare_failed"):
                out.update(outcome="blocked", reason=("journal_not_ready" if why ==
                           "stage_journal_pending_or_unverified" else "journal_prepare_failed"))
            else:
                return None
        else:
            return None
    else:
        return None
    return out if _valid(out, epoch) else None


def public_view(view, now=None):
    """Return only normalized evidence; missing/malformed never turns into zero."""
    unavailable = {"kind": "unavailable"}
    if not isinstance(view, dict) or view.get("origin") not in ("current_cycle", "local_readback"):
        return unavailable
    receipt = view.get("receipt")
    now = int(time.time()) if now is None else now
    if not _valid(receipt, now):
        return unavailable
    return {"kind": "observed", "origin": view["origin"],
            "age": "historical" if now - receipt["epoch"] >= DUP_INTERVAL_SEC else "recent",
            "receipt": dict(receipt)}


def store_locked(conn, receipt):
    """The existing scheduled CLI writer/transaction owns this one replacement."""
    if _valid(receipt, int(time.time())):
        set_cached(conn, _KEY, _TTL_SEC, receipt, now=receipt["epoch"])


def _strict_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("ambiguous duplicate evidence")
        obj[key] = value
    return obj


def read_retained(conn, now=None):
    """Read only this key from the existing connection; no scanning or mutation."""
    if conn is not None:
        try:
            row = conn.execute(
                "SELECT updated_ts, payload_json FROM kv_cache WHERE key = ? "
                "AND typeof(payload_json) = 'text' AND length(CAST(payload_json AS BLOB)) <= ?",
                (_KEY, _MAX_JSON_BYTES)).fetchone()
            if row:
                saved = json.loads(row[1], object_pairs_hook=_strict_object)
                if isinstance(saved, dict) and type(row[0]) is int and row[0] == saved.get("epoch"):
                    return public_view({"origin": "local_readback", "receipt": saved}, now)
        except (sqlite3.Error, OSError, ValueError, TypeError, IndexError, OverflowError, RecursionError):
            pass
    return {"kind": "unavailable"}
