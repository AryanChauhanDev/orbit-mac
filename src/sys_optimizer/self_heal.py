"""Allowlisted, cooldown-guarded, reversible self-healing engine with Class A/B/C policy and effectiveness tracking."""

import json
import math
import os
import shutil
import sqlite3
import time
from typing import Any, Dict, List, Optional

from sys_optimizer.approvals import _check_policy_block, mark_approval_executed, queue_approval
from sys_optimizer.core import (
    HOME,
    LAUNCHAGENT_LABEL,
    LAUNCHAGENT_PLIST,
    LOCAL_BIN,
    QUARANTINE_DIR,
    format_bytes,
    record_cleanup_event,
    ro_query,
    run_cmd,
)
from sys_optimizer.dev_env import get_launchagent_status, perform_colima_idle_check
from sys_optimizer.resources import perform_orphan_sweep
from sys_optimizer.storage import _rotate_owned_log, is_path_in_use_or_socket, perform_heavy_cleanup, scan_dir_stats

CLASS_A_RULES = (
    "stale_colima_artifacts",
    "stale_lima_tmp",
    "broken_local_bin_symlinks",
    "oversized_pglogs",
    "orphan_process_sweep",
    "gated_temp_log_cache_cleanup",
)

CLASS_B_RULES = (
    "launchagent_reload",
    "xcode_derived_data_prune",
    "security_accept_baseline_proposal",
)

ALLOWLISTED_RULES = CLASS_A_RULES + CLASS_B_RULES

RULE_RISK_CLASS: Dict[str, str] = {
    **{r: "A" for r in CLASS_A_RULES},
    **{r: "B" for r in CLASS_B_RULES},
}

CLASS_C_BLOCKED_RULES = (
    "sudo_escalation",
    "sip_disable",
    "gatekeeper_disable",
    "filevault_modify",
    "protected_path_delete",
    "tcc_database_read",
)

MAX_RULE_RUNS_PER_HOUR = 3


def _rule_circuit_open(conn, rule_id: str, now: int, *, dry_run: bool) -> Optional[bool]:
    """None means history is unavailable. Only previews can run without a writer."""
    if conn is None:
        return False if dry_run else None
    try:
        if not dry_run:
            # Acquire the writer before counting. These zero-row statements
            # check both journal schemas without inserting a test record.
            conn.execute("""
                INSERT INTO cleanup_events
                (epoch, ts_iso, source, rule_id, action, target, bytes_reclaimed, status, detail_json)
                SELECT 0, '', '', '', '', '', 0, '', '' WHERE 0
            """)
            conn.execute("""
                INSERT INTO effectiveness_log
                (epoch, rule_id, action, pre_metric_json, post_metric_json, delta_summary, bytes_reclaimed)
                SELECT 0, '', '', '', '', '', 0 WHERE 0
            """)
        count = conn.execute(
            """
            SELECT COUNT(*) FROM cleanup_events
            WHERE source = 'self_heal' AND rule_id = ? AND status IN ('applied', 'partial', 'unverified') AND epoch >= ?
            """,
            (rule_id, now - 3600),
        ).fetchone()[0]
        return count >= MAX_RULE_RUNS_PER_HOUR
    except sqlite3.Error:
        return None


def capture_effect_metrics(
    telemetry: Optional[Dict[str, Any]] = None,
    reclaimable_bytes: Optional[int] = None,
    refresh_telemetry: bool = False,
    cfg: Optional[Dict[str, int]] = None,
) -> Dict[str, Any]:
    """Capture normalized pre/post metrics (`free_pct`, `vm_pressure`, `swap_used_bytes`, `cpu_load`, `reclaimable_bytes`)."""
    tel = telemetry
    if refresh_telemetry or tel is None:
        from sys_optimizer.core import load_config
        from sys_optimizer.telemetry import collect_fast_telemetry

        tel = collect_fast_telemetry(cfg or load_config())

    mem = tel.get("memory") or {}
    cpu = tel.get("cpu") or {}
    if reclaimable_bytes is None:
        from sys_optimizer.storage import collect_cache_sizes

        sto = collect_cache_sizes(force_live=refresh_telemetry)
        reclaim_b = sto.get("total_reclaimable_bytes")
    else:
        reclaim_b = int(reclaimable_bytes)

    def observed(value, acquired=True):
        if acquired is True and type(value) in (float, int) and math.isfinite(value) and value >= 0:
            return value
        return None

    free = observed(mem.get("free_pct"))
    pressure = observed(mem.get("vm_pressure_level"))
    load = observed(cpu.get("load_1m"), cpu.get("load_avg_acquired", True))
    return {
        "free_pct": free if free is not None and free <= 100 else None,
        "vm_pressure": pressure if pressure in (1, 2, 4) else None,
        "swap_used_bytes": observed(mem.get("swap_used_bytes"), mem.get("swap_used_acquired", True)),
        "cpu_load": round(load, 3) if load is not None else None,
        "reclaimable_bytes": observed(reclaim_b),
    }


def record_effectiveness(
    conn: Optional[sqlite3.Connection],
    rule_id: str,
    action: str,
    pre_metrics: Dict[str, Any],
    post_metrics: Dict[str, Any],
    elapsed_ms: float,
    bytes_reclaimed: int = 0,
    epoch: Optional[int] = None,
) -> Optional[int]:
    """Persist pre/post impact deltas into SQLite `effectiveness_log`."""
    if conn is None:
        return None
    ep = int(time.time()) if epoch is None else int(epoch)
    post_payload = dict(post_metrics)
    post_payload["elapsed_ms"] = round(float(elapsed_ms), 2)

    def delta(key, spec, unit=""):
        before, after = pre_metrics.get(key), post_metrics.get(key)
        if not all(type(v) in (int, float) for v in (before, after)):
            return "n/a"
        return format(after - before, spec) + unit

    delta_summary = (
        f"free_pct:{delta('free_pct', '+.1f', '%')}, swap:{delta('swap_used_bytes', '+', 'B')}, "
        f"load:{delta('cpu_load', '+.2f')}, reclaimable:{delta('reclaimable_bytes', '+', 'B')}, "
        f"logical removal:{format_bytes(bytes_reclaimed)}, elapsed:{post_payload['elapsed_ms']}ms"
    )
    try:
        cur = conn.execute(
            """
            INSERT INTO effectiveness_log(
                epoch, rule_id, action, pre_metric_json, post_metric_json, delta_summary, bytes_reclaimed
            ) VALUES(?, ?, ?, ?, ?, ?, ?)
            """,
            (
                ep,
                str(rule_id),
                str(action),
                json.dumps(pre_metrics, separators=(",", ":")),
                json.dumps(post_payload, separators=(",", ":")),
                delta_summary,
                int(bytes_reclaimed),
            ),
        )
        return cur.lastrowid
    except sqlite3.OperationalError:
        return None


def collect_effectiveness(
    ro_conn: Optional[sqlite3.Connection] = None,
    limit: int = 25,
) -> Dict[str, Any]:
    """Read effectiveness_log entries and compute aggregate self-heal/clean impact metrics."""
    rows = ro_query(
        ro_conn,
        """
        SELECT id, epoch, rule_id, action, pre_metric_json, post_metric_json, delta_summary, bytes_reclaimed
        FROM effectiveness_log
        ORDER BY epoch DESC, id DESC
        LIMIT ?
        """,
        (max(1, int(limit)),),
    )

    entries: List[Dict[str, Any]] = []
    total_reclaimed = 0
    elapsed_vals: List[float] = []
    by_rule: Dict[str, Dict[str, Any]] = {}

    for r in rows:
        try:
            pre_m = json.loads(r["pre_metric_json"] or "{}")
        except ValueError:
            pre_m = {}
        try:
            post_m = json.loads(r["post_metric_json"] or "{}")
        except ValueError:
            post_m = {}
        b_rec = int(r["bytes_reclaimed"] or 0)
        total_reclaimed += b_rec
        el = post_m.get("elapsed_ms")
        if isinstance(el, (int, float)):
            elapsed_vals.append(float(el))

        rule = str(r["rule_id"])
        rb = by_rule.setdefault(
            rule, {"rule_id": rule, "runs": 0, "bytes_reclaimed": 0, "bytes_reclaimed_human": "0 KiB"}
        )
        rb["runs"] += 1
        rb["bytes_reclaimed"] += b_rec
        rb["bytes_reclaimed_human"] = format_bytes(rb["bytes_reclaimed"])

        ep = int(r["epoch"])
        entries.append(
            {
                "id": int(r["id"]),
                "epoch": ep,
                "ts_iso": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ep)),
                "rule_id": rule,
                "action": r["action"],
                "pre_metrics": pre_m,
                "post_metrics": post_m,
                "delta_summary": r["delta_summary"],
                "bytes_reclaimed": b_rec,
                "bytes_reclaimed_human": format_bytes(b_rec),
                "elapsed_ms": el,
            }
        )

    avg_ms = round(sum(elapsed_vals) / len(elapsed_vals), 2) if elapsed_vals else 0.0
    return {
        "total_entries": len(entries),
        "total_bytes_reclaimed": total_reclaimed,
        "total_bytes_reclaimed_human": format_bytes(total_reclaimed),
        "avg_elapsed_ms": avg_ms,
        "by_rule": sorted(by_rule.values(), key=lambda x: (x["bytes_reclaimed"], x["runs"]), reverse=True),
        "entries": entries,
    }


def _execute_launchagent_reload(conn, now: int, dry_run: bool = False) -> Dict[str, Any]:
    la = get_launchagent_status()
    if la["loaded"]:
        return {"status": "noop", "detail": f"LaunchAgent loaded={la['loaded']}", "action": None, "bytes_reclaimed": 0}
    if not os.path.isfile(LAUNCHAGENT_PLIST):
        return {"status": "noop", "detail": "LaunchAgent plist missing", "action": None, "bytes_reclaimed": 0}
    rc_pl, _, _ = run_cmd(["plutil", "-lint", LAUNCHAGENT_PLIST], timeout=2.0)
    if rc_pl != 0:
        return {"status": "skipped", "detail": "LaunchAgent plist failed plutil -lint", "action": None, "bytes_reclaimed": 0}
    if dry_run:
        return {"status": "dry_run", "detail": f"Would bootstrap {LAUNCHAGENT_LABEL}", "action": None, "bytes_reclaimed": 0}

    rc_bs, _, err_bs = run_cmd(
        ["launchctl", "bootstrap", f"gui/{os.getuid()}", LAUNCHAGENT_PLIST],
        timeout=4.0,
    )
    if rc_bs == 0:
        if conn is not None:
            record_cleanup_event(
                conn,
                "self_heal",
                "launchagent_reload",
                "launchctl_bootstrap",
                target=LAUNCHAGENT_PLIST,
                status="applied",
                epoch=now,
            )
        return {
            "status": "applied",
            "detail": f"Bootstrapped {LAUNCHAGENT_LABEL}",
            "action": "reloaded_launchagent",
            "bytes_reclaimed": 0,
        }
    return {"status": "failed", "detail": (err_bs or "launchctl bootstrap failed").strip(), "action": None, "bytes_reclaimed": 0}


def execute_approved_proposal(
    conn: sqlite3.Connection,
    approval_record: Dict[str, Any],
    cfg: Dict[str, int],
    telemetry: Dict[str, Any],
) -> Dict[str, Any]:
    """Execute a user-approved Class B proposal safely, log effectiveness, and mark executed."""
    now = int(time.time())
    aid = approval_record["id"]
    rule_id = str(approval_record.get("rule_id") or "")
    cmd = str(approval_record.get("command") or "")
    params = approval_record.get("params") if isinstance(approval_record.get("params"), dict) else {}

    block_reason = _check_policy_block(str(approval_record.get("risk_class") or "B"), cmd, params)
    if block_reason:
        return {"executed": False, "blocked": True, "error": block_reason}

    pre = capture_effect_metrics(telemetry=telemetry)
    t0 = time.monotonic()

    if rule_id == "launchagent_reload":
        res = _execute_launchagent_reload(conn, now=now, dry_run=False)
        elapsed_ms = (time.monotonic() - t0) * 1000.0
        if res["status"] == "applied":
            post = capture_effect_metrics(refresh_telemetry=True, cfg=cfg)
            record_effectiveness(
                conn,
                rule_id,
                res.get("action") or "launchctl_bootstrap",
                pre,
                post,
                elapsed_ms,
                bytes_reclaimed=0,
                epoch=now,
            )
            mark_approval_executed(conn, aid, note=res["detail"])
            return {"executed": True, "status": "executed", "detail": res["detail"], "elapsed_ms": round(elapsed_ms, 2)}
        if res["status"] == "noop":
            mark_approval_executed(conn, aid, note=res["detail"])
            return {"executed": False, "status": "executed_noop", "detail": res["detail"]}
        return {"executed": False, "status": res["status"], "error": res["detail"]}

    if rule_id == "security_accept_baseline_proposal":
        from sys_optimizer.security import accept_security_baseline

        ab = accept_security_baseline(conn, now=now)
        elapsed_ms = (time.monotonic() - t0) * 1000.0
        record_cleanup_event(conn, "approvals", rule_id, "accept_baseline", status="applied", detail=ab, epoch=now)
        post = capture_effect_metrics(refresh_telemetry=True, cfg=cfg)
        record_effectiveness(conn, rule_id, "accept_baseline", pre, post, elapsed_ms, bytes_reclaimed=0, epoch=now)
        detail = f"Accepted security baseline ({ab['files_baselined']} files, {ab['listeners_baselined']} listeners)"
        mark_approval_executed(conn, aid, note=detail)
        return {"executed": True, "status": "executed", "detail": detail, "elapsed_ms": round(elapsed_ms, 2)}

    if rule_id == "governor_profile_change" and params.get("profile"):
        from sys_optimizer.governor import set_profile

        pres = set_profile(conn, str(params["profile"]), reason=f"approval_{aid}", dry_run=False, user_selected=True)
        elapsed_ms = (time.monotonic() - t0) * 1000.0
        if pres.get("ok"):
            post = capture_effect_metrics(refresh_telemetry=True, cfg=cfg)
            record_effectiveness(
                conn,
                rule_id,
                f"set_profile:{pres['active_profile']}",
                pre,
                post,
                elapsed_ms,
                bytes_reclaimed=0,
                epoch=now,
            )
            detail = f"Applied Governor profile '{pres['active_profile']}'"
            mark_approval_executed(conn, aid, note=detail)
            return {"executed": True, "status": "executed", "detail": detail, "elapsed_ms": round(elapsed_ms, 2)}
        return {"executed": False, "status": "failed", "error": pres.get("error", "profile_change_failed")}

    if rule_id == "xcode_derived_data_prune":
        dd_dir = os.path.join(HOME, "Library", "Developer", "Xcode", "DerivedData")
        if os.path.isdir(dd_dir):
            before = scan_dir_stats(dd_dir)["disk_bytes"]
            removed = 0
            gate_skipped = 0
            # Approval-confirmed path: gate still applies via
            # manual_confirm (bypasses only root-recent; protected,
            # identity, in-use and tree-recent/socket checks remain).
            from sys_optimizer.storage import _gated_remove

            for ent in os.scandir(dd_dir):
                if ent.is_symlink():
                    continue
                try:
                    st = ent.stat(follow_symlinks=False)
                    if (now - int(st.st_mtime)) >= 14 * 86400 and not is_path_in_use_or_socket(ent.path):
                        ok, _reason = _gated_remove(
                            ent.path,
                            is_dir=ent.is_dir(follow_symlinks=False),
                            now=now,
                            manual_confirm=True,
                        )
                        if ok:
                            removed += 1
                        else:
                            gate_skipped += 1
                except OSError:
                    continue
            after = scan_dir_stats(dd_dir)["disk_bytes"]
            saved = max(0, before - after)
            elapsed_ms = (time.monotonic() - t0) * 1000.0
            record_cleanup_event(
                conn, "approvals", rule_id, f"pruned_{removed}_deriveddata", target=dd_dir, bytes_reclaimed=saved, status="applied", epoch=now
            )
            post = capture_effect_metrics(refresh_telemetry=True, cfg=cfg)
            record_effectiveness(conn, rule_id, "xcode_derived_data_prune", pre, post, elapsed_ms, bytes_reclaimed=saved, epoch=now)
            detail = f"Pruned {removed} aged DerivedData entries ({format_bytes(saved)})"
            if gate_skipped:
                detail += f"; {gate_skipped} skipped by cross-check gate"
            mark_approval_executed(conn, aid, note=detail)
            return {"executed": True, "status": "executed", "detail": detail, "elapsed_ms": round(elapsed_ms, 2)}

    return {
        "executed": False,
        "status": "approved",
        "detail": f"Proposal #{aid} approved; run '{cmd}' manually if desired",
    }


def _queue_class_b_proposal(
    conn,
    rule_id: str,
    title: str,
    command: str,
    reason: str,
    params: Optional[Dict[str, Any]] = None,
    dry_run: bool = False,
) -> Dict[str, Any]:
    """Queue a Class B proposal via approvals.py (never auto-executes, never writes in dry-run)."""
    block_reason = _check_policy_block("B", command, params)
    if block_reason:
        return {"rule": rule_id, "risk_class": "C", "status": "blocked_class_c", "detail": block_reason}

    if dry_run or conn is None:
        return {
            "rule": rule_id,
            "risk_class": "B",
            "status": "dry_run",
            "detail": f"[dry-run] Would queue Class B approval: {title} ({command})",
        }

    qres = queue_approval(conn, "B", rule_id, title, command, reason, params=params)
    if not qres.get("ok"):
        return {
            "rule": rule_id,
            "risk_class": "B",
            "status": "blocked" if qres.get("blocked") else "failed",
            "detail": qres.get("error", "failed to queue approval"),
        }
    aid = qres["id"]
    return {
        "rule": rule_id,
        "risk_class": "B",
        "approval_id": aid,
        "status": "queued_for_approval",
        "detail": f"Queued Class B approval #{aid}: {title} -> run 'sysopt --approvals --approve {aid}'",
    }


def run_self_heal(
    cfg: Dict[str, int],
    telemetry: Dict[str, Any],
    conn=None,
    dry_run: bool = False,
    rule_filter: Optional[str] = None,
    *, confirm_orphans: bool = False,
) -> Dict[str, Any]:
    """Execute Class A allowlisted reversible rules, queue Class B proposals, and block Class C."""
    now = int(time.time())
    if rule_filter:
        if rule_filter in CLASS_C_BLOCKED_RULES:
            return {
                "ok": False,
                "blocked": True,
                "risk_class": "C",
                "error": f"Class C rule '{rule_filter}' is hard-blocked and can never be executed or queued.",
                "results": [],
            }
        if rule_filter not in ALLOWLISTED_RULES:
            return {
                "ok": False,
                "error": f"Unknown self-heal rule '{rule_filter}'. Allowed: {', '.join(ALLOWLISTED_RULES)}",
                "results": [],
            }

    rules_to_check = [rule_filter] if rule_filter else list(ALLOWLISTED_RULES)
    results: List[Dict[str, Any]] = []
    actions_tags: List[str] = []
    queued_approvals: List[Dict[str, Any]] = []
    effectiveness_records: int = 0

    for rule in rules_to_check:
        rclass = RULE_RISK_CLASS.get(rule, "B")
        circuit = _rule_circuit_open(conn, rule, now, dry_run=dry_run) if rclass == "A" else False
        if circuit is None:
            results.append({"rule": rule, "risk_class": "A", "status": "history_unavailable",
                            "detail": "Cannot verify cooldown or action history. No action taken."})
            continue
        if circuit:
            results.append(
                {
                    "rule": rule,
                    "risk_class": "A",
                    "status": "circuit_open",
                    "detail": f"Skipped (already ran >= {MAX_RULE_RUNS_PER_HOUR}x in past hour)",
                }
            )
            continue

        # Class A Reversible Allowlisted Fixes
        if rule == "stale_colima_artifacts":
            pre = capture_effect_metrics(telemetry=telemetry, reclaimable_bytes=0) if not dry_run else {}
            t0 = time.monotonic()
            res = perform_colima_idle_check(cfg, telemetry["power"], dry_run=dry_run)
            if res["messages"] or res["actions"]:
                status = ("dry_run" if dry_run else "applied" if res["actions"]
                          else "unverified" if res["colima"].get("governor_colima_observation") == "unverified"
                          else "skipped")
                detail = "; ".join(res["messages"] or res["actions"])
                results.append({"rule": rule, "risk_class": "A", "status": status, "detail": detail})
                actions_tags.extend(res["actions"])
                if status == "unverified":
                    record_cleanup_event(conn, "self_heal", rule, "stop_colima", status=status, epoch=now)
                if not dry_run and conn is not None and res["actions"]:
                    el_ms = (time.monotonic() - t0) * 1000.0
                    act = ",".join(res["actions"])
                    record_cleanup_event(conn, "self_heal", rule, act, status="applied", epoch=now)
                    post = capture_effect_metrics(refresh_telemetry=True, cfg=cfg, reclaimable_bytes=0)
                    if record_effectiveness(conn, rule, act, pre, post, el_ms, bytes_reclaimed=0, epoch=now):
                        effectiveness_records += 1
            else:
                results.append({"rule": rule, "risk_class": "A", "status": "noop", "detail": "Colima state clean"})

        elif rule == "stale_lima_tmp":
            from sys_optimizer.storage import _lima_cleanup_allowed

            if not _lima_cleanup_allowed():
                results.append({"rule": rule, "risk_class": "A", "status": "skipped",
                                "detail": "Cannot verify VM inactivity"})
                continue
            found: List[str] = []
            if os.path.isdir("/private/tmp"):
                uid = os.getuid()
                for entry in os.scandir("/private/tmp"):
                    if entry.is_symlink() or not entry.name.startswith("lima-psl-127.0.0.1-53-"):
                        continue
                    try:
                        st = entry.stat(follow_symlinks=False)
                        if st.st_uid == uid and (now - st.st_mtime) > 900 and not is_path_in_use_or_socket(entry.path):
                            found.append(entry.path)
                    except OSError:
                        pass
            if found:
                if dry_run:
                    results.append(
                        {"rule": rule, "risk_class": "A", "status": "dry_run", "detail": f"Would remove {len(found)} stale Lima tmp dir(s)"}
                    )
                else:
                    pre = capture_effect_metrics(telemetry=telemetry)
                    t0 = time.monotonic()
                    from sys_optimizer.storage import _gated_remove

                    reclaimed = 0
                    removed_paths: List[str] = []
                    gate_skipped = 0
                    for p in found:
                        sz = scan_dir_stats(p)["disk_bytes"]
                        if not _lima_cleanup_allowed():
                            gate_skipped += 1
                            continue
                        ok, _reason = _gated_remove(p, is_dir=os.path.isdir(p), now=now)
                        if ok:
                            reclaimed += sz
                            removed_paths.append(p)
                        else:
                            gate_skipped += 1
                    el_ms = (time.monotonic() - t0) * 1000.0
                    detail = f"Removed {len(removed_paths)} stale Lima tmp dir(s)"
                    if gate_skipped:
                        detail += f"; {gate_skipped} skipped by cross-check gate"
                    results.append(
                        {"rule": rule, "risk_class": "A", "status": "applied" if removed_paths else "noop", "detail": detail}
                    )
                    if removed_paths:
                        actions_tags.append(f"heal_lima_{len(removed_paths)}")
                    if conn is not None and removed_paths:
                        record_cleanup_event(
                            conn, "self_heal", rule, "remove_lima_tmp", target=";".join(removed_paths), bytes_reclaimed=reclaimed, status="applied", epoch=now
                        )
                        post = capture_effect_metrics(refresh_telemetry=True, cfg=cfg)
                        if record_effectiveness(conn, rule, "remove_lima_tmp", pre, post, el_ms, bytes_reclaimed=reclaimed, epoch=now):
                            effectiveness_records += 1
            else:
                results.append({"rule": rule, "risk_class": "A", "status": "noop", "detail": "No stale Lima tmp dirs"})

        elif rule == "broken_local_bin_symlinks":
            broken: List[Dict[str, str]] = []
            if os.path.isdir(LOCAL_BIN):
                for entry in os.scandir(LOCAL_BIN):
                    if entry.is_symlink() and not os.path.exists(entry.path):
                        broken.append({"path": entry.path, "target": os.readlink(entry.path)})
            if broken:
                if dry_run:
                    results.append(
                        {
                            "rule": rule,
                            "risk_class": "A",
                            "status": "dry_run",
                            "detail": f"Would quarantine {len(broken)} broken symlink(s): {[b['path'] for b in broken]}",
                        }
                    )
                else:
                    pre = capture_effect_metrics(telemetry=telemetry, reclaimable_bytes=0)
                    t0 = time.monotonic()
                    qdir = os.path.join(QUARANTINE_DIR, time.strftime("%Y%m%d-%H%M%S", time.gmtime(now)))
                    os.makedirs(qdir, exist_ok=True)
                    quarantined = unverified = 0
                    for b in broken:
                        # Gate-exempt by necessity: crosscheck_removal
                        # rejects symlinks outright, so a broken-link
                        # removal can never pass it. Equivalent checks:
                        # identity re-validation (still a symlink in
                        # ~/.local/bin, same target, still broken),
                        # quarantine staging copy first, then
                        # crosscheck_postcheck on the staged dest.
                        from sys_optimizer.storage import _crosscheck_postcheck

                        if (
                            os.path.dirname(os.path.abspath(b["path"])) != os.path.abspath(LOCAL_BIN)
                            or not os.path.islink(b["path"])
                            or os.readlink(b["path"]) != b["target"]
                            or os.path.exists(b["path"])
                        ):
                            continue
                        dest = os.path.join(qdir, os.path.basename(b["path"]))
                        os.symlink(b["target"], dest)
                        try:
                            os.unlink(b["path"])
                        except OSError:
                            # own-artifact cleanup of the staging link
                            try:
                                os.unlink(dest)
                            except OSError:
                                pass
                            continue
                        if not _crosscheck_postcheck(b["path"], staged_dest=dest).get("ok"):
                            unverified += 1
                            record_cleanup_event(
                                conn, "self_heal", rule, "quarantine_broken_symlink",
                                target=b["path"], status="unverified", epoch=now,
                                detail={"quarantined_at": dest, "original_target": b["target"]},
                            )
                            continue
                        quarantined += 1
                        if conn is not None:
                            record_cleanup_event(
                                conn,
                                "self_heal",
                                rule,
                                "quarantine_broken_symlink",
                                target=b["path"],
                                status="applied",
                                detail={"quarantined_at": dest, "original_target": b["target"]},
                                epoch=now,
                            )
                    el_ms = (time.monotonic() - t0) * 1000.0
                    status = ("applied" if quarantined == len(broken) else "partial" if quarantined
                              else "unverified" if unverified else "skipped")
                    results.append({"rule": rule, "risk_class": "A", "status": status,
                                    "detail": f"Verified {quarantined} of {len(broken)} link(s) in {qdir}"})
                    if quarantined:
                        actions_tags.append(f"quarantined_{quarantined}_links")
                    if conn is not None and quarantined:
                        post = capture_effect_metrics(refresh_telemetry=True, cfg=cfg, reclaimable_bytes=0)
                        if record_effectiveness(conn, rule, f"quarantine_{quarantined}_links", pre, post, el_ms, bytes_reclaimed=0, epoch=now):
                            effectiveness_records += 1
            else:
                results.append({"rule": rule, "risk_class": "A", "status": "noop", "detail": "No broken symlinks in ~/.local/bin"})

        elif rule == "oversized_pglogs":
            pglogs = os.path.join(HOME, ".local", "pglogs")
            oversized: List[str] = []
            if os.path.isdir(pglogs):
                for entry in os.scandir(pglogs):
                    if entry.name.endswith(".log") and entry.is_file(follow_symlinks=False):
                        if entry.stat(follow_symlinks=False).st_size > 10485760:
                            oversized.append(entry.path)
            if oversized:
                if dry_run:
                    results.append(
                        {"rule": rule, "risk_class": "A", "status": "dry_run", "detail": f"Would tail-rotate {len(oversized)} pglog(s) in-place"}
                    )
                else:
                    pre = capture_effect_metrics(telemetry=telemetry)
                    t0 = time.monotonic()
                    saved_total = 0
                    rotated = []
                    for fp in oversized:
                        outcome = _rotate_owned_log(fp, 10485760, 2097152)
                        if outcome["rotated"]:
                            rotated.append(fp)
                            saved_total += outcome["bytes_reclaimed"]
                    if not rotated:
                        results.append({"rule": rule, "risk_class": "A", "status": "skipped",
                                        "detail": "No verified log rotations"})
                        continue
                    el_ms = (time.monotonic() - t0) * 1000.0
                    results.append(
                        {"rule": rule, "risk_class": "A", "status": "applied", "detail": f"Rotated {len(rotated)} of {len(oversized)} pglog(s) in-place"}
                    )
                    actions_tags.append("pglog_rotated")
                    if conn is not None:
                        record_cleanup_event(
                            conn, "self_heal", rule, "pglog_inplace_tail", target=";".join(rotated), bytes_reclaimed=saved_total, status="applied", epoch=now
                        )
                        post = capture_effect_metrics(refresh_telemetry=True, cfg=cfg)
                        if record_effectiveness(conn, rule, "pglog_inplace_tail", pre, post, el_ms, bytes_reclaimed=saved_total, epoch=now):
                            effectiveness_records += 1
            else:
                results.append({"rule": rule, "risk_class": "A", "status": "noop", "detail": "No pglogs > 10 MiB"})

        elif rule == "orphan_process_sweep":
            pre = capture_effect_metrics(telemetry=telemetry, reclaimable_bytes=0) if not dry_run else {}
            t0 = time.monotonic()
            approved = confirm_orphans is True and rule_filter == rule and not dry_run
            ores = perform_orphan_sweep(cfg, dry_run=not approved)
            if ores["candidates"]:
                status = ("dry_run" if dry_run else "approval_required" if not approved
                          else "partial" if ores.get("killed") and ores.get("signaled")
                          else "applied" if ores.get("killed") else "unverified" if ores.get("signaled")
                          else "skipped")
                detail = "; ".join(ores["messages"] or ores["actions"])
                results.append({"rule": rule, "risk_class": "A", "status": status, "detail": detail})
                actions_tags.extend(ores["actions"])
                if not dry_run and conn is not None and ores["actions"]:
                    el_ms = (time.monotonic() - t0) * 1000.0
                    act = ",".join(ores["actions"])
                    record_cleanup_event(conn, "self_heal", rule, act, status=status, epoch=now)
                    if status != "applied":
                        continue
                    post = capture_effect_metrics(refresh_telemetry=True, cfg=cfg, reclaimable_bytes=0)
                    if record_effectiveness(conn, rule, act, pre, post, el_ms, bytes_reclaimed=0, epoch=now):
                        effectiveness_records += 1
            else:
                results.append({"rule": rule, "risk_class": "A", "status": "noop", "detail": "No allowlisted orphan processes"})

        elif rule == "gated_temp_log_cache_cleanup":
            if int(cfg.get("AUTO_CLEAN", 1)) == 0 and rule_filter != rule:
                results.append(
                    {
                        "rule": rule,
                        "risk_class": "A",
                        "status": "deferred",
                        "detail": "Deferred (AUTO_CLEAN=0 in active Governor profile)",
                    }
                )
            elif not telemetry["heavy_pass"]["eligible_now"] and rule_filter != rule:
                results.append(
                    {
                        "rule": rule,
                        "risk_class": "A",
                        "status": "gated",
                        "detail": f"Skipped ({telemetry['heavy_pass']['gate_reason']})",
                    }
                )
            else:
                pre = capture_effect_metrics(telemetry=telemetry) if not dry_run else {}
                t0 = time.monotonic()
                rc_c, _, _ = run_cmd([os.path.join(LOCAL_BIN, "colima"), "status"], timeout=3.0)
                cres = perform_heavy_cleanup(cfg, colima_running=(rc_c == 0), deep_clean=False, dry_run=dry_run)
                if cres["messages"] or cres["actions"]:
                    if dry_run:
                        status = "dry_run"
                        detail = f"Preview: {cres['eligible_bytes_human']} eligible; no files removed"
                    elif cres["actions"]:
                        status = "applied"
                        detail = f"Recorded removal or truncation: {cres['bytes_reclaimed_human']} ({', '.join(cres['actions'])})"
                    else:
                        status = "skipped"
                        detail = "No cleanup action verified. " + "; ".join(cres["messages"][:3])
                    results.append({"rule": rule, "risk_class": "A", "status": status, "detail": detail})
                    actions_tags.extend(cres["actions"])
                    if not dry_run and conn is not None and cres["actions"]:
                        el_ms = (time.monotonic() - t0) * 1000.0
                        act = ",".join(cres["actions"])
                        record_cleanup_event(
                            conn,
                            "self_heal",
                            rule,
                            act,
                            bytes_reclaimed=cres["bytes_reclaimed"],
                            status="applied",
                            epoch=now,
                        )
                        post = capture_effect_metrics(refresh_telemetry=True, cfg=cfg)
                        if record_effectiveness(
                            conn,
                            rule,
                            act,
                            pre,
                            post,
                            el_ms,
                            bytes_reclaimed=cres["bytes_reclaimed"],
                            epoch=now,
                        ):
                            effectiveness_records += 1
                else:
                    results.append({"rule": rule, "risk_class": "A", "status": "noop", "detail": "No eligible temp/log/cache items"})

        # Class B Approval-Gated Proposals (NEVER auto-executed; queued in SQLite approvals)
        elif rule == "launchagent_reload":
            la = get_launchagent_status()
            if not la["loaded"] and os.path.isfile(LAUNCHAGENT_PLIST):
                rc_pl, _, _ = run_cmd(["plutil", "-lint", LAUNCHAGENT_PLIST], timeout=2.0)
                if rc_pl == 0:
                    q = _queue_class_b_proposal(
                        conn,
                        rule_id=rule,
                        title=f"Reload LaunchAgent {LAUNCHAGENT_LABEL}",
                        command=f"launchctl bootstrap gui/{os.getuid()} {LAUNCHAGENT_PLIST}",
                        reason="Background telemetry LaunchAgent is unloaded",
                        params={"plist": LAUNCHAGENT_PLIST, "label": LAUNCHAGENT_LABEL},
                        dry_run=dry_run,
                    )
                    results.append(q)
                    if q.get("approval_id"):
                        queued_approvals.append(q)
                else:
                    results.append({"rule": rule, "risk_class": "B", "status": "skipped", "detail": "LaunchAgent plist failed plutil -lint"})
            else:
                results.append({"rule": rule, "risk_class": "B", "status": "noop", "detail": f"LaunchAgent loaded={la['loaded']}"})

        elif rule == "xcode_derived_data_prune":
            dd_dir = os.path.join(HOME, "Library", "Developer", "Xcode", "DerivedData")
            dd_bytes = scan_dir_stats(dd_dir)["disk_bytes"] if os.path.isdir(dd_dir) else 0
            if dd_bytes > 2 * 1024**3:
                q = _queue_class_b_proposal(
                    conn,
                    rule_id=rule,
                    title=f"Prune >14d Xcode DerivedData ({format_bytes(dd_bytes)})",
                    command="sysopt --approvals --approve <id>",
                    reason=f"DerivedData exceeds 2 GiB ({format_bytes(dd_bytes)})",
                    params={"path": dd_dir, "disk_bytes": dd_bytes},
                    dry_run=dry_run,
                )
                results.append(q)
                if q.get("approval_id"):
                    queued_approvals.append(q)
            else:
                results.append({"rule": rule, "risk_class": "B", "status": "noop", "detail": f"DerivedData <= 2 GiB ({format_bytes(dd_bytes)})"})

        elif rule == "security_accept_baseline_proposal":
            cnt = 0
            if conn is not None:
                try:
                    cnt = int(conn.execute("SELECT COUNT(*) FROM security_baselines").fetchone()[0])
                except Exception:
                    cnt = 0
            if conn is not None and cnt == 0:
                q = _queue_class_b_proposal(
                    conn,
                    rule_id=rule,
                    title="Initialize SHA-256 & socket security baseline",
                    command="sysopt --security --accept-baseline",
                    reason="No security_baselines rows exist yet",
                    params={},
                    dry_run=dry_run,
                )
                results.append(q)
                if q.get("approval_id"):
                    queued_approvals.append(q)
            else:
                results.append({"rule": rule, "risk_class": "B", "status": "noop", "detail": "Security baseline initialized"})

    return {
        "ok": True,
        "dry_run": dry_run,
        "actions": actions_tags,
        "queued_approvals": queued_approvals,
        "effectiveness_recorded": effectiveness_records,
        "results": results,
    }
