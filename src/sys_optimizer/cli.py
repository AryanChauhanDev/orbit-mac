"""Unified ORBIT CLI router for sys-auto-optimize (sysopt / orbit v3)."""

import errno
import fcntl
import json
import math
import os
import re
import sys
import time
from typing import Any, Dict, List, Optional, Tuple

from sys_optimizer import SCHEMA_VERSION, VERSION
from sys_optimizer.core import (
    DASHBOARD_HTML,
    HOME,
    LOCK_FILE,
    SHARE_DIR,
    append_legacy_log,
    append_timeline_event,
    close_writer_db,
    format_bytes,
    format_kb,
    is_launched_by_launchd,
    load_config,
    open_readonly_db,
    open_writer_db,
    prune_retention,
    read_recent_legacy_logs,
    record_cleanup_event,
    set_cached,
)


# ------------------------------------------------- integration wiring (additive)
# Wires intelligence/hardening mechanisms into the actual execution paths
# below. Every helper is fail-open: a wiring failure must never break the
# 5-minute loop or change its log format / existing behaviour.
_NOTIFY_DEDUP_STATE = os.path.join(SHARE_DIR, "notification_dedup.json")


def _weekly_pending_approvals(conn) -> Optional[int]:
    """Point-in-time count of all pending approval records, not manual work."""
    try:
        row = conn.execute("SELECT COUNT(*) FROM approvals WHERE status='pending'").fetchone()
        value = row[0] if row is not None and len(row) == 1 else None
    except Exception:
        return None
    return value if type(value) is int and value >= 0 else None


def _startup_journal_recovery(cfg=None) -> Dict[str, Any]:
    """Transaction-journal recovery at startup, BEFORE any removal path.

    Previously journal_recover() only ran inside hardening_cycle(), which
    the loop called after housekeeping/heavy-cleanup had already run.
    """
    unavailable = {"recovered": 0, "unresolved": 1, "status": "unavailable"}
    try:
        from sys_optimizer import hardening as _hard

        rec = _hard.journal_recover(cfg=cfg)
        if not isinstance(rec, dict) or any(
                type(rec.get(key)) is not int or rec[key] < 0
                for key in ("recovered", "unresolved")):
            return unavailable
        # A zero count is a clear gate only after an explicit, known
        # successful inspection. Missing/corrupt/unknown evidence pauses
        # automatic actions; ordinary observation remains available.
        if not rec["unresolved"] and rec.get("status") not in ("no_journal", "rolled_back"):
            return unavailable
        if rec["unresolved"]:
            return rec
        from sys_optimizer import perf_plus as _pp
        stage = _pp.recover_pending_dup_stage(dry_run=True)
        if stage["reason"] == "no_pending":
            return rec
        blocked = _pp._duplicate_restore_blocked(cfg)
        if not stage["ok"] or blocked:
            return dict(rec, status="stage_recovery_paused", unresolved=1,
                        duplicate_staging=stage["reason"], safety_gate=blocked)
        resolved = _pp.recover_pending_dup_stage(cfg=cfg)
        return dict(rec, status="rolled_back" if resolved["ok"] else "stage_recovery_incomplete",
                    recovered=rec["recovered"] + resolved["changed"],
                    unresolved=resolved["unresolved"], duplicate_staging=resolved["reason"])
    except Exception:
        return unavailable


def _pause_with_pending_recovery(pause, recovery):
    """An unresolved intent adds a stop; it must never weaken an existing one."""
    if not isinstance(recovery, dict) or not recovery.get("unresolved"):
        return pause
    if pause.get("emergency_stop"):
        return pause
    gate = recovery.get("safety_gate")
    if gate in ("emergency_stop", "emergency_disable_sentinel"):
        return dict(pause, paused=True, emergency_stop=True, reason=gate)
    if pause.get("paused"):
        return pause
    return dict(pause, paused=True, emergency_stop=False, safe_mode=True,
                reason="safety_unverified:journal_unresolved")


def _auto_actions_paused(cfg: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Emergency-stop / safe-mode gate for ALL automatic actions.

    Checked once, before the first automatic action of the cycle
    (previously only the perf-plus tail of the loop was gated, so orphan
    sweep, housekeeping and heavy cleanup ran despite the stop).
    Explicit manual invocations (--clean, --self-heal, --dev-cache
    --confirm, approval decisions) are not automatic and stay allowed.
    Fail-closed: if any check itself fails or state is
    unreadable/corrupt, automatic destructive actions are paused;
    telemetry/reporting still run.
    """
    state: Dict[str, Any] = {"paused": False, "emergency_stop": False,
                             "safe_mode": False, "reason": None}
    try:
        from sys_optimizer.core import is_emergency_disabled as _e2
        if _e2(cfg):
            state.update(paused=True, emergency_stop=True,
                         reason="emergency_disable_sentinel")
            return state
    except Exception:
        state.update(paused=True, safe_mode=True,
                     reason="safety_unverified:emergency_check_failed")
        return state
    try:
        from sys_optimizer import intelligence as _intel

        if _intel.emergency_stop_active(cfg):
            state.update(paused=True, emergency_stop=True,
                         reason="emergency_stop")
            return state
    except Exception:
        state.update(paused=True, safe_mode=True,
                     reason="safety_unverified:emergency_stop_check_failed")
        return state
    try:
        from sys_optimizer import hardening as _hard

        if _hard.safe_mode_active():
            state.update(paused=True, safe_mode=True, reason="safe_mode")
            return state
        # Unsupported macOS => safe mode (hardening_cycle also persists
        # the safe-mode file; checking here pauses this very cycle too).
        if _hard.macos_compatibility().get("supported") is not True:
            state.update(paused=True, safe_mode=True,
                         reason="safe_mode_macos_incompatible")
            return state
    except Exception:
        state.update(paused=True, safe_mode=True,
                     reason="safety_unverified:safe_mode_check_failed")
        return state
    return state


def _finish_cli_transaction(conn):
    """Only the outer CLI owner may checkpoint earlier work before an isolated action."""
    try:
        if conn is None:
            return False
        if conn.in_transaction:
            conn.execute("COMMIT")
        return conn.in_transaction is False
    except Exception:
        try:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
        except Exception:
            # Never let generic close_writer_db commit a rejected partial transaction.
            conn.close()
        return False


def _read_governor_planner_state(path):
    # A missing file is a new tracker. A broken/denied file must not reset
    # cooldown or be overwritten as if the previous tracker were empty.
    from sys_optimizer.governor import _runtime_image
    image = _runtime_image(path, max_bytes=2*1024*1024)
    if image is None:
        return {}
    value = json.loads(image[4].decode("utf-8"))
    if not isinstance(value, dict):
        raise ValueError("unavailable profile tracker")
    return value


def _profile_tick(conn, cfg, snap, signals, recovery):
    """Run only the established recommendation. Separate admission, apply and tracking."""
    from sys_optimizer import core, governor as gov, perf_plus as pp
    base = {"applied": False, "status": "deferred"}
    try:
        epoch = snap["telemetry"]["epoch"]
        def gate(requested=None):
            if (not isinstance(signals, dict) or signals.get("available") is not True
                    or signals.get("validity") != "valid"
                    or type(epoch) not in (int, float) or not math.isfinite(epoch)
                    or not 0 <= time.time() - epoch <= 600):
                return "telemetry_unavailable"
            # Same signals/gates, checked again at actual file publication. Unknown,
            # stale and late emergency state do not authorize a runtime-setting change.
            live_signals = gov.extract_telemetry_signals(snap)
            if live_signals.get("validity") != "valid" or live_signals.get("available") is not True:
                return "telemetry_unavailable"
            # The recommender has fallback values for display previews. Those
            # substitutes are not observed workload/power data for taking action.
            tel = snap["telemetry"]
            cpu, mem, power = (tel.get(k) or {} for k in ("cpu", "memory", "power"))
            thermal, disk = tel.get("sysload") or {}, tel.get("disk") or {}
            col = snap.get("colima") or (snap.get("services") or {}).get("colima") or {}
            acquired = tel.get("governor_inputs")
            if not isinstance(acquired, dict) or not all(acquired.get(field) is True
                    for field in ("cpu","pressure","power_source","lpm","thermal","disk")):
                return "telemetry_unavailable"
            def number(value, low, high=None):
                return (type(value) in (float,int) and math.isfinite(value)
                        and value >= low and (high is None or value <= high))
            if (type(disk.get("critical")) is not bool or type(power.get("on_battery")) is not bool
                    or power.get("on_battery") and not number(power.get("battery_pct"),0,100)
                    or not number(power.get("low_power_mode"),0,1) or power["low_power_mode"] not in (0,1)
                    or type(thermal.get("thermal_healthy")) is not bool
                    or type(mem.get("vm_pressure_level")) is not int or mem["vm_pressure_level"] not in (1,2,4)
                    or type(cpu.get("hw_ncpu")) is not int or cpu["hw_ncpu"] <= 0
                    or not number(cpu.get("load_1m"),0)):
                return "telemetry_unavailable"
            priority = disk["critical"] or not thermal["thermal_healthy"] or power["low_power_mode"] == 1 or (
                power["on_battery"] and power["battery_pct"] <= 30)
            if not priority:
                observed = col.get("governor_colima_observation")
                tracked = col.get("active_docker_cmds")
                if not (col.get("governor_tracked_commands_observed") is True and type(tracked) is int and tracked >= 0
                        and ((col.get("running") is True and observed == "reported_running")
                             or (col.get("running") is False and observed == "configured_program_absent" and tracked == 0))):
                    return "workload_unverified"
            if not isinstance(recovery, dict) or type(recovery.get("unresolved")) is not int or recovery["unresolved"] != 0:
                return "journal_unresolved"
            owner_veto = gov.switch_policy_block_reason(cfg, requested_profile=requested)
            if owner_veto:
                return owner_veto
            pause = _pause_with_pending_recovery(_auto_actions_paused(cfg), recovery)
            if pause.get("paused") is not False or core.destructive_blocked_reason(cfg, require_explicit_flags=True):
                return "paused_or_unknown"
            return None
        block = gate()
        if block:
            return dict(base, reason=block)
        viewed = gov.get_active_profile(ro_conn=conn, live=snap)
        if viewed.get("consistency") not in ("matched", "not_configured"):
            return dict(base, reason="profile_state_unverified", consistency=viewed.get("consistency"))
        # An unconfigured installation has no observed active selection. Balanced
        # is the existing planning baseline only, never an 'active' UI receipt.
        active = viewed.get("active_profile") or "balanced"
        rec = gov.recommend_profile(snap)
        path = pp.PERF_PLUS_STATE
        state = _read_governor_planner_state(path)
        last = state.get("gov_last_switch_epoch", 0)
        count = state.get("gov_candidate_count", 0)
        if (type(last) not in (int,float) or not math.isfinite(last) or not 0 <= last <= epoch
                or type(count) is not int or not 0 <= count):
            return dict(base, reason="tracker_unavailable")
        prior = dict(state)
        # The verified auto decision time in the database also protects the
        # next tick if recording the JSON cooldown failed after the switch.
        if viewed.get("consistency") == "matched" and viewed.get("mode") == "auto" and str(viewed.get("reason") or "").startswith("auto:"):
            last_verified = viewed.get("updated_epoch")
            if type(last_verified) is not int or not 0 <= last_verified <= epoch:
                return dict(base, reason="selection_time_unavailable")
            prior["gov_last_switch_epoch"] = max(last, last_verified)
        plan = pp.governor_auto_decision(active, rec["profile"], prior, epoch,
                                       mode=viewed["mode"], active_updated_epoch=viewed["updated_epoch"], cfg=cfg)
        def persist(after):
            if _read_governor_planner_state(path) != state:
                return False
            if after != state:
                pp._save_state(path, after)
            return _read_governor_planner_state(path) == after
        if not plan.get("switch"):
            return dict(base, status="no_switch", reason=plan["reason"],
                        tracker="observed" if persist(plan["state"]) else "unconfirmed")
        block = gate(plan["to"])
        if block:
            return dict(base, reason=block)
        if not _finish_cli_transaction(conn):
            return dict(base, reason="cycle_database_checkpoint_unconfirmed")
        # Cooldown is credited only after runtime AND committed DB/timeline agree.
        late_veto = None
        def final_admission():
            nonlocal late_veto
            late_veto = gate(plan["to"])
            return late_veto is None
        result = gov.set_profile(conn, plan["to"], reason="auto:{}".format(rec["reason"]),
                                admission=final_admission)
        if late_veto and result.get("runtime_write") == "not_attempted":
            return dict(base, reason="admission_changed", gate_reason=late_veto, receipt=result)
        if (result.get("ok") is not True or result.get("database_receipt") != "independently_observed"
                or result.get("runtime_write") != "observed"):
            return dict(base, status="apply_unconfirmed", reason=result.get("error", "receipt_unavailable"),
                        receipt=result)
        try:
            tracked = persist(plan["state_if_applied"])
        except Exception:
            tracked = False
        return {"applied": True, "status": "applied", "from": viewed["active_profile"], "to": plan["to"],
                "tracker": "observed" if tracked else "unconfirmed", "receipt": result}
    except Exception:
        return dict(base, reason="evidence_unavailable")


def _ram_guard_view(cfg, *, now=None, report=None):
    """Separate current read-only policy state from evidence of an actual past tick."""
    from sys_optimizer import perf_plus as pp
    receipt = pp.read_ram_guard_decisions(now=now, report=report)
    pause = _auto_actions_paused(cfg)
    receipt["configured_mode"] = pp.ram_guard_mode(cfg)
    receipt["current_pause"] = pause.get("reason") if pause.get("paused") is True else None
    return receipt


def _heavy_scan_deferral(snap: Dict[str, Any],
                         cfg: Optional[Dict[str, Any]] = None,
                         manual: bool = False) -> Dict[str, Any]:
    """Genuine auto-action gate for heavy scans (housekeeping, heavy
    cleanup, Tier-A auto-clean, duplicate hashing, daily latency).

    Converts the previously recommendation-only charging profile and
    sleep/wake status into an actual deferral: thermal-unhealthy,
    low-battery/Low-Power-Mode, charging below 80%, unknown charging
    state (fail-closed), or within 10 min after wake => heavy scans
    wait for a later cycle. Light/security/RAM-guard work is NOT
    deferred. Manual --clean and critical-disk override; missing
    fields (legacy snapshots) do not defer. Kill switch:
    PERF_PLUS_HEAVY_DEFER=0."""
    cfg = cfg or {}
    if manual:
        return {"defer": False, "reason": "manual_invocation"}
    if str(cfg.get("PERF_PLUS_HEAVY_DEFER", "1")).lower() in (
            "0", "off", "false"):
        return {"defer": False, "reason": "disabled_by_config"}
    tel = snap.get("telemetry") or {}
    disk = tel.get("disk") or snap.get("disk") or {}
    if disk.get("critical"):
        return {"defer": False, "reason": "disk_critical_override"}
    detail = snap.get("battery_detail") or {}
    charging = detail.get("charging_recommendation")
    if isinstance(charging, dict) and charging.get("heavy_scans") == "defer":
        return {"defer": True,
                "reason": str(charging.get("profile") or "charging"),
                "profile": charging.get("profile")}
    wake = detail.get("sleep_wake")
    if isinstance(wake, dict) and wake.get("defer_heavy_scans"):
        return {"defer": True, "reason": "post_wake",
                "profile": "SleepWake"}
    return {"defer": False, "reason": "allowed"}


def _deduped_notify_fn(category: str, severity: str = "medium",
                       send_fn=None, state_path: Optional[str] = None,
                       now_fn=None, cooldown_sec: float = 1800):
    """Group only successful submissions, never claiming display or user acknowledgment."""
    import hashlib
    from sys_optimizer.core import atomic_write_text
    from sys_optimizer.hardening import NotificationDeduper

    def receipt(title, body, *, event_key=None, event_severity=None):
        level = event_severity or severity
        if level not in ("low", "medium", "high", "critical"):
            level = severity if severity in ("low", "medium", "high", "critical") else "medium"
        # Only fluctuate measured quantities; digits in names/identities stay significant.
        ident = (str(event_key) if event_key is not None else str(title) + "|" +
                 re.sub(r"(?<![\w.])\d+(?:\.\d+)?\s*(MiB|GiB|MB|GB|%)", r"#\1", str(body), flags=re.I))
        key = hashlib.sha256(json.dumps([category, level, ident],ensure_ascii=True).encode()).hexdigest()
        path = state_path or _NOTIFY_DEDUP_STATE
        now = float(now_fn() if now_fn else time.time())
        deduper = NotificationDeduper(cooldown_sec=cooldown_sec)
        try:
            with open(path,encoding="utf-8") as fh:
                data = json.load(fh)
            # Pre-v2 data included raw, ambiguously normalized text. Never write it back.
            if isinstance(data, dict) and data.get("schema") == 2:
                deduper._seen = {k:float(v) for k,v in data.get("seen",{}).items()
                                 if re.fullmatch(r"[0-9a-f]{64}",k) and type(v) in (int,float) and 0 <= now-v < 7*86400}
                deduper._counts = {k:int(v) for k,v in data.get("counts",{}).items()
                                   if k in deduper._seen and type(v) is int and v >= 0}
        except (OSError, ValueError, AttributeError, TypeError, OverflowError):
            pass
        decision = deduper.should_send(key, level, now)
        if not decision.get("send"):
            return {"status":"suppressed_cooldown", "severity":level}
        try:
            if send_fn is None:
                from sys_optimizer.resources import _send_macos_notification as sender
            else:
                sender = send_fn
            accepted = sender(title, body) is True
        except Exception:
            accepted = False
        if not accepted:
            return {"status":"not_confirmed", "severity":level}
        try:
            keys = sorted(deduper._seen, key=deduper._seen.get, reverse=True)[:512]
            os.makedirs(os.path.dirname(path) or ".",exist_ok=True)
            atomic_write_text(path,json.dumps({"schema":2,"seen":{k:deduper._seen[k] for k in keys},
                "counts":{k:deduper._counts[k] for k in keys if k in deduper._counts}}),mode=0o600)
            persisted = True
        except OSError:
            persisted = False
        return {"status":"accepted_by_notifier", "severity":level,"cooldown_recorded":persisted}

    def notify(title, body):
        return receipt(title, body)["status"] == "accepted_by_notifier"
    notify.receipt = receipt
    return notify


# perf_plus sec_hard_signal reasons -> intelligence confidence signals.
_SEC_REASON_SIGNALS = {
    "reverse_shell": ["reverse_shell"],
    "crypto_miner": ["miner_pattern"],
    "credential_theft_path_access": ["credential_access"],
    "unsigned_tmp_process_network": ["unsigned_plus_network"],
    "persistence_from_risky_location": ["tmp_persistence",
                                        "new_launch_agent"],
    "quarantined_persistence": ["tmp_persistence", "new_launch_agent"],
    "curl_pipe_shell": ["reverse_shell"],
    "wget_pipe_shell": ["reverse_shell"],
    "base64_pipe_shell": ["reverse_shell"],
    "netcat_exec": ["reverse_shell"],
}


def _security_tier_for(reason: Optional[str],
                       kind: Optional[str] = None) -> Dict[str, Any]:
    """Map a security-guard reason/kind onto confidence tiers.

    Observability + vault decision record only: the removal decision
    itself stays inside perf_plus (hard signal + cross-check gate);
    cli cannot re-gate it per item. Fail-open to low/record.
    """
    signals = list(_SEC_REASON_SIGNALS.get(str(reason or ""), []))
    if not signals and kind in ("launch_agent", "launch_daemon",
                                "login_item"):
        signals = ["new_launch_agent"]
    try:
        from sys_optimizer import intelligence as _intel

        tier = _intel.security_confidence(signals)
    except Exception:
        tier = {"tier": "low", "action": "record",
                "hard_signals": [], "medium_signals": []}
    tier["signals"] = signals
    tier["reason"] = reason
    tier["kind"] = kind
    return tier


def _reported_security_tier(row):
    """Preserve the actual classifier's decision; missing data is not a lower-confidence verdict."""
    tier = row.get("tier")
    valid = tier in ("low", "medium", "high", "verified")
    receipt = row.get("notification") if isinstance(row.get("notification"), dict) else {}
    return {"name":row.get("name"), "kind":row.get("kind"), "reason":row.get("reason"),
            "tier":tier if valid else "unavailable", "source":"security_guard" if valid else "unavailable",
            "signals":list(row.get("signals") or []) if valid else [],
            "notification":receipt.get("status", "not_recorded"),
            "observed_effect":"no_containment_attempt" if tier in ("medium", "low") or row.get("advisory_only") else "not_asserted_here"}


def _quarantine_security_moves(sec_res: Optional[Dict[str, Any]],
                               vault_dir: Optional[str] = None) -> List[str]:
    """Move security-quarantined files Trash -> hardening vault.

    perf_plus already cross-checked and moved them to Trash+undo; this
    upgrades isolation (separate vault, no-exec perms, SHA-256 meta)
    and rewrites the undo manifest 'to' paths so undo still restores
    to the original location. Directories stay in Trash (vault is
    file-only). Fail-open per item: any failure leaves the Trash copy.
    """
    actions: List[str] = []
    moved = (sec_res or {}).get("moved") or []
    if not moved:
        return actions
    try:
        from sys_optimizer import hardening as _hard
    except Exception:
        return actions
    changed = False
    for entry in moved:
        dest = entry.get("to")
        if not dest or not os.path.isfile(dest):
            continue
        try:
            res = _hard.quarantine_file(
                dest, str(entry.get("reason") or "security"),
                vault_dir or _hard.QUARANTINE_DIR)
        except Exception:
            continue
        if res.get("ok"):
            entry["trash_path"] = dest
            entry["to"] = res["quarantined"]
            entry["vault_meta"] = res["quarantined"] + ".meta.json"
            entry["vault_sha256"] = res.get("sha256")
            changed = True
            actions.append("sec_vault:{}".format(
                entry.get("name") or os.path.basename(dest)))
    if changed and (sec_res or {}).get("undo_manifest"):
        try:
            with open(sec_res["undo_manifest"], encoding="utf-8") as fh:
                manifest = json.load(fh)
            manifest["moved"] = moved
            manifest["restore"] = (
                "Move each 'to' back to 'from' (vault files are "
                "read-only/no-exec; chmod after restore if needed).")
            with open(sec_res["undo_manifest"], "w",
                      encoding="utf-8") as fh:
                json.dump(manifest, fh, indent=2)
        except (OSError, ValueError):
            pass
    return actions


def _cache_retention_view(housekeeping):
    """Only committed, read-back Orbit rows count. Historical bare rowcounts are not proof."""
    hk = housekeeping if isinstance(housekeeping, dict) else {}
    result = hk.get("memory_optimization")
    src = result if isinstance(result, dict) else {}
    before, after, removed = (src.get("kv_cache_expired_" + suffix)
                              for suffix in ("before", "after", "pruned"))
    status = src.get("kv_cache_status")
    valid = (hk.get("ok") is True and hk.get("dry_run") is False
             and src.get("ok") is True and status == "committed_and_read_back"
             and all(type(v) is int and v >= 0 for v in (before, after, removed))
             and after == 0 and before - after == removed)
    statuses = ("not_attempted", "caller_transaction_pending", "checkpoint_unconfirmed",
                "database_unavailable", "safety_veto", "change_unconfirmed", "commit_unconfirmed",
                "rollback_unconfirmed", "readback_unconfirmed")
    return {"status": "committed_and_read_back" if valid else (status if status in statuses else "unverified"),
            "scope": "expired_orbit_cache_rows_only",
            "before": before if valid else None, "after": after if valid else None,
            "confirmed_rows_pruned": removed if valid else None,
            "ram_bytes_measured": None, "disk_bytes_measured": None}


def _cycle_measurements(housekeeping=None, dns=None, ram=None):
    """Project bounded typed observations, never derive benefit from an action token."""
    import math
    hk = housekeeping if isinstance(housekeeping,dict) else {}
    dns = dns if isinstance(dns,dict) else {}
    ram = ram if isinstance(ram,dict) else {}
    out = {}
    cache = _cache_retention_view(hk)
    if cache["status"] == "committed_and_read_back":
        out["orbit_expired_cache_rows"] = cache
    if hk.get("ok") is True and hk.get("dry_run") is False:
        before, after = hk.get("free_disk_before_bytes"), hk.get("free_disk_after_bytes")
        if all(type(v) is int and v >= 0 for v in (before,after)):
            out["volume_free_bytes"] = {"before":before, "after":after, "delta":after-before,
                                        "scope":"whole_volume_not_attributed_to_action"}
    if dns.get("triggered") is True:
        a,b=dns.get("dns_before_ms"),dns.get("dns_after_ms")
        if all(type(v) in (int,float) and 0 <= v < 60000 and math.isfinite(v) for v in (a,b)):
            out["dns_latency_ms"] = {"before":a, "after":b, "delta":b-a,
                                      "scope":"two_probes_not_causal_optimization_proof"}
    f = ram.get("quit_followup")
    if isinstance(f,dict):
        value = None
        if (f.get("state") == "exit_observed" and f.get("source") == "ps_absence_and_original_pids_confirmed_gone"
                and f.get("verified_scope") == "recorded_processes_at_observation_only"):
            value = ("exit_observed","recorded_original_processes_only")
        elif f.get("state") == "still_running" and f.get("source") == "observed_current_user_process":
            # Name or bundle may belong to a new instance after a relaunch.
            value = ("matching_process_seen","current_user_match_not_original_pid_continuity")
        elif f.get("state") == "unavailable":
            value = ("unavailable","no_confirmed_followup")
        if value:
            out["ram_process_followup"] = {"state":value[0],"scope":value[1],"memory_gain_attributed_mb":None}
    return out


def _cycle_attempts(housekeeping=None, dns=None, ram=None):
    """Known attempts only; missing tokens cannot undo a typed attempt."""
    hk = housekeeping if isinstance(housekeeping,dict) else {}
    dns = dns if isinstance(dns,dict) else {}
    ram = ram if isinstance(ram,dict) else {}
    out = {}
    if hk.get("dry_run") is False:
        out["housekeeping"] = "invoked_effect_not_inferred"
    if dns.get("triggered") is True:
        out["dns_cache_flush"] = ("reported_success" if dns.get("ok") is True else
                                  "reported_failure" if dns.get("ok") is False else "outcome_unverified")
    if ram.get("quit_requested") is True:
        out["graceful_quit"] = "request_reported_not_termination"
    return out


def _write_cycle_lifecycle(now: float, actions: List[str],
                           paused: Optional[Dict[str, Any]] = None,
                           governor_state: Optional[str] = None,
                           journal_recovery: Optional[Dict] = None,
                           security_tiers: Optional[List[Dict]] = None,
                           lifecycle_path: Optional[str] = None, *, legacy_log_status="not_checked",
                           measurements=None, attempted_operations=None) -> bool:
    """Record standard/paused cycles reaching this reporting point, not early crashes.

    Previously only intelligence_cycle wrote a record, and only when
    not emergency-stopped; actual auto actions had no lifecycle trail.
    """
    try:
        from sys_optimizer import intelligence as _intel

        paused = paused or {}
        measures = measurements if isinstance(measurements,dict) else {}
        attempted = attempted_operations if isinstance(attempted_operations,dict) else {}
        if legacy_log_status not in ("observed_on_readback","readback_unconfirmed","write_failed"):
            legacy_log_status = "not_checked"
        # Some paused ticks still contain explicit/manual or earlier
        # recovery work. A blanket rollback assertion would be false.
        journal = journal_recovery if isinstance(journal_recovery,dict) else {}
        safe_tokens = {"noop", "emergency_stop", "safe_mode", "dashboard_refreshed", "dashboard_refresh_failed"}
        only_receipts = all(isinstance(a,str) and (a in safe_tokens or a.startswith("dns_repair_skipped:"))
                            for a in actions)
        no_action = (only_receipts and not attempted and not measures and
                     not journal.get("recovered") and not journal.get("unresolved"))
        rec = _intel.lifecycle_record(
            "auto_cycle",
            {"observe": {"governor_state": governor_state},
             "analyze": {"paused": bool(paused.get("paused")),
                         "pause_reason": paused.get("reason")},
             "crosscheck": {"security_tiers": security_tiers or [],
                            "journal_recovery": journal_recovery,
                            "journal_recovery_scope":"upstream_report_not_current_rollback_proof"},
             "act": ("paused:" + str(paused.get("reason"))
                     if paused.get("paused") else list(actions)),
             "measure": {"status":"observations_present" if measures else "not_measured",
                         "observations":measures},
             "verify": {"legacy_cycle_log":legacy_log_status,
                        "overall_optimization":"not_established_by_cycle_log"},
             "rollback": {"status":"not_applicable" if no_action else "unverified",
                          "scope":"reported_system_actions",
                          "reason":"no_recorded_system_action" if no_action else "no_action_specific_rollback_evidence"}},
            now=now)
        rec["evidence_schema"] = 2
        # A late safety pause or earlier explicit manual action may coexist.
        # Preserve the historical act field AND all reported actions.
        rec["reported_actions"] = list(actions)
        rec["attempted_operations"] = attempted
        if lifecycle_path:
            return _intel.append_lifecycle(rec, path=lifecycle_path) is True
        return _intel.append_lifecycle(rec) is True
    except Exception:
        return False


def _refresh_dashboard_cycle(
    conn: Any,
    cfg: Dict[str, Any],
    snap: Dict[str, Any],
    paused: Optional[Dict[str, Any]] = None,
    now_epoch: Optional[float] = None,
    heavy_deferred: bool = False,
    path: Optional[str] = None,
) -> Dict[str, Any]:
    """Bounded dashboard.html regeneration for the normal cycle.

    Previously only an explicit --gui wrote dashboard.html, so it went
    stale indefinitely. Now: throttled (default 15 min), atomic,
    fail-open, never opens a browser. When due and not paused /
    heavy-deferred, a full gui-mode snapshot is collected so all 18
    sections stay populated; otherwise the cycle snapshot is used and
    the page is labelled partial (missing sections render
    unavailable, never invented). Emergency stop skips the write
    entirely; safe mode still refreshes, labelled PAUSED, because
    this is a non-destructive reporting write.
    """
    try:
        from sys_optimizer import dashboard as _dash

        now = float(now_epoch if now_epoch is not None
                    else (snap.get("telemetry") or {}).get("epoch")
                    or time.time())
        target = path or DASHBOARD_HTML
        decision = _dash.dashboard_refresh_due(
            cfg=cfg, path=target, now_epoch=now, paused=paused)
        if not decision["due"]:
            return {"ok": not str(decision["reason"]).startswith(
                        ("stat_failed", "safety_unverified")),
                    "written": False, "skipped": True,
                    "reason": decision["reason"], "path": target,
                    "interval_sec": decision["interval_sec"]}
        use_snap = snap
        partial_reason: Optional[str] = None
        if paused and paused.get("paused"):
            partial_reason = "safe_mode_cycle_snapshot"
        elif heavy_deferred:
            partial_reason = "heavy_scans_deferred"
        else:
            try:
                use_snap = build_snapshot(
                    cfg, {"mode": "gui", "clean": False, "deep": False},
                    ro_conn=conn, read_only=True)
            except Exception:
                use_snap = snap
                partial_reason = "full_snapshot_failed"
        if use_snap is not snap:
            # A fresh GUI snapshot has new telemetry. Only the current-cycle
            # duplicate receipt and the scheduled policy belong to this tick.
            cycle_fields = {}
            evidence = snap.get("duplicate_stage_evidence") or {}
            if evidence.get("origin") == "current_cycle":
                cycle_fields["duplicate_stage_evidence"] = evidence
            if "automatic_cleanup_policy" in snap:
                cycle_fields["automatic_cleanup_policy"] = snap["automatic_cleanup_policy"]
            if cycle_fields:
                use_snap = dict(use_snap, **cycle_fields)
        return _dash.refresh_dashboard_if_due(
            use_snap, cfg=cfg, now_epoch=now, path=target,
            paused=paused, force=True,
            history_fn=lambda: _fetch_history_payload(conn, limit=96),
            source="auto_cycle", partial_reason=partial_reason)
    except Exception as exc:  # fail-open: never break the cycle
        return {"ok": False, "written": False, "skipped": True,
                "reason": "refresh_failed:{}".format(type(exc).__name__),
                "path": path or DASHBOARD_HTML}


def print_help() -> None:
    print(
        """sys-auto-optimize (sysopt / orbit v3) — macOS Apple Silicon Intelligence & Self-Healing Platform

Usage:
  sysopt                          Run background telemetry, Colima guard, orphan preview,
                                  pressure alerts, SQLite snapshot, gated 6h cleanup, and
                                  throttled (15 min) dashboard.html regeneration
  sysopt --status                 Read-only summary with Health Score, coalitions & logs
  sysopt --json                   Read-only JSON output (composable with any diagnostic flag)
  sysopt --logs [--lines N]       Read-only last N lines of optimizer log (default 30)
  sysopt --doctor                 Read-only syntax, plist, LaunchAgent, DB & boundary checks
  sysopt --dry-run                Read-only preview of actions (composable with mutating flags)
  sysopt --clean                  Force immediate safe cache, temp & log cleanup pass
  sysopt --deep-clean             Include safe package-manager store/cache prune (uv/npm/pnpm/bun)
  sysopt --collect                Snapshot telemetry, baselines, alerts & twin to SQLite WAL DB

Command Center, Telemetry & Forensics (100% Read-Only unless --accept-baseline / --ack / --resolve):
  sysopt --dashboard [--watch N]  Dark-mode ANSI terminal dashboard (alias: --tui)
  sysopt --gui [--no-open]        Generate 18-section offline dark-mode dashboard.html & open
  sysopt --serve [--no-open]      Start read-only local HTTP server (127.0.0.1:0, 600s idle stop)
  sysopt --full-audit [--deep]    Full 18-domain read-only system audit
  sysopt --health                 Weighted 0-100 Health Score & exact category criteria
  sysopt --performance            Mach per-core CPU %, vm_stat, coalition memory & leak analysis
  sysopt --storage [--dupes]      APFS volume, snapshots, caches (--dupes [--path dir] report-only)
  sysopt --battery                AppleSmartBattery & calibrated SPPowerDataType health, watts & assertions
  sysopt --thermal                Thermal sysload, NSProcessInfo state & adaptive schedule profile
  sysopt --display                Apple Silicon GPU cores & display topology (cached SPDisplaysDataType)
  sysopt --peripherals            USB, Bluetooth, Audio endpoints & SSD SMART/NVMe wear
  sysopt --sleep-wake             pmset Sleep/DarkWake/UserWake analysis, sleep drain & boot history
  sysopt --network [--deep]       netstat -ibn/-anv, ifconfig, DNS, proxy & TCC-safe Wi-Fi summary
  sysopt --network-diagnose       M4 active network/DNS/gateway/VPN diagnostics
  sysopt --dry-run-optimize       Preview ORBIT 2.1 dev-cache, DNS self-heal & notifications (read-only)
  sysopt --daily-selftest         Run 8-point live working self-test (strictly read-only)
  sysopt --culprit                Top memory coalition by phys_footprint (read-only)
  sysopt --dup-undo --batch ID    Preview a recorded exact-copy batch without moving files
                                  --confirm requests restore, subject to fresh safety checks
  sysopt --dev-cache              Dev-cache dry-run manifest; --confirm = Trash+undo
  sysopt --watchdog               Alert once if Orbit log silent >15 min (stamp only)
  sysopt --perf-audit             Measured login/DNS/pmset/disk/heavy audit (read-only)
  sysopt --network-quality --confirm  On-demand Apple networkQuality benchmark
  sysopt --network-optimize --profile <name>  Set M4 network profile (balanced/performance/low_data/low_latency)
  sysopt --security [--verify-hashes]  Read-only sockets, LaunchAgents, posture, perms & SHA-256 drift
  sysopt --security --accept-baseline  Record current files/sockets/LaunchAgents as security baseline
  sysopt --privacy                SSH/dotfile perms, stealth mode, sharing, TCC bounds & symlinks
  sysopt --applications [--deep]  .app inventory via Info.plist + Mach-O arm64/x86_64 parser
  sysopt --app-policies           M5 advisory-only application resource policies & classifications
  sysopt --compatibility [--deep] Apple Silicon vs Universal vs Rosetta 2 compatibility posture
  sysopt --services               LaunchAgent, Postgres 5432, Colima/Docker & active command guards
  sysopt --developer              Toolchain audit, PATH shadows, clean env-i check & git repo health
  sysopt --docker                 Colima/Docker config, guards & inventory (zero cold-start)
  sysopt --postgres               Postgres 19 cluster, pgdata/pglogs, pg_isready & psql DB summary
  sysopt --backups                SHA-256 config backups, Time Machine status & APFS local snapshots
  sysopt --incidents              DiagnosticReports (.ips/.diag/.crash/.shutdownStall) & boot anomalies
  sysopt --timeline [--limit N] [--hours H]  Unified cross-domain chronological timeline
  sysopt --history [--limit N] [--hours H]   SQLite telemetry & cleanup/heal history

Forecasting, Twin, Governor, Operations & Copilot:
  sysopt --forecast               Multi-resource OLS horizons & cross-resource correlations
  sysopt --twin [--what-if SCEN]  Digital Twin baselines, dependency graph & zero-side-effect simulator
  sysopt --what-if <scenario>     Run deterministic what-if simulation (docker_up, xcode_build, ...)
  sysopt --profiles               List Governor profiles and active/recommended selection
  sysopt --governor               Read-only M3 smoothness-first governor & admission status
  sysopt --profile <name>         Switch Governor profile atomically (eco/balanced/performance/...)
  sysopt --alerts [--ack ID | --resolve ID]  Inspect or manage Smart Alert Center alerts
  sysopt --approvals [--approve ID | --reject ID]  Inspect or decide Class B Approval Center queue
  sysopt --effectiveness [--limit N]  Pre/post self-heal & cleanup metric deltas
  sysopt --plugins [--plugin-id ID] [--verify-plugins]  Discover/run sandboxed READ_ONLY plugins
  sysopt --copilot [--ask "Q"]    Local-first deterministic Q&A Copilot with cited evidence
  sysopt --ask "Q"                Ask Copilot directly (read-only, zero external calls)

Self-Healing & Backup:
  sysopt --self-heal [--rule ID]  Run Class A rules and queue Class B approvals (--dry-run)
  sysopt --self-heal --rule orphan_process_sweep --confirm  Signal rechecked idle orphans
  sysopt --backup [--reason TXT]  Create SHA-256 verified snapshot of optimizer, wrappers & shell configs
  sysopt --rollback [ID]          Verify SHA-256 manifest & restore snapshot (supports --dry-run)
  sysopt --help, -h               Show this help message"""
    )


def parse_args(argv: List[str]) -> Dict[str, Any]:
    """Parse CLI arguments strictly before any lock or mutation; unknown flags exit 2."""
    opts: Dict[str, Any] = {
        "mode": "run",
        "json": False,
        "dry_run": False,
        "clean": False,
        "deep_clean": False,
        "deep": False,
        "gui": False,
        "serve": False,
        "no_open": False,
        "watch": None,
        "dupes": False,
        "dupes_path": None,
        "confirm": False,
        "verify_hashes": False,
        "accept_baseline": False,
        "lines": 30,
        "limit": 24,
        "hours": None,
        "rule": None,
        "reason": "manual",
        "rollback_id": None,
        "dup_batch_id": None,
        "profile_name": None,
        "plugin_id": None,
        "verify_plugins": False,
        "ask": None,
        "ack_id": None,
        "resolve_id": None,
        "approve_id": None,
        "reject_id": None,
        "what_if": None,
        "manual_mode": False,
    }

    primary_modes = {
        "--status": "status",
        "--logs": "logs",
        "--doctor": "doctor",
        "--dashboard": "dashboard",
        "--tui": "dashboard",
        "--health": "health",
        "--performance": "performance",
        "--storage": "storage",
        "--battery": "battery",
        "--thermal": "thermal",
        "--security": "security",
        "--services": "services",
        "--developer": "developer",
        "--history": "history",
        "--recommend": "recommend",
        "--self-heal": "self_heal",
        "--backup": "backup",
        "--rollback": "rollback",
        "--collect": "collect",
        "--network": "network",
        "--network-diagnose": "network_diagnose",
        "--network-quality": "network_quality",
        "--network-optimize": "network_optimize",
        "--privacy": "privacy",
        "--applications": "applications",
        "--app-policies": "app_policies",
        "--compatibility": "compatibility",
        "--docker": "docker",
        "--postgres": "postgres",
        "--backups": "backups",
        "--incidents": "incidents",
        "--timeline": "timeline",
        "--forecast": "forecast",
        "--profiles": "profiles",
        "--governor": "governor",
        "--plugins": "plugins",
        "--copilot": "copilot",
        "--full-audit": "full_audit",
        "--display": "display",
        "--peripherals": "peripherals",
        "--sleep-wake": "sleep_wake",
        "--alerts": "alerts",
        "--approvals": "approvals",
        "--effectiveness": "effectiveness",
        "--twin": "twin",
        "--dry-run-optimize": "dry_run_optimize",
        "--daily-selftest": "daily_selftest",
        "--culprit": "culprit",
        "--dev-cache": "dev_cache",
        "--watchdog": "watchdog",
        "--perf-audit": "perf_audit",
        "--dup-undo": "dup_undo",
    }

    i = 0
    n = len(argv)
    while i < n:
        tok = argv[i]
        if tok in ("-h", "--help"):
            opts["mode"] = "help"
        elif tok == "--json":
            opts["json"] = True
        elif tok == "--dry-run":
            opts["dry_run"] = True
        elif tok == "--deep":
            opts["deep"] = True
        elif tok == "--clean":
            opts["clean"] = True
            opts["manual_mode"] = True
        elif tok == "--deep-clean":
            opts["clean"] = True
            opts["deep_clean"] = True
            opts["manual_mode"] = True
        elif tok == "--gui":
            opts["gui"] = True
            if opts["mode"] in ("run", "dashboard"):
                opts["mode"] = "gui"
        elif tok == "--serve":
            opts["serve"] = True
            if opts["mode"] in ("run", "dashboard"):
                opts["mode"] = "serve"
        elif tok == "--no-open":
            opts["no_open"] = True
        elif tok == "--watch":
            if i + 1 < n and argv[i + 1].isdigit():
                val = int(argv[i + 1])
                if val <= 0:
                    raise ValueError("--watch interval must be > 0")
                opts["watch"] = val
                i += 1
            else:
                opts["watch"] = 2
        elif tok == "--dupes":
            opts["dupes"] = True
            if opts["mode"] == "run":
                opts["mode"] = "storage"
        elif tok == "--path":
            if i + 1 >= n:
                raise ValueError("--path requires a directory argument")
            opts["dupes_path"] = argv[i + 1]
            i += 1
        elif tok == "--verify-hashes":
            opts["verify_hashes"] = True
        elif tok == "--batch":
            from sys_optimizer.perf_plus import DUP_BATCH_NAME
            if (opts["dup_batch_id"] is not None or i + 1 >= n
                    or not DUP_BATCH_NAME.fullmatch(argv[i + 1])):
                raise ValueError("--batch requires one generated dup-undo-Orbit-dup-….json batch ID, not a path")
            opts["dup_batch_id"] = argv[i + 1]
            i += 1
        elif tok == "--confirm":
            opts["confirm"] = True
        elif tok == "--accept-baseline":
            opts["accept_baseline"] = True
            opts["manual_mode"] = True
            if opts["mode"] == "run":
                opts["mode"] = "security"
        elif tok == "--lines":
            if i + 1 >= n or not argv[i + 1].isdigit() or int(argv[i + 1]) <= 0:
                raise ValueError("--lines requires a positive integer")
            opts["lines"] = int(argv[i + 1])
            i += 1
        elif tok == "--limit":
            if i + 1 >= n or not argv[i + 1].isdigit() or int(argv[i + 1]) <= 0:
                raise ValueError("--limit requires a positive integer")
            opts["limit"] = int(argv[i + 1])
            i += 1
        elif tok == "--hours":
            if i + 1 >= n or not argv[i + 1].isdigit() or int(argv[i + 1]) <= 0:
                raise ValueError("--hours requires a positive integer")
            opts["hours"] = int(argv[i + 1])
            i += 1
        elif tok == "--rule":
            if i + 1 >= n or argv[i + 1].startswith("-"):
                raise ValueError("--rule requires a rule identifier")
            opts["rule"] = argv[i + 1]
            i += 1
        elif tok == "--reason":
            if i + 1 >= n:
                raise ValueError("--reason requires a text argument")
            opts["reason"] = argv[i + 1]
            i += 1
        elif tok == "--rollback":
            opts["mode"] = "rollback"
            opts["manual_mode"] = True
            if i + 1 < n and not argv[i + 1].startswith("-"):
                opts["rollback_id"] = argv[i + 1]
                i += 1
        elif tok == "--profile":
            if i + 1 >= n or argv[i + 1].startswith("-"):
                raise ValueError("--profile requires a profile name")
            opts["profile_name"] = argv[i + 1]
            opts["manual_mode"] = True
            if opts["mode"] == "run":
                opts["mode"] = "profiles"
            i += 1
        elif tok == "--plugin-id":
            if i + 1 >= n or argv[i + 1].startswith("-"):
                raise ValueError("--plugin-id requires a plugin id")
            opts["plugin_id"] = argv[i + 1]
            if opts["mode"] == "run":
                opts["mode"] = "plugins"
            i += 1
        elif tok == "--verify-plugins":
            opts["verify_plugins"] = True
            if opts["mode"] == "run":
                opts["mode"] = "plugins"
        elif tok == "--ask":
            if i + 1 >= n or not argv[i + 1].strip():
                raise ValueError("--ask requires a non-empty question string")
            if len(argv[i + 1]) > 512:
                raise ValueError("--ask question exceeds 512 characters")
            opts["ask"] = argv[i + 1]
            if opts["mode"] == "run":
                opts["mode"] = "copilot"
            i += 1
        elif tok == "--ack":
            if i + 1 >= n or not argv[i + 1].isdigit() or int(argv[i + 1]) <= 0:
                raise ValueError("--ack requires a positive alert id")
            opts["ack_id"] = int(argv[i + 1])
            opts["manual_mode"] = True
            if opts["mode"] == "run":
                opts["mode"] = "alerts"
            i += 1
        elif tok == "--resolve":
            if i + 1 >= n or not argv[i + 1].isdigit() or int(argv[i + 1]) <= 0:
                raise ValueError("--resolve requires a positive alert id")
            opts["resolve_id"] = int(argv[i + 1])
            opts["manual_mode"] = True
            if opts["mode"] == "run":
                opts["mode"] = "alerts"
            i += 1
        elif tok == "--approve":
            if i + 1 >= n or not argv[i + 1].isdigit() or int(argv[i + 1]) <= 0:
                raise ValueError("--approve requires a positive approval id")
            opts["approve_id"] = int(argv[i + 1])
            opts["manual_mode"] = True
            if opts["mode"] == "run":
                opts["mode"] = "approvals"
            i += 1
        elif tok == "--reject":
            if i + 1 >= n or not argv[i + 1].isdigit() or int(argv[i + 1]) <= 0:
                raise ValueError("--reject requires a positive approval id")
            opts["reject_id"] = int(argv[i + 1])
            opts["manual_mode"] = True
            if opts["mode"] == "run":
                opts["mode"] = "approvals"
            i += 1
        elif tok == "--what-if":
            if i + 1 >= n or argv[i + 1].startswith("--") or not argv[i + 1].strip():
                raise ValueError("--what-if requires a scenario name")
            if len(argv[i + 1]) > 512:
                raise ValueError("--what-if scenario exceeds 512 characters")
            opts["what_if"] = argv[i + 1]
            if opts["mode"] == "run":
                opts["mode"] = "twin"
            i += 1
        elif tok in primary_modes:
            m = primary_modes[tok]
            if tok in ("--dashboard", "--tui") and opts["gui"]:
                opts["mode"] = "gui"
            elif tok in ("--dashboard", "--tui") and opts["serve"]:
                opts["mode"] = "serve"
            else:
                opts["mode"] = m
            if m in ("self_heal", "backup", "collect"):
                opts["manual_mode"] = True
        else:
            raise ValueError(f"unknown option '{tok}'")
        i += 1

    if opts["mode"] == "dashboard" and opts["gui"]:
        opts["mode"] = "gui"
    elif opts["mode"] == "dashboard" and opts["serve"]:
        opts["mode"] = "serve"
    elif opts["mode"] == "run" and opts["json"] and not opts["clean"] and not opts["dry_run"]:
        opts["mode"] = "json"
    elif opts["mode"] == "run" and opts["dry_run"] and not opts["clean"]:
        opts["mode"] = "dry_run"

    if opts["dup_batch_id"] is not None:
        permitted = {"--dup-undo","--batch","--confirm","--dry-run","--json",opts["dup_batch_id"]}
        if opts["mode"] != "dup_undo" or argv.count("--dup-undo") != 1 or any(arg not in permitted for arg in argv):
            raise ValueError("a selected --batch is only valid with --dup-undo and optional --dry-run/--json/--confirm")
        if not opts["confirm"]:
            opts["dry_run"] = True
    return opts


def is_read_only_invocation(opts: Dict[str, Any]) -> bool:
    """Return True iff the parsed options require zero disk/DB/process mutations."""
    if opts["dry_run"]:
        return True
    mode = opts["mode"]
    if mode in (
        "help",
        "logs",
        "status",
        "json",
        "doctor",
        "dashboard",
        "health",
        "performance",
        "storage",
        "battery",
        "thermal",
        "services",
        "developer",
        "history",
        "recommend",
        "serve",
        "dry_run",
        "dry_run_optimize",
        "daily_selftest",
        "governor",
        "network_diagnose",
        "app_policies",
        "network",
        "privacy",
        "applications",
        "compatibility",
        "docker",
        "postgres",
        "backups",
        "incidents",
        "timeline",
        "forecast",
        "plugins",
        "copilot",
        "full_audit",
        "display",
        "peripherals",
        "sleep_wake",
        "effectiveness",
        "twin",
        "culprit",
        "perf_audit",
        "watchdog",
    ):
        return True
    if mode == "dev_cache" and not opts["confirm"]:
        return True
    if mode == "security" and not opts["accept_baseline"]:
        return True
    if mode == "profiles" and not opts["profile_name"]:
        return True
    if mode == "alerts" and opts["ack_id"] is None and opts["resolve_id"] is None:
        return True
    if mode == "approvals" and opts["approve_id"] is None and opts["reject_id"] is None:
        return True
    return False


def _fetch_history_payload(ro_conn, limit: int = 48, hours: Optional[int] = None) -> Dict[str, Any]:
    """Read SQLite telemetry_samples & cleanup_events safely (returns empty if DB absent)."""
    from sys_optimizer.backup import list_backups

    if ro_conn is None:
        return {"db_present": False, "telemetry": [], "cleanup_events": [], "backups": list_backups()}
    try:
        where_clause = ""
        params: Tuple[Any, ...] = (limit,)
        if hours:
            cutoff = int(time.time()) - hours * 3600
            where_clause = "WHERE epoch >= ? "
            params = (cutoff, limit)
        trows = ro_conn.execute(
            f"""
            SELECT epoch, ts_iso, free_pct, vm_pressure, swap_used_bytes, cpu_user_pct,
                   cpu_sys_pct, cpu_idle_pct, load_1m, disk_avail_bytes, disk_used_bytes,
                   disk_cap_pct, caches_total_bytes, battery_pct, on_battery,
                   battery_power_mw, thermal_state, thermal_label, health_score, colima_running
            FROM telemetry_samples
            {where_clause}ORDER BY epoch DESC LIMIT ?
            """,
            params,
        ).fetchall()
        crows = ro_conn.execute(
            """
            SELECT epoch, ts_iso, source, rule_id, action, target, bytes_reclaimed, status
            FROM cleanup_events
            ORDER BY epoch DESC LIMIT ?
            """,
            (limit,),
        ).fetchall()
        return {
            "db_present": True,
            "telemetry": [dict(r) for r in reversed(trows)],
            "cleanup_events": [dict(r) for r in crows],
            "backups": list_backups(),
        }
    except Exception:
        return {"db_present": False, "telemetry": [], "cleanup_events": [], "backups": list_backups()}


def build_snapshot(
    cfg: Dict[str, int],
    opts: Dict[str, Any],
    ro_conn=None,
    read_only: bool = True,
) -> Dict[str, Any]:
    """Assemble unified v1/v2-compatible + ORBIT v3 telemetry snapshot with lazy domain loading."""
    from sys_optimizer.dev_env import probe_services
    from sys_optimizer.power import collect_power_detail
    from sys_optimizer.predict import build_recommendations, compute_health_score, compute_predictions
    from sys_optimizer.resources import collect_processes, compute_cpu_usage
    from sys_optimizer.security import audit_security
    from sys_optimizer.storage import collect_cache_sizes
    from sys_optimizer.telemetry import collect_fast_telemetry

    import threading  # already loaded via subprocess; avoids
    # concurrent.futures (+logging/queue, ~29 modules) every cycle

    mode = opts["mode"]
    deep = bool(opts.get("deep"))
    full_set = mode in ("full_audit", "gui", "serve")
    tui_set = mode == "dashboard"

    # Run subprocess-heavy collect_processes concurrently while main
    # thread uses ro_conn safely (plain Thread: same overlap, no
    # concurrent.futures import cost on the 5-min cycle)
    _proc_box: Dict[str, Any] = {}

    def _collect_procs() -> None:
        try:
            # Reuse this tick's existing, complete ps enumeration only when
            # a previous graceful-quit request needs verification. No extra
            # process command, no full list in DB/JSON or manual read-only runs.
            needs_followup = False
            if mode == "run" and not read_only:
                from sys_optimizer.perf_plus import ram_guard_followup_due
                needs_followup = ram_guard_followup_due()
            _proc_box["result"] = (collect_processes(15, observe_quit=True) if needs_followup
                                   else collect_processes(15))
        except BaseException as _exc:  # re-raised on main thread below
            _proc_box["error"] = _exc

    _proc_thread = threading.Thread(target=_collect_procs, daemon=True)
    _proc_thread.start()
    try:
        tel = collect_fast_telemetry(cfg, ro_conn=ro_conn)
        sample_cpu = mode in ("performance", "dashboard", "gui", "serve", "full_audit")
        cpu_use = compute_cpu_usage(tel["cpu"], ro_conn=ro_conn, sample_if_missing=sample_cpu,
                                    sample_epoch=tel.get("epoch"))
        force_storage = mode in ("storage", "collect") or bool(opts.get("clean"))
        storage = collect_cache_sizes(
            ro_conn=ro_conn,
            force_live=force_storage,
            include_snapshots=(mode == "storage" or full_set),
        )
        force_sec = mode in ("security", "health", "collect") or full_set
        sec_data = audit_security(
            ro_conn=ro_conn,
            force_live=force_sec,
            verify_hashes=bool(opts.get("verify_hashes")),
        )
    finally:
        _proc_thread.join()
    if "error" in _proc_box:
        raise _proc_box["error"]
    procs = _proc_box["result"]

    force_power = mode in ("battery", "health", "collect") or full_set
    # Previous cycle epoch (indexed) feeds sleep/wake detection, which
    # previously always received None and reported "unavailable".
    _prev_epoch = None
    if ro_conn is not None:
        try:
            _row = ro_conn.execute(
                "SELECT MAX(epoch) FROM telemetry_samples "
                "WHERE epoch < ?", (tel["epoch"],)).fetchone()
            if _row and _row[0]:
                _prev_epoch = float(_row[0])
        except Exception:
            _prev_epoch = None
    power_detail = collect_power_detail(
        tel, processes=procs, ro_conn=ro_conn, force_live=force_power,
        cfg=cfg, last_seen_epoch=_prev_epoch,
        # Assertions subprocess only where displayed/persisted.
        include_assertions=not (mode == "run" and not opts.get("json")),
    )

    deep_srv = mode in ("services", "doctor", "developer", "collect", "run") or bool(opts.get("clean")) or full_set
    services = probe_services(cfg, tel["power"], deep=deep_srv)

    dev_data: Optional[Dict[str, Any]] = None
    if mode in ("developer", "doctor") or full_set:
        from sys_optimizer.dev_env import audit_developer_env

        dev_data = audit_developer_env(ro_conn=ro_conn, force_live=(mode in ("developer", "doctor") or deep))

    preds = compute_predictions(ro_conn, tel, power_detail)
    health_score = compute_health_score(
        telemetry=tel,
        storage=storage,
        power_detail=power_detail,
        security_data=sec_data,
        services=services,
        dev_env=dev_data,
        processes=procs,
        leak_alerts=preds.get("rss_leaks"),
    )

    recent_logs = read_recent_legacy_logs(limit=5)
    v1_top_apps = [
        {
            "name": app["name"],
            "rss_mb": app["rss_mb"],
            "procs": app["procs"],
            "phys_footprint_mb": app["phys_footprint_mb"],
            "category": app["category"],
            "cpu_pct": app["cpu_pct"],
            "coalition_key": app["coalition_key"],
        }
        for app in procs["top_apps"]
    ]

    snapshot: Dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "version": VERSION,
        "mode": mode,
        "read_only": read_only,
        "timestamp": tel["timestamp"],
        "epoch": tel["epoch"],
        "memory": {
            "total_gib": tel["memory"]["total_gib"],
            "free_pct": tel["memory"]["free_pct"],
            "vm_pressure_level": tel["memory"]["vm_pressure_level"],
            "vm_pressure_label": tel["memory"]["vm_pressure_label"],
            "swap_used": tel["memory"]["swap_used"],
            "swap_total": tel["memory"]["swap_total"],
            "vm_stat": tel["memory"]["vm_stat"],
        },
        "disk": {
            "mount": tel["disk"]["mount"],
            "total_kb": tel["disk"]["total_kb"],
            "used_kb": tel["disk"]["used_kb"],
            "avail_kb": tel["disk"]["avail_kb"],
            "avail_gib": tel["disk"]["avail_gib"],
            "capacity_pct": tel["disk"]["capacity_pct"],
            "critical": tel["disk"]["critical"],
        },
        "power": {
            "source": tel["power"]["source"],
            "on_battery": tel["power"]["on_battery"],
            "battery_pct": tel["power"]["battery_pct"],
            "battery_state": tel["power"]["battery_state"],
            "low_power_mode": tel["power"]["low_power_mode"],
        },
        "sysload": {
            "combined": tel["sysload"]["combined"],
            "user": tel["sysload"]["user"],
            "battery": tel["sysload"]["battery"],
            "thermal": tel["sysload"]["thermal"],
            "thermal_healthy": tel["sysload"]["thermal_healthy"],
            "thermal_state": tel["sysload"]["thermal_state"],
            "thermal_state_label": tel["sysload"]["thermal_state_label"],
        },
        "colima": {
            "running": services["colima"]["running"],
            "containers_running": services["colima"]["containers_running"],
            "idle_seconds": services["colima"]["idle_seconds"],
            "idle_limit": services["colima"]["idle_limit"],
            "watcher_pid": services["colima"]["watcher_pid"],
            "active_docker_cmds": services["colima"]["active_docker_cmds"],
        },
        "heavy_pass": tel["heavy_pass"],
        "caches_kb": storage["caches_kb"],
        "launch_agent": services["launch_agent"],
        "top_apps": v1_top_apps,
        "recent_logs": recent_logs,
        "health_score": health_score,
        "telemetry": tel,
        "cpu_usage": cpu_use,
        "processes": procs,
        "storage": storage,
        "battery_detail": power_detail,
        "security": sec_data,
        "services": services,
        "developer": dev_data,
        "predictions": preds,
        "recommendations": [],
    }

    # Conditionally populate ORBIT domains ONLY for modes that need them (keeps --status/--json <215ms)
    if mode == "network" or full_set or tui_set:
        from sys_optimizer.network import collect_network_intelligence

        snapshot["network"] = collect_network_intelligence(ro_conn=ro_conn, deep=(deep and mode == "network") or (deep and full_set))

    if mode == "privacy" or full_set:
        from sys_optimizer.security import collect_privacy_posture

        snapshot["privacy"] = collect_privacy_posture(ro_conn=ro_conn, force_live=True)

    if mode in ("applications", "compatibility") or full_set:
        from sys_optimizer.apps_compat import collect_applications, collect_compatibility

        if mode == "compatibility":
            snapshot["compatibility"] = collect_compatibility(ro_conn=ro_conn, deep=deep)
        else:
            apps_data = collect_applications(ro_conn=ro_conn, deep=deep)
            snapshot["applications"] = apps_data
            if full_set:
                counts = apps_data["compat_counts"]
                apps_list = apps_data["apps"]
                rosetta_only_apps = [a for a in apps_list if a["compat_class"] == "rosetta_only"]
                legacy_apps = [a for a in apps_list if a["compat_class"] == "legacy_unsupported"]
                univ_apps = [a for a in apps_list if a["compat_class"] == "universal"]
                total_cl = max(
                    1,
                    counts["apple_silicon_native"]
                    + counts["universal"]
                    + counts["rosetta_only"]
                    + counts["legacy_unsupported"],
                )
                snapshot["compatibility"] = {
                    "timestamp": apps_data["timestamp"],
                    "epoch": apps_data["epoch"],
                    "deep": deep,
                    "host_arch": apps_data["rosetta"]["host_arch"],
                    "rosetta": apps_data["rosetta"],
                    "total_apps": apps_data["total_apps"],
                    "compat_counts": counts,
                    "apple_silicon_ready_pct": round(
                        ((counts["apple_silicon_native"] + counts["universal"]) * 100.0) / total_cl, 1
                    ),
                    "rosetta_only_count": len(rosetta_only_apps),
                    "rosetta_only_apps": rosetta_only_apps,
                    "legacy_unsupported_count": len(legacy_apps),
                    "legacy_unsupported_apps": legacy_apps,
                    "universal_sample": [a["name"] for a in univ_apps[:15]],
                }

    if mode == "docker" or mode == "developer" or full_set:
        from sys_optimizer.dev_env import collect_docker_status

        snapshot["docker"] = collect_docker_status(cfg=cfg, power=tel["power"])

    if mode == "postgres" or mode == "developer" or full_set:
        from sys_optimizer.dev_env import collect_postgres_status

        snapshot["postgres"] = collect_postgres_status()

    if mode == "display" or full_set:
        from sys_optimizer.hardware_env import collect_display_info

        snapshot["display"] = collect_display_info(ro_conn=ro_conn, refresh=deep)

    if mode == "peripherals" or full_set:
        from sys_optimizer.hardware_env import collect_peripherals_info

        snapshot["peripherals"] = collect_peripherals_info(ro_conn=ro_conn, refresh=deep)

    if mode == "sleep_wake" or full_set:
        from sys_optimizer.hardware_env import collect_boot_info, collect_sleep_wake_info

        snapshot["sleep_wake"] = collect_sleep_wake_info(ro_conn=ro_conn, refresh=deep)
        snapshot["boot"] = collect_boot_info()

    if mode == "backups" or full_set or tui_set:
        from sys_optimizer.backup import collect_backups_overview

        snapshot["backups"] = collect_backups_overview(ro_conn=ro_conn, verify=(mode == "backups" or full_set))

    if mode in ("incidents", "alerts", "collect", "run") or full_set or tui_set:
        from sys_optimizer.incidents import collect_incidents

        snapshot["incidents"] = collect_incidents(ro_conn=ro_conn, days=14)

    if mode == "timeline" or full_set:
        from sys_optimizer.timeline import collect_timeline

        snapshot["timeline"] = collect_timeline(
            ro_conn=ro_conn,
            limit=int(opts.get("limit") or 50),
            hours=int(opts.get("hours") or 168),
        )

    if mode == "network_diagnose":
        from sys_optimizer.network import diagnose_network_and_dns

        snapshot["network_diagnose"] = diagnose_network_and_dns(ro_conn=ro_conn, cfg=cfg, probe_candidates=bool(opts.get("deep")))

    if mode == "forecast" or full_set or tui_set:
        from sys_optimizer.predict import collect_forecast

        snapshot["forecast"] = collect_forecast(ro_conn=ro_conn, snapshot=snapshot)

    if mode == "twin" or full_set or tui_set:
        from sys_optimizer.twin import collect_twin

        snapshot["twin"] = collect_twin(ro_conn=ro_conn, snapshot=snapshot)

    if mode == "profiles" or full_set or tui_set:
        from sys_optimizer.governor import get_active_profile, list_profiles, recommend_profile

        gov = get_active_profile(ro_conn=ro_conn, live=snapshot)
        gov["available_profiles"] = list_profiles()
        if gov.get("recommended") is None:
            gov["recommended"] = recommend_profile(snapshot)
        snapshot["governor"] = gov

    if mode in ("status", "app_policies", "applications") or full_set or tui_set:
        from sys_optimizer.core import get_cached
        from sys_optimizer.resources import evaluate_app_policies

        snapshot["ram_guard_decisions"] = _ram_guard_view(cfg)
        cached_ap = get_cached(ro_conn, "orbit_m5_app_policies") if ro_conn is not None else None
        if isinstance(cached_ap, dict) and mode == "status":
            snapshot["app_policies"] = cached_ap
        else:
            snapshot["app_policies"] = evaluate_app_policies(snapshot.get("processes"), cfg=cfg, rw_conn=None)

    if mode in ("status", "governor", "profiles") or full_set or tui_set:
        from sys_optimizer.governor import get_m3_governor_snapshot

        snapshot["governor_m3"] = get_m3_governor_snapshot(ro_conn=ro_conn, live=snapshot, cfg=cfg)

    if mode == "alerts" or full_set or tui_set:
        from sys_optimizer.incidents import list_alerts

        snapshot["alerts"] = list_alerts(ro_conn=ro_conn, limit=int(opts.get("limit") or 50))

    if mode == "approvals" or full_set or tui_set:
        from sys_optimizer.approvals import list_approvals

        snapshot["approvals"] = list_approvals(ro_conn=ro_conn)

    if mode == "effectiveness" or full_set:
        from sys_optimizer.self_heal import collect_effectiveness

        snapshot["effectiveness"] = collect_effectiveness(ro_conn=ro_conn, limit=int(opts.get("limit") or 25))

    if mode == "plugins" or full_set:
        from sys_optimizer.plugins import list_plugins, run_plugins

        if mode == "plugins":
            verify_plugins = bool(opts.get("verify_plugins"))
            snapshot["plugins_inventory"] = list_plugins(ro_conn=ro_conn, verify=verify_plugins)
            snapshot["plugins"] = run_plugins(
                ro_conn=ro_conn, plugin_id=opts.get("plugin_id"), verify=verify_plugins
            )
        else:
            snapshot["plugins"] = list_plugins(ro_conn=ro_conn, verify=False)

    if mode in ("run", "gui", "serve"):
        from sys_optimizer.duplicate_evidence import read_retained

        snapshot["duplicate_stage_evidence"] = read_retained(ro_conn)

    snapshot["recommendations"] = build_recommendations(snapshot)
    return snapshot


def _record_network_sample_fast(conn, snapshot: Dict[str, Any], deep: bool = False, *,
                                cfg: Optional[Dict[str, Any]] = None,
                                dns_repair_block: Optional[str] = "observation_only") -> Dict[str, Any]:
    """Record telemetry. Only an explicit, safely admitted scheduled cycle may repair DNS."""
    from sys_optimizer.network import evaluate_and_heal_dns, record_network_sample_v4

    now = snapshot["telemetry"]["epoch"]
    res = record_network_sample_v4(
        conn,
        cfg=cfg,
        live_net=snapshot.get("network"),
        now_epoch=now,
    )
    if isinstance(res, dict) and res.get("ok") and not res.get("skipped"):
        dns_ms = res.get("dns_latency_ms")
        gw_ms = res.get("gateway_rtt_ms")
        vpn_val = res.get("vpn_active")
        if dns_repair_block is None and not isinstance(cfg, dict):
            dns_repair_block = "safety_unverified:configuration_unavailable"
        if dns_repair_block is None and res.get("counter_status") == "default_route_unavailable":
            dns_repair_block = "default_route_unavailable"
        if (dns_repair_block is None and dns_ms is None and
                res.get("dns_probe_status") not in ("timeout", "nxdomain", "resolver_failure")):
            # Disabled probes, invalid hostnames and absent observations are
            # not evidence of a failed resolver.
            dns_repair_block = "dns_observation_unavailable"
        if dns_repair_block is not None:
            res["dns_self_heal"] = {"ok": True, "triggered": False, "eligible": None,
                                    "evaluation_skipped": True, "reason": dns_repair_block}
            return res
        heal = evaluate_and_heal_dns(
            rw_conn=conn,
            cfg=cfg,
            dns_ms=dns_ms,
            dns_ok=dns_ms is not None,
            gateway_rtt_ms=gw_ms,
            vpn_active=vpn_val,
            now_epoch=now,
            dry_run=False,
        )
        res["dns_self_heal"] = heal
    return res if isinstance(res, dict) else {"ok": False}


def _persist_snapshot(
    conn,
    cfg: Dict[str, int],
    snapshot: Dict[str, Any],
    mode_tag: str = "run",
    warm_heavy_caches: bool = False,
    *,
    dns_repair_block: Optional[str] = "observation_only",
) -> None:
    """Write telemetry_samples, process_samples, network_samples, alerts/incidents, twin_baselines, timeline & caches."""
    from sys_optimizer.incidents import sync_incidents_and_alerts
    from sys_optimizer.security import accept_security_baseline
    from sys_optimizer.twin import update_twin_baselines

    tel = snapshot["telemetry"]
    now = tel["epoch"]
    mem = tel["memory"]
    cpu = tel["cpu"]
    cpu_use = snapshot["cpu_usage"]
    disk = tel["disk"]
    dio = tel.get("disk_io") or {}
    pwr = tel["power"]
    sysload = tel["sysload"]
    sto = snapshot["storage"]
    pdet = snapshot["battery_detail"]
    sec = snapshot["security"]
    hs = snapshot["health_score"]

    compact_dio = {
        "available": bool(dio.get("available")),
        "epoch": dio.get("epoch"),
        "read_bytes": dio.get("read_bytes", 0),
        "write_bytes": dio.get("write_bytes", 0),
        "read_ops": dio.get("read_ops", 0),
        "write_ops": dio.get("write_ops", 0),
        "total_errors": dio.get("total_errors", 0),
        "delta_available": bool(dio.get("delta_available")),
        "delta": dio.get("delta") or {},
    }
    compact_payload = {
        "health_score": hs["total"],
        "grade": hs["grade"],
        "profile": pdet.get("adaptive_profile", {}).get("profile"),
        "disk_io": compact_dio,
    }

    cur = conn.execute(
        """
        INSERT INTO telemetry_samples(
            epoch, ts_iso, free_pct, vm_pressure, swap_used_bytes, swap_total_bytes,
            cpu_user_pct, cpu_sys_pct, cpu_idle_pct, load_1m, load_5m, load_15m,
            disk_avail_bytes, disk_used_bytes, disk_total_bytes, disk_cap_pct,
            caches_total_bytes, battery_pct, on_battery, battery_power_mw,
            thermal_state, thermal_label, health_score, colima_running, payload_json
        ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            now,
            tel["timestamp"],
            mem["free_pct"],
            mem["vm_pressure_level"],
            mem["swap_used_bytes"],
            mem["swap_total_bytes"],
            cpu_use.get("user_pct"),
            cpu_use.get("sys_pct"),
            cpu_use.get("idle_pct"),
            cpu["load_1m"],
            cpu["load_5m"],
            cpu["load_15m"],
            disk["avail_bytes"],
            disk["used_bytes"],
            disk["total_bytes"],
            disk["capacity_pct"],
            sto["total_reclaimable_bytes"],
            pwr["battery_pct"],
            1 if pwr["on_battery"] else 0,
            pdet.get("ioreg", {}).get("battery_power_mw"),
            sysload["thermal_state"],
            sysload["thermal"],
            hs["total"],
            1 if snapshot["colima"]["running"] else 0,
            json.dumps(compact_payload, separators=(",", ":")),
        ),
    )
    sample_id = cur.lastrowid

    for proc in snapshot["processes"].get("top_coalitions", [])[:15]:
        conn.execute(
            """
            INSERT INTO process_samples(
                sample_id, epoch, coalition_key, display_name, category,
                proc_count, phys_footprint_bytes, rss_bytes, cpu_pct
            ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                sample_id,
                now,
                proc["coalition_key"],
                proc["name"],
                proc["category"],
                proc["procs"],
                proc["phys_footprint_bytes"],
                proc["rss_bytes"],
                proc["cpu_pct"],
            ),
        )

    ht = cpu.get("host_ticks")
    if ht:
        conn.execute(
            """
            INSERT OR REPLACE INTO mach_cpu_baseline(
                id, epoch, user_ticks, sys_ticks, idle_ticks, nice_ticks, per_core_json
            ) VALUES(1, ?, ?, ?, ?, ?, ?)
            """,
            (
                now,
                ht["user"],
                ht["sys"],
                ht["idle"],
                ht["nice"],
                json.dumps(cpu.get("per_core_ticks", []), separators=(",", ":")),
            ),
        )

    set_cached(conn, "storage_caches_v2", 900, sto, now=now)
    if pdet.get("sppower"):
        # Cache unavailable results too (negative cache): otherwise a
        # failing system_profiler is retried every 5-min cycle.
        # --battery/--health force_live bypasses the cache.
        set_cached(conn, "sppower_v2", 3600, pdet["sppower"], now=now)
    set_cached(conn, "security_posture_v2", 900, sec["posture"], now=now)
    if dio.get("available"):
        set_cached(conn, "disk_io_baseline_v3", 3600, dio, now=now)

    # Seed initial security baseline once when empty
    cnt = conn.execute("SELECT COUNT(*) FROM security_baselines").fetchone()[0]
    if cnt == 0:
        accept_security_baseline(conn, now=now)

    # ORBIT v3 persistence: network_samples, incidents+alerts sync, twin_baselines, timeline
    net_sample = _record_network_sample_fast(conn, snapshot, deep=warm_heavy_caches,
                                           cfg=cfg, dns_repair_block=dns_repair_block)
    if isinstance(net_sample.get("dns_self_heal"), dict):
        snapshot["dns_self_heal"] = net_sample["dns_self_heal"]
    sync_res = sync_incidents_and_alerts(conn, snapshot)
    update_twin_baselines(conn)
    append_timeline_event(
        conn,
        domain="telemetry",
        kind=mode_tag,
        severity="info",
        summary=f"Snapshot ({mode_tag}): Health {hs['total']}/100 ({hs['grade']}), free={mem['free_pct']}%, disk={disk['avail_gib']}GiB",
        detail={
            "health_score": hs["total"],
            "alerts_opened": sync_res.get("opened", 0),
            "incidents_synced": sync_res.get("incidents_synced", 0),
        },
        epoch=now,
    )

    if warm_heavy_caches:
        # On explicit --collect, populate hardware/dev caches if missing/expired
        from sys_optimizer.core import get_cached

        if get_cached(conn, "hardware_env_sp_v3", now=now, max_age_override=1800) is None:
            from sys_optimizer.hardware_env import _fetch_hardware_sp

            sp_data, src = _fetch_hardware_sp(ro_conn=conn, refresh=True)
            if src == "live" and sp_data:
                set_cached(conn, "hardware_env_sp_v3", 1800, sp_data, now=now)
        if get_cached(conn, "diskutil_disk0_v3", now=now, max_age_override=1800) is None:
            from sys_optimizer.hardware_env import _collect_disk0_smart

            ssd = _collect_disk0_smart(ro_conn=conn, refresh=True)
            if ssd.get("available"):
                set_cached(conn, "diskutil_disk0_v3", 1800, ssd, now=now)
        if get_cached(conn, "sleep_wake_log_v3", now=now, max_age_override=1800) is None:
            from sys_optimizer.hardware_env import _parse_pmset_log

            sw_log, sw_src = _parse_pmset_log(ro_conn=conn, refresh=True)
            if sw_src == "live":
                set_cached(conn, "sleep_wake_log_v3", 1800, sw_log, now=now)
        if get_cached(conn, "dev_env_v2", now=now, max_age_override=1800) is None:
            from sys_optimizer.dev_env import audit_developer_env

            dev_cached = audit_developer_env(ro_conn=conn, force_live=True)
            if dev_cached.get("tools"):
                set_cached(conn, "dev_env_v2", 1800, dev_cached, now=now)
        if get_cached(conn, "apps_last_used_v3", now=now, max_age_override=1800) is None:
            from sys_optimizer.apps_compat import _collect_mdls_last_used, _scan_app_bundles

            bundles = _scan_app_bundles()
            lu_map = _collect_mdls_last_used([b["path"] for b in bundles], ro_conn=None)
            if lu_map:
                set_cached(conn, "apps_last_used_v3", 1800, lu_map, now=now)

    prune_retention(conn, cfg, now=now)


def _print_status_text(snapshot: Dict[str, Any]) -> None:
    tel = snapshot["telemetry"]
    mem = tel["memory"]
    disk = tel["disk"]
    sysload = tel["sysload"]
    pwr = tel["power"]
    col = snapshot["colima"]
    ckb = snapshot["caches_kb"]
    la = snapshot["launch_agent"]
    hp = snapshot["heavy_pass"]
    hs = snapshot["health_score"]
    cpu_use = snapshot.get("cpu_usage", {})

    print("=== Mac Auto-Optimizer Status (ORBIT v3) ===")
    print(f"Health Score : {hs['total']}/100 ({hs['grade']})")
    cpu_s = (
        f"{cpu_use['busy_pct']:.1f}% busy (user={cpu_use['user_pct']:.1f}%, sys={cpu_use['sys_pct']:.1f}%)"
        if cpu_use.get("busy_pct") is not None
        else "sampling"
    )
    print(f"CPU          : {cpu_s} | Load: {tel['cpu']['load_1m']:.2f} {tel['cpu']['load_5m']:.2f} {tel['cpu']['load_15m']:.2f} ({tel['cpu']['p_cores']}P+{tel['cpu']['e_cores']}E)")
    print(f"Memory       : {mem['free_pct']}% free of {mem['total_gib']} GiB (Pressure: {mem['vm_pressure_level']} [{mem['vm_pressure_label']}], Swap used: {mem['swap_used']}/{mem['swap_total']})")
    print(f"Disk (Data)  : {disk['avail_gib']} GiB free ({disk['capacity_pct']}% used on {disk['mount']})")
    print(f"Sysload/Therm: thermal={sysload['thermal']}, combined={sysload['combined']}, user={sysload['user']}, battery={sysload['battery']}")
    print(f"Power        : {pwr['source']} ({pwr['battery_pct'] if pwr['battery_pct'] is not None else 'N/A'}% {pwr['battery_state']}, LowPowerMode={pwr['low_power_mode']})")
    if col["running"]:
        idle_s = f"{col['idle_seconds']}s / {col['idle_limit']}s" if col["idle_seconds"] >= 0 else "unstamped"
        print(f"Colima VM    : running (containers={col['containers_running']}, active_cmds={col['active_docker_cmds']}, idle={idle_s}, watcher={col['watcher_pid'] or 'none'})")
    else:
        print(f"Colima VM    : stopped (watcher={col['watcher_pid'] or 'none'})")
    print(f"Caches       : ~/.npm/_cacache={format_kb(ckb['npm_cacache'])}, ~/.cache={format_kb(ckb['dot_cache'])}, ~/Library/Caches(readable)={format_kb(ckb['library_caches_readable'])}")
    print(f"Protected    : ms-playwright={format_kb(ckb['protected_ms_playwright'])}, colima-cache={format_kb(ckb['protected_colima_cache'])}, ~/.colima={format_kb(ckb['protected_colima_vm'])}")
    if la["loaded"]:
        print(f"LaunchAgent  : loaded ({la['label']}, state={la['state']}, type={la['spawn_type']}, runs={la['runs']}, last_exit={la['last_exit_code']}, interval={la['run_interval']})")
    else:
        print(f"LaunchAgent  : not loaded ({la['label']})")
    heavy_str = (
        f"{hp['age_seconds']}s ago (interval={hp['interval_seconds']}s, status={hp['gate_reason']})"
        if hp["last_run_epoch"] > 0
        else f"never ({hp['gate_reason']})"
    )
    print(f"Heavy Pass   : {heavy_str}")
    if snapshot.get("governor_m3"):
        gm = snapshot["governor_m3"]
        print(f"Governor M3  : state={gm.get('state')} (mode={gm.get('governor_mode')}, smoothness_first={gm.get('smoothness_first')}, deferred={len(gm.get('deferred_tasks') or [])})")
    print("=== Top 5 Process Coalitions (Mach Footprint) ===")
    for app in snapshot["top_apps"][:5]:
        unit = "proc" if app["procs"] == 1 else "procs"
        print(f"{app['phys_footprint_mb']:6.0f} MB  {app['name']:<40} ({app['procs']} {unit}, {app['category']})")
    print("=== Recent Optimizer Runs ===")
    if snapshot["recent_logs"]:
        for ln in snapshot["recent_logs"]:
            print(ln)
    else:
        print("(no logs yet)")


def _print_section_text(mode: str, snapshot: Dict[str, Any], extra: Dict[str, Any]) -> None:
    if mode == "health":
        hs = snapshot["health_score"]
        print(f"=== System Health Score: {hs['total']}/100 ({hs['grade']}) ===")
        for cat, data in hs["categories"].items():
            print(f"\n[{cat}] {data['score']}/{data['max']}")
            for cr in data["criteria"]:
                print(f"  - {cr['item']:<24} {cr['points']:>2}/{cr['max']:<2}  ({cr['detail']})")

    elif mode == "performance":
        import math

        tel = snapshot["telemetry"]
        cu = snapshot["cpu_usage"]
        vmb = tel["memory"]["vm_stat"]["bytes"]
        dio = tel.get("disk_io") or {}
        print("=== Performance & Coalition Intelligence ===")
        def cpu_display(value, digits=None, suffix="%"):
            if type(value) not in (int, float) or value < 0:
                return "unavailable"
            try:
                if math.isfinite(value):
                    return (str(value) if digits is None else f"{value:.{digits}f}") + suffix
            except OverflowError:
                pass
            return "unavailable"

        source = cu.get("source") or "unavailable"
        if cu.get("baseline_status") == "not_earlier":
            source += "; stored baseline not earlier than sample"
        elif cu.get("baseline_status") == "timestamp_unverified":
            source += "; CPU timestamp unavailable"
        print(f"CPU Total : busy={cpu_display(cu.get('busy_pct'))} user={cpu_display(cu.get('user_pct'))} sys={cpu_display(cu.get('sys_pct'))} idle={cpu_display(cu.get('idle_pct'))} (source={source})")
        from sys_optimizer.cpu_output import LOAD_AVERAGE_FIELDS, load_average_view

        display_cpu = load_average_view(tel["cpu"])
        load = ", ".join(cpu_display(display_cpu.get(k), 2, "") for k in LOAD_AVERAGE_FIELDS)
        print(f"Load Avg  : {load} ({tel['cpu']['p_cores']}P + {tel['cpu']['e_cores']}E)")
        cores = []
        for c in cu.get("cores") or []:
            if not isinstance(c, dict) or type(c.get("core")) is not int:
                continue
            busy = c.get("busy_pct")
            percent = cpu_display(busy, 0) if type(busy) in (int, float) and 0 <= busy <= 100 else "unavailable"
            cores.append(f"C{c['core']}:{percent}")
        print("Per-Core  : " + (", ".join(cores) if cores else "unavailable"))
        print(f"VM Memory : free={tel['memory']['free_pct']}% pressure={tel['memory']['vm_pressure_label']} active={format_bytes(vmb.get('active', 0))} wired={format_bytes(vmb.get('wired', 0))} compressed={format_bytes(vmb.get('compressor_occupied', 0))} purgeable={format_bytes(vmb.get('purgeable', 0))}")
        if dio.get("available"):
            print(f"Disk I/O  : read={format_bytes(dio.get('read_bytes', 0))} write={format_bytes(dio.get('write_bytes', 0))} avg_lat=({dio.get('avg_read_latency_ms')}ms/{dio.get('avg_write_latency_ms')}ms) errs={dio.get('total_errors', 0)}")
        print("\nTop Coalitions:")
        processes = snapshot.get("processes")
        processes = processes if isinstance(processes, dict) else {}
        for p in processes.get("top_coalitions") or []:
            cpu_pct = cpu_display(p.get("cpu_pct"), 1)
            print(f"  {p['phys_footprint_mb']:7.1f} MiB  RSS {p['rss_mb']:6.1f} MiB  W {p.get('logical_writes_mb', 0):5.1f}M  CPU {cpu_pct:>6}  [{p['category']:<12}] {p['name']} ({p['procs']} procs)")
        leaks = snapshot["predictions"].get("rss_leaks", [])
        from sys_optimizer.resources import summarize_runaway_cpu

        cpu_evidence = summarize_runaway_cpu(processes)
        count = cpu_evidence["count"]
        if count is not None:
            runaway_display = f"{count} (observed process sample)"
        else:
            runaway_display = "unavailable" + (" (incomplete process sample)" if cpu_evidence["status"] == "partial" else "")
        print(f"\nSustained Leaks Flagged: {len(leaks)} | Runaway CPU procs: {runaway_display}")

    elif mode == "storage":
        sto = snapshot["storage"]
        disk = snapshot["telemetry"]["disk"]
        print("=== Smart Storage Intelligence ===")
        print(f"APFS Data : {disk['avail_gib']} GiB free / {format_bytes(disk['avail_kb']*1024 + disk['used_kb']*1024)} ({disk['capacity_pct']}% used on {disk['mount']})")
        print(f"Reclaim   : {sto['total_reclaimable_human']} (TCC denied dirs skipped: {sto['tcc_denied_count']})")
        for k, v in sto["caches_kb"].items():
            print(f"  - {k:<26} {format_kb(v)}")
        eco = sto.get("ecosystem_caches", {})
        if eco:
            print("Ecosystem : " + ", ".join(f"{k}={'absent' if not v.get('installed') else v.get('disk_human')}" for k, v in eco.items()))
        if "snapshots" in sto:
            sn = sto["snapshots"]
            print(f"Snapshots : tmutil={sn['tm_count']}, root_apfs={sn['root_apfs_snapshots_count']}")
        if "dupes" in extra:
            dp = extra["dupes"]
            print(f"\nDuplicate Scan (report-only) on {dp['target']}: scanned={dp['files_scanned']}, groups={dp['group_count']}, wasted={dp['wasted_human']}")
            for g in dp["groups"][:10]:
                print(f"  * {g['size_human']} x{g['count']} (wasted {g['wasted_human']}): {g['paths'][0]}")

    elif mode == "battery":
        pd = snapshot["battery_detail"]
        io = pd["ioreg"]
        print("=== Battery Intelligence ===")
        print(f"Charge    : {snapshot['power']['battery_pct']}% ({snapshot['power']['battery_state']}) | Source: {snapshot['power']['source']}")
        cycles = pd["cycle_count"]
        print(f"Health    : {pd['effective_health_pct']}% ({pd['health_status']}) | Cycles: {cycles if cycles is not None else 'unavailable'}")
        print(f"Capacity  : Design={io.get('design_capacity_mah')} mAh, Nominal={io.get('nominal_capacity_mah')} mAh, RawMax={io.get('raw_max_capacity_mah')} mAh")
        print(f"Power     : {pd['power_watts']} W | Voltage={io.get('voltage_mv')} mV | Amperage={io.get('amperage_ma')} mA | Adapter={pd['adapter_watts']} W")
        print(f"Profile   : {pd['adaptive_profile']['profile']} — {pd['adaptive_profile']['heavy_cleanup_policy']}")
        asserts = pd["assertions"]["preventing_sleep"]
        print(f"Assertions: {len(asserts)} preventing idle sleep")
        for a in asserts[:6]:
            print(f"  - pid {a['pid']} ({a['process']}): {a['assertion']} [{a['duration']}]")

    elif mode == "thermal":
        sl = snapshot["sysload"]
        pd = snapshot["battery_detail"]
        print("=== Thermal & Adaptive Schedule ===")
        print(f"pmset sysload : thermal={sl['thermal']} | combined={sl['combined']} | user={sl['user']} | battery={sl['battery']}")
        print(f"NSProcessInfo : thermalState={sl['thermal_state_label']} ({sl['thermal_state']}) | LowPowerMode={snapshot['power']['low_power_mode']}")
        print(f"Adaptive Rule : {pd['adaptive_profile']['profile']} | Colima idle limit={pd['adaptive_profile']['colima_idle_limit_seconds']}s")
        print(f"Heavy Policy  : {pd['adaptive_profile']['heavy_cleanup_policy']}")

    elif mode == "security":
        sec = snapshot["security"]
        post = sec["posture"]
        print("=== Security Watchdog (Read-Only) ===")
        print(f"Posture   : SIP={post['sip_enabled']} | Gatekeeper={post['gatekeeper_enabled']} | Firewall={post['firewall_enabled']} | FileVault={post['filevault_enabled']}")
        if not post["filevault_enabled"]:
            print("Advisory  : FileVault is Off (enable in System Settings > Privacy & Security)")
        print(f"Integrity : monitored={sec['integrity']['monitored_count']}, hashed={sec['integrity']['hashed_count']}, drift={sec['integrity']['drift_count']}, new={len(sec['integrity']['new_files'])}")
        print(f"Perms     : checked={sec['permissions']['checked_count']}, issues={sec['permissions']['issue_count']}")
        print(f"Sockets   : total={sec['network']['total_listeners']} (wildcard={sec['network']['wildcard_count']}) | baseline_init={sec['baseline_initialized']}")
        print(f"Diffs     : new_listeners={len(sec['diffs']['new_listeners'])}, new_persistence={len(sec['diffs']['new_persistence'])}")
        if extra.get("accepted_baseline"):
            ab = extra["accepted_baseline"]
            print(f"Baseline Updated: {ab['files_baselined']} files, {ab['listeners_baselined']} listeners, {ab['launch_items_baselined']} launch items")

    elif mode == "privacy":
        pr = snapshot.get("privacy") or {}
        ssh = pr.get("ssh") or {}
        dotf = pr.get("dotfiles") or {}
        fw = pr.get("firewall_stealth") or {}
        sh = pr.get("sharing") or {}
        tcc = pr.get("tcc_boundaries") or {}
        syms = pr.get("symlinks") or {}
        outf = pr.get("outbound_flows") or {}
        print("=== Privacy & Boundary Posture (Read-Only) ===")
        print(f"SSH       : exists={ssh.get('dir_exists')} mode={ssh.get('dir_mode')} keys={ssh.get('private_keys_checked')} issues={len(ssh.get('issues', []))} agent={ssh.get('agent_status')} ({ssh.get('agent_identities_count')} keys)")
        print(f"Dotfiles  : checked={dotf.get('checked_count')} issues={dotf.get('issue_count')}")
        print(f"Stealth   : enabled={fw.get('enabled')} ({fw.get('detail')})")
        print(f"Sharing   : AirDrop={sh.get('airdrop_discoverable_mode')} LocalHost={sh.get('local_hostname')} Daemons={sh.get('daemons')}")
        print(f"TCC Bound : tcc_db_read_attempted={tcc.get('tcc_db_read_attempted')} ({tcc.get('tcc_db_note')})")
        print(f"Symlinks  : sysopt={(syms.get('sysopt') or {}).get('status')} | orbit={(syms.get('orbit') or {}).get('status')}")
        print(f"Outbound  : external_flows={outf.get('external_flows_count')} unique_hosts={outf.get('unique_remote_hosts_count')}")

    elif mode == "network":
        net = snapshot.get("network") or {}
        dr = net.get("default_route") or {}
        wifi = net.get("wifi_summary") or {}
        dns = net.get("dns") or {}
        fl = net.get("flows") or {}
        print("=== Network Intelligence (Zero Packet Capture) ===")
        print(f"Primary   : {net.get('primary_interface')} | Gateway: {dr.get('gateway')} | MTU: {dr.get('mtu')}")
        print(f"DNS       : {', '.join(dns.get('primary_nameservers', [])) or 'none'} | Proxy active: {(net.get('proxy') or {}).get('proxy_active')}")
        print(f"Wi-Fi     : SSID={wifi.get('ssid')} BSSID={wifi.get('bssid')} Security={wifi.get('security')} (TCC redacted={wifi.get('redacted_fields')})")
        def measured(v):
            return "unavailable" if v is None else v
        print(f"Flows     : TCP={measured(fl.get('tcp_total'))} UDP={measured(fl.get('udp_total'))} External={measured(fl.get('external_flow_count'))} Errors={measured(net.get('total_interface_errors'))}")
        for ic in net.get("active_interfaces", [])[:6]:
            errs = (ic["rx_errors"] + ic["tx_errors"] if ic.get("rx_errors") is not None
                    and ic.get("tx_errors") is not None else None)
            print(f"  - {ic['iface']:<8} {ic['status']:<8} mtu={ic['mtu']} private_mac={ic['private_mac_active']} RX={ic['rx_human']} TX={ic['tx_human']} errs={measured(errs)}")

    elif mode == "applications":
        apps = snapshot.get("applications") or {}
        cc = apps.get("compat_counts") or {}
        print("=== Applications Inventory (Info.plist + Mach-O) ===")
        print(f"Total     : {apps.get('total_apps')} bundles | Native={cc.get('apple_silicon_native')} Universal={cc.get('universal')} Rosetta-Only={cc.get('rosetta_only')} Legacy={cc.get('legacy_unsupported')}")
        for a in (apps.get("apps") or [])[:20]:
            print(f"  - {a['name']:<30} {a['version']:<14} [{a['compat_class']:<20}] {','.join(a.get('archs', []))}")

    elif mode == "compatibility":
        comp = snapshot.get("compatibility") or {}
        ros = comp.get("rosetta") or {}
        print("=== Apple Silicon & Rosetta 2 Compatibility ===")
        print(f"Host Arch : {comp.get('host_arch')} | Native/Universal Ready: {comp.get('apple_silicon_ready_pct')}% ({comp.get('total_apps')} apps)")
        print(f"Rosetta 2 : binaries={ros.get('rosetta_binaries_present')} oahd_running={ros.get('oahd_running')} proc_translated={ros.get('current_proc_translated')}")
        print(f"Rosetta-Only Apps ({comp.get('rosetta_only_count', 0)}):")
        for a in comp.get("rosetta_only_apps", [])[:15]:
            print(f"  - {a['name']} ({a['path']})")

    elif mode == "docker":
        dk = snapshot.get("docker") or {}
        cfg_d = dk.get("colima_config") or {}
        print("=== Docker & Colima Intelligence (Zero Cold-Start) ===")
        print(f"Status    : running={dk.get('running')} cold_start_avoided={dk.get('cold_start_avoided')} containers={dk.get('containers_running')}/{dk.get('containers_total')}")
        print(f"Idle Guard: {dk.get('idle_seconds')}s / {dk.get('idle_limit')}s (source={dk.get('idle_limit_source')}) | active_cmds={dk.get('active_docker_cmds')} watcher={dk.get('watcher_pid')}")
        print(f"Config    : cpu={cfg_d.get('cpu')} mem={cfg_d.get('memory')} disk={cfg_d.get('disk')} vmType={cfg_d.get('vmType')} arch={cfg_d.get('arch')}")
        if dk.get("system_df_raw"):
            print("\n" + dk["system_df_raw"])

    elif mode == "postgres":
        pg = snapshot.get("postgres") or {}
        cl = pg.get("cluster") or {}
        print("=== Postgres 19 Intelligence ===")
        print(f"Status    : healthy={pg.get('healthy')} port_5432={pg.get('port_5432_listening')} socket={pg.get('socket_exists')} ({pg.get('pg_isready')})")
        print(f"Cluster   : version={cl.get('version')} pgdata={format_bytes(cl.get('pgdata_disk_bytes', 0))} oversized_pglogs={cl.get('oversized_logs_count')}")
        print(f"psql      : ok={pg.get('psql_query_ok')} ({pg.get('psql_note')}) conns={pg.get('total_connections')} max={pg.get('max_connections')}")
        for db in pg.get("databases", []):
            print(f"  - DB {db['name']}: {format_bytes(db['size_bytes'])}")

    elif mode == "backups":
        bk = snapshot.get("backups") or {}
        cb = bk.get("config_backups") or {}
        tm = bk.get("time_machine") or {}
        print("=== Backups & Time Machine Posture ===")
        print(f"Config SHA-256 : count={cb.get('count')} verified={cb.get('verified_count')} recoverable={bk.get('recoverable')} latest={cb.get('latest_backup_id')}")
        for sn in cb.get("snapshots", [])[:8]:
            print(f"  - {sn['backup_id']} ({sn['created_at']}) items={sn['item_count']} verified={sn['verified']} reason={sn['reason']}")
        print(f"Time Machine   : configured={tm.get('destinations_configured')} running={tm.get('running')} latest={tm.get('latest_backup_status')} ({tm.get('latest_backup_note')})")
        print(f"APFS Local Snaps: {tm.get('local_snapshot_count', 0)}")

    elif mode == "incidents":
        inc = snapshot.get("incidents") or {}
        print("=== Diagnostic Incidents & Boot Anomalies ===")
        print(f"Reports   : {inc.get('total_reports')} in last {inc.get('days')}d | by_kind={inc.get('by_kind')} | repeated={len(inc.get('repeated_failures', []))}")
        print(f"Boot Hist : reboots={(inc.get('boot_anomalies') or {}).get('reboot_count')} unclean_suspected={len((inc.get('boot_anomalies') or {}).get('unclean_reboots', []))}")
        for rep in (inc.get("reports") or [])[:12]:
            print(f"  - {rep['ts_iso']} [{rep['scope']}/{rep['kind']}] {rep['summary']}")
        if inc.get("hypotheses"):
            print("\nHypotheses (unverified possibilities):")
            for hy in inc["hypotheses"][:5]:
                print(f"  * [{hy['confidence']}] {hy['subject']}: {hy['hypothesis']}")

    elif mode == "timeline":
        tl = snapshot.get("timeline") or {}
        print(f"=== Unified Timeline (last {tl.get('window_hours')}h, {tl.get('total_events')} events) ===")
        for ev in tl.get("events", []):
            print(f"  {ev['ts_iso']} [{ev['domain']:<10}] ({ev['severity']:<7}) {ev['summary']}")

    elif mode == "forecast":
        fc = snapshot.get("forecast") or {}
        hor = fc.get("horizons") or {}
        print(f"=== Multi-Resource Forecast & Correlations (status={fc.get('status')}, samples={fc.get('sample_count')}, span={round((fc.get('span_seconds') or 0)/60, 1)}m) ===")
        for k in ("disk", "cache", "swap", "ram", "battery"):
            print(f"  - {k:<8}: {hor.get(k)}")
        print(f"\nCross-Resource Correlations ({fc.get('correlation_disclaimer')}):")
        for cp in (fc.get("correlations") or {}).get("pairs", []):
            print(f"  * {cp['title']} [{cp['strength']}]: {cp['finding']}")

    elif mode == "display":
        dp = snapshot.get("display") or {}
        print(f"=== GPU & Displays (source={dp.get('source')}) ===")
        for g in dp.get("gpus", []):
            print(f"  GPU     : {g['name']} (cores={g.get('cores')}, metal={g.get('metal_support')})")
        for d in dp.get("displays", []):
            print(f"  Display : {d['name']} res={d.get('resolution')} pixels={d.get('pixels')} conn={d.get('connection_type')} online={d.get('online')}")

    elif mode == "peripherals":
        pe = snapshot.get("peripherals") or {}
        ssd = pe.get("storage_smart") or {}
        bt = pe.get("bluetooth") or {}
        print(f"=== Peripherals & SSD SMART (source={pe.get('source')}) ===")
        print(f"USB       : {pe.get('usb_count')} device(s)")
        print(f"Bluetooth : {bt.get('connected_count')} connected / {len(bt.get('devices', []))} paired")
        print(f"Audio     : {pe.get('audio_count')} endpoint(s)")
        print(f"SSD SMART : device={ssd.get('device')} status={ssd.get('smart_status')} model={ssd.get('model')} nvme={ssd.get('nvme_smart')}")

    elif mode == "sleep_wake":
        sw = snapshot.get("sleep_wake") or {}
        bt = snapshot.get("boot") or {}
        from sys_optimizer.hardware_env import sleep_wake_evidence

        ev = sleep_wake_evidence(sw.get("log_analysis"))
        counts = ev["logged_counts"]
        count_line = " / ".join(str(counts[k]) for k in ("sleeps", "dark_wakes", "user_wakes")) if counts else "unavailable"
        if ev["log_count_source"] == "legacy_log_counts_only":
            count_line += " (legacy count only)"
        windows = ev["battery_endpoint_windows"]
        print("=== Sleep / Wake & Boot Forensics ===")
        print(f"Logged Sleep / DarkWake / Wake: {count_line}")
        if windows:
            latest = windows[-1]
            print(f"Comparable logged battery endpoint pairs retained: {len(windows)} | "
                  f"latest charge change {latest['change_pct_points']:+d} percentage points "
                  f"({latest['start_pct']}% to {latest['end_pct']}%)")
        else:
            print("Comparable battery endpoint charge change: unavailable")
        print("DarkWake-attributed battery impact: unavailable (endpoints do not establish cause)")
        counters = sw.get("stats") or {}
        stats_line = " / ".join(str(counters[k]) if type(counters.get(k)) is int else "unavailable"
                                for k in ("sleep_count", "dark_wake_count", "user_wake_count"))
        print(f"Separate pmset Sleep / DarkWake / Wake counters: {stats_line}")
        print(f"Boot      : boottime={bt.get('boottime_iso')} uptime={bt.get('uptime_human')} unclean_suspected={len(bt.get('unclean_reboots_suspected', []))}")

    elif mode == "network_diagnose":
        nd = snapshot.get("network_diagnose") or {}
        print("=== ORBIT M4 Network & DNS Diagnostics ===")
        print(f"Interface   : {nd.get('primary_interface')} | Gateway: {nd.get('default_gateway')} | Connected: {nd.get('connectivity')}")
        dp = nd.get("dns_probe") or {}
        gp = nd.get("gateway_probe") or {}
        print(f"DNS Probe   : status={dp.get('status')} latency={dp.get('latency_ms')} ms")
        print(f"Gateway RTT : status={gp.get('status')} rtt={gp.get('rtt_ms')} ms")
        print(f"Link Speed  : {nd.get('link_speed_mbps')} Mbps | VPN: {(nd.get('vpn') or {}).get('vpn_active')} ({(nd.get('vpn') or {}).get('confidence')})")
        print(f"Profile     : {(nd.get('profile') or {}).get('name')}")

    elif mode == "app_policies":
        ap = snapshot.get("app_policies") or {}
        print("=== ORBIT M5 Application Resource Policies (Advisory-Only) ===")
        print(f"Enabled     : {ap.get('enabled')} | Advisory-Only: {ap.get('advisory_only')} | Evaluated: {ap.get('evaluated_count', 0)}")
        for ad in ap.get("advisories") or []:
            print(f"  [ADVISORY] {ad.get('app')} [{ad.get('classification')}]: {ad.get('recommendation')}")
        if not (ap.get("advisories") or []):
            print("  (no sustained application resource advisories)")

        guard = snapshot.get("ram_guard_decisions") or {}
        print("\nRAM Guard | Last evaluated tick, not a prediction")
        print(f"  Receipt: {guard.get('status', 'unavailable')}; last tick epoch: {guard.get('epoch') or 'unavailable'}; current setting: {guard.get('configured_mode') or 'unknown'}; source: {guard.get('source') or 'unavailable'}")
        print(f"  Allowlist at the last tick: {guard.get('allowlist') or 'unavailable'}")
        if guard.get("current_pause"):
            print(f"  Current action pause: {guard['current_pause']}")
        for row in guard.get("rows") or []:
            extra = ", ".join(row.get("details") or [])
            print(f"  {row['app']}: {row['explanation']}" + (f" ({extra})" if extra else ""))
        if guard.get("followup"):
            f = guard["followup"]
            print(f"  Prior request: {f['app']}: {f['state']} (no memory gain attributed).")

    elif mode == "governor":
        gm = snapshot.get("governor_m3") or {}
        print("=== ORBIT M3 Adaptive Smoothness-First Governor ===")
        print(f"Enabled     : {gm.get('enabled')} | Mode: {gm.get('governor_mode')} | Smoothness-First: {gm.get('smoothness_first')}")
        print(f"State       : {gm.get('state')} (reason={gm.get('reason')})")
        adm = gm.get("admission_decisions") or {}
        for tname, ad in adm.items():
            print(f"  Admit[{tname:<16}]: {ad.get('decision')} ({ad.get('reason')})")
        dq = gm.get("deferred_tasks") or []
        print(f"Deferred    : {len(dq)} task(s)")
        for it in dq:
            print(f"  - {it.get('task')} [prio={it.get('priority')}] (state={it.get('state')})")
        tr = gm.get("transitions") or []
        print(f"Transitions : {len(tr)} recent record(s)")
        for t in tr[:10]:
            print(f"  #{t['id']} {t['from_mode']} -> {t['to_mode']} ({t['reason']})")

    elif mode == "profiles":
        gov = snapshot.get("governor") or {}
        print("=== Governor Profiles ===")
        print(f"Active      : {gov.get('active_profile')} (mode={gov.get('mode')}, idle={gov.get('idle_seconds')}s, heavy={gov.get('heavy_interval')}s)")
        if gov.get("recommended"):
            print(f"Recommended : {gov['recommended'].get('profile')} — {gov['recommended'].get('reason')}")
        for p in gov.get("available_profiles", []):
            print(f"  - {p['name']:<12} idle={p['idle_seconds']:>3}s  heavy={p['heavy_interval']:>5}s  {p['description']}")

    elif mode == "alerts":
        als = snapshot.get("alerts") or []
        print(f"=== Smart Alert Center ({len(als)} persisted alerts) ===")
        for a in als:
            print(f"  #{a['id']:<3} [{a['status']:<8}] [{a['severity']:<8}] [{a['domain']}] {a['title']}")
        if not als:
            print("  (no persisted alerts; run 'sysopt --collect' to evaluate & sync alerts)")

    elif mode == "approvals":
        aps = snapshot.get("approvals") or []
        print(f"=== Approval Center ({len(aps)} proposals) ===")
        for a in aps:
            print(f"  #{a['id']:<3} [Class {a['risk_class']}] [{a['status']:<8}] {a['title']} -> {a['command']}")
        if not aps:
            print("  (no pending or historical approval proposals)")

    elif mode == "effectiveness":
        ef = snapshot.get("effectiveness") or {}
        print(f"=== Self-Heal & Cleanup Effectiveness ({ef.get('total_entries', 0)} records, total saved {ef.get('total_bytes_reclaimed_human', '0 KiB')}, avg {ef.get('avg_elapsed_ms', 0)}ms) ===")
        for e in ef.get("entries", []):
            print(f"  #{e['id']:<3} {e['ts_iso']} [{e['rule_id']}] {e['delta_summary']}")

    elif mode == "twin":
        tw = snapshot.get("twin") or {}
        print(f"=== Digital Twin (ready={tw.get('ready')}, samples={tw.get('sample_count')}, source={tw.get('baseline_source')}) ===")
        for k, b in list((tw.get("baselines") or {}).items())[:10]:
            print(f"  - {k:<18} p50={b['p50']}  p90={b['p90']}  range=[{b['min_val']}..{b['max_val']}]")
        if extra.get("what_if"):
            wi = extra["what_if"]
            print(f"\nWhat-If Simulation ({wi.get('scenario')}):")
            if wi.get("ok"):
                print(f"  Baseline : {wi['baseline']}")
                print(f"  Projected: {wi['projected']}")
                print(f"  Risks    : {'; '.join(wi.get('risk_assessment', []))}")
            else:
                print(f"  Error: {wi.get('error')} (supported: {', '.join(wi.get('supported_scenarios', []))})")

    elif mode == "plugins":
        pl = snapshot.get("plugins") or {}
        print(f"=== ORBIT Sandboxed Plugins (dir={pl.get('plugins_dir')}, safe={pl.get('dir_safe')}) ===")
        print(f"Executed={pl.get('executed_count', 0)} OK={pl.get('ok_count', 0)} Failed={pl.get('failed_count', 0)}")
        for r in pl.get("results", []):
            print(f"  - {r.get('id')}: status={r.get('status')} ok={r.get('ok')}")

    elif mode == "copilot":
        cp = extra.get("copilot") or {}
        print(f"=== ORBIT Local Copilot ({cp.get('mode')}, conf={cp.get('confidence')}, tier={cp.get('safety_tier')}) ===")
        print(f"Q: {cp.get('question')}")
        print(f"A: {cp.get('answer')}")
        print("Evidence:")
        for ev in cp.get("evidence", []):
            print(f"  - [{ev['source']}] {ev['value']} ({ev['timestamp']})")
        print("Suggested CLI:")
        for cmd in cp.get("commands", []):
            print(f"  {cmd}")

    elif mode == "full_audit":
        hs = snapshot["health_score"]
        print(f"=== ORBIT Full 18-Domain Read-Only Audit ===")
        print(f"Health Score : {hs['total']}/100 ({hs['grade']})")
        print(f"Resources    : {snapshot['memory']['free_pct']}% free RAM, pressure={snapshot['memory']['vm_pressure_label']}, disk_free={snapshot['disk']['avail_gib']} GiB")
        print(f"Network      : primary={(snapshot.get('network') or {}).get('primary_interface')}, ext_flows={((snapshot.get('network') or {}).get('flows') or {}).get('external_flow_count')}")
        print(f"Security     : SIP={snapshot['security']['posture']['sip_enabled']} GK={snapshot['security']['posture']['gatekeeper_enabled']} FW={snapshot['security']['posture']['firewall_enabled']} FV={snapshot['security']['posture']['filevault_enabled']} drift={snapshot['security']['integrity']['drift_count']}")
        print(f"Privacy      : ssh_issues={len((snapshot.get('privacy') or {}).get('ssh', {}).get('issues', []))}, dotfile_issues={(snapshot.get('privacy') or {}).get('dotfiles', {}).get('issue_count')}")
        print(f"Apps/Compat  : {(snapshot.get('applications') or {}).get('total_apps')} apps, rosetta_only={(snapshot.get('compatibility') or {}).get('rosetta_only_count')}")
        print(f"Dev/Services : Docker running={(snapshot.get('docker') or {}).get('running')}, Postgres healthy={(snapshot.get('postgres') or {}).get('healthy')}")
        print(f"Backups/Inc  : cfg_backups={(snapshot.get('backups') or {}).get('config_backups', {}).get('count')}, reports={(snapshot.get('incidents') or {}).get('total_reports')}")
        print(f"Forecast/Twin: forecast={(snapshot.get('forecast') or {}).get('status')}, twin_ready={(snapshot.get('twin') or {}).get('ready')}")
        print(f"Governor/Ops : profile={(snapshot.get('governor') or {}).get('active_profile')}, alerts={len(snapshot.get('alerts') or [])}, approvals={len(snapshot.get('approvals') or [])}")

    elif mode == "services":
        srv = snapshot["services"]
        print("=== Services & Active Guards ===")
        la = srv["launch_agent"]
        col = srv["colima"]
        pg = srv["postgres"]
        print(f"LaunchAgent : loaded={la['loaded']} state={la['state']} spawn={la['spawn_type']} runs={la['runs']} exit={la['last_exit_code']}")
        print(f"Postgres    : healthy={pg['healthy']} socket={pg['socket_exists']} tcp_5432={pg['port_5432_listening']} {pg['pg_isready']}")
        print(f"Colima VM   : running={col['running']} containers={col['containers_running']} watcher_pid={col['watcher_pid']} active_docker_cmds={col['active_docker_cmds']}")

    elif mode == "developer":
        dev = snapshot["developer"] or {}
        print("=== Developer Environment Intelligence ===")
        print(f"Clean env-i PATH : {'OK' if dev.get('clean_env_zsh_ok') else 'FAIL'}")
        for t in dev.get("tools", []):
            st = "OK  " if t["present"] else "MISS"
            print(f"  [{st}] {t['name']:<13} {t['version'][:44]:<44} {t['path']}")
        if dev.get("shadows"):
            print("PATH Shadows:")
            for sh in dev["shadows"]:
                print(f"  - {sh['tool']}: {', '.join(sh['locations'])}")
        rh = dev.get("repo_health", {})
        if rh.get("exists"):
            print(f"Repo ({rh['path']}): clean={rh.get('clean')} dirty={rh.get('dirty_count')} fsmonitor={rh.get('fsmonitor_daemon')}")

    elif mode == "history":
        h = extra.get("history", {})
        print(f"=== Optimizer History (SQLite DB present: {h.get('db_present')}) ===")
        for row in h.get("telemetry", [])[-15:]:
            print(f"  {row['ts_iso']} | score={row['health_score']} | free={row['free_pct']}% | cpu={row['cpu_user_pct']}/{row['cpu_sys_pct']} | disk_avail={format_bytes(row['disk_avail_bytes'] or 0)} | batt={row['battery_pct']}%")
        print(f"Cleanup/Heal Events: {len(h.get('cleanup_events', []))}")
        for ev in h.get("cleanup_events", [])[:10]:
            print(f"  {ev['ts_iso']} | {ev['source']}:{ev['rule_id']} -> {ev['action']} ({ev['status']}, saved={format_bytes(ev['bytes_reclaimed'] or 0)})")

    elif mode == "recommend":
        preds = snapshot["predictions"]
        print(f"=== Predictive Trends & Recommendations (status={preds.get('status')}, samples={preds.get('sample_count', 0)}) ===")
        for r in snapshot["recommendations"]:
            print(f"[{r['priority'].upper():<6}] {r['title']} ({r['detail']})")
            print(f"         potential effect (not measured): {r['estimated_savings']} | risk={r['risk']} | cmd: {r['command']}")

    elif mode == "doctor":
        doc = extra["doctor"]
        print("=== Mac Auto-Optimizer Doctor (ORBIT v3) ===")
        for c in doc["checks"]:
            tag = "[OK]  " if c["status"] == "OK" else ("[WARN]" if c["status"] == "WARN" else "[FAIL]")
            print(f"{tag} {c['message']}")
        print(f"Summary: {doc['passed']} passed, {doc['warnings']} warnings, {doc['failed']} failed")

    elif mode == "collect":
        tel = snapshot["telemetry"]
        hs = snapshot["health_score"]
        mem = tel["memory"]
        disk = tel["disk"]
        pwr = tel["power"]
        prefix = "[dry-run] Would collect" if extra.get("dry_run") else "Collected"
        print(
            f"{prefix} snapshot at {tel['timestamp']} | "
            f"Health={hs['total']}/100 ({hs['grade']}) | "
            f"free={mem['free_pct']}% p={mem['vm_pressure_level']} | "
            f"disk={disk['avail_gib']}GiB({disk['capacity_pct']}%) | "
            f"batt={pwr['batt_log_tag']}"
        )


def _serve_snapshot(cfg: Dict[str, int]) -> Dict[str, Any]:
    ro = open_readonly_db()
    try:
        return build_snapshot(cfg, {"mode": "serve", "clean": False, "deep": False}, ro_conn=ro, read_only=True)
    finally:
        if ro is not None:
            ro.close()


def _serve_history() -> Dict[str, Any]:
    ro = open_readonly_db()
    try:
        return _fetch_history_payload(ro, limit=96)
    finally:
        if ro is not None:
            ro.close()


def _serve_copilot(q: str, snap: Dict[str, Any]) -> Dict[str, Any]:
    from sys_optimizer.copilot import answer_question

    ro = open_readonly_db()
    try:
        return answer_question(q, snapshot=snap, ro_conn=ro)
    finally:
        if ro is not None:
            ro.close()


def _serve_what_if(scenario: str, snap: Dict[str, Any]) -> Dict[str, Any]:
    from sys_optimizer.twin import simulate_what_if

    ro = open_readonly_db()
    try:
        return simulate_what_if(scenario, snapshot=snap, ro_conn=ro)
    finally:
        if ro is not None:
            ro.close()


def main(argv: Optional[List[str]] = None) -> int:
    raw_args = sys.argv[1:] if argv is None else argv
    try:
        opts = parse_args(raw_args)
    except ValueError as exc:
        sys.stderr.write(f"sys-auto-optimize: {exc}\nRun 'sysopt --help' for usage.\n")
        return 2

    mode = opts["mode"]
    if mode == "help":
        print_help()
        return 0

    if mode == "logs":
        lines = read_recent_legacy_logs(limit=opts["lines"])
        if opts["json"]:
            print(json.dumps({"lines": lines}, indent=2))
        elif lines:
            print("\n".join(lines))
        else:
            print(f"(no logs yet at {os.path.join(SHARE_DIR, 'sys-optimizer.log')})")
        return 0

    # Duplicate undo preview must not take a lock, create a DB or mutate a journal.
    if mode == "dup_undo" and opts["dry_run"]:
        from sys_optimizer.perf_plus import dup_restore_cycle, restore_selected_dup_batch
        out = (restore_selected_dup_batch(opts["dup_batch_id"]) if opts["dup_batch_id"]
               else dup_restore_cycle(dry_run=True))
        print(json.dumps(out, indent=2))
        return 0 if out["ok"] else 1

    cfg = load_config()
    read_only = is_read_only_invocation(opts)

    # Strictly read-only modes (never create dirs, locks, SQLite files, or dashboard.html)
    if read_only:
        ro_conn = open_readonly_db()
        try:
            if mode == "serve":
                from sys_optimizer.dashboard import serve_dashboard

                return serve_dashboard(
                    cfg=cfg,
                    snapshot_fn=lambda: _serve_snapshot(cfg),
                    history_fn=_serve_history,
                    open_browser=not opts["no_open"],
                    copilot_fn=_serve_copilot,
                    what_if_fn=_serve_what_if,
                )

            if mode == "dashboard" and opts["watch"] is not None:
                from sys_optimizer.dashboard import render_tui

                try:
                    while True:
                        ro_loop = open_readonly_db()
                        try:
                            snap = build_snapshot(cfg, opts, ro_conn=ro_loop, read_only=True)
                        finally:
                            if ro_loop is not None:
                                ro_loop.close()
                        if opts["json"]:
                            print(json.dumps(snap))
                        else:
                            if sys.stdout.isatty():
                                sys.stdout.write("\033[2J\033[H")
                            print(render_tui(snap))
                            sys.stdout.flush()
                        time.sleep(opts["watch"])
                except KeyboardInterrupt:
                    return 0

            if mode == "daily_selftest":
                from sys_optimizer.core import run_daily_selftest

                st_res = run_daily_selftest(conn=ro_conn, cfg=cfg, read_only=True, force=True)
                if opts["json"]:
                    print(json.dumps(st_res, indent=2))
                else:
                    print(
                        f"=== ORBIT 2.1 Daily Working Self-Test: {st_res['overall_status']} "
                        f"({st_res['passed_count']}/{st_res['total_count']}) ==="
                    )
                    for ch in st_res.get("checks") or []:
                        print(f"  [{ch['status']:4s}] {ch['id']:26s} {ch['detail']}")
                return 0 if st_res.get("overall_status") != "FAIL" else 1

            # Fast paths for targeted read-only subcommands (skip unrelated probes & imports)
            if mode == "governor":
                from sys_optimizer.governor import get_m3_governor_snapshot
                from sys_optimizer.telemetry import collect_fast_telemetry

                tel = collect_fast_telemetry(cfg, ro_conn=ro_conn)
                gov_m3 = get_m3_governor_snapshot(ro_conn=ro_conn, live={"telemetry": tel}, cfg=cfg)
                fast_snap = {
                    "schema_version": SCHEMA_VERSION,
                    "version": VERSION,
                    "mode": "governor",
                    "read_only": True,
                    "timestamp": tel["timestamp"],
                    "epoch": tel["epoch"],
                    "telemetry": tel,
                    "governor_m3": gov_m3,
                }
                if opts["json"]:
                    print(json.dumps(fast_snap, indent=2))
                else:
                    _print_section_text(mode, fast_snap, {"dry_run": bool(opts.get("dry_run"))})
                return 0

            if mode == "network_diagnose":
                from sys_optimizer.network import diagnose_network_and_dns

                nd = diagnose_network_and_dns(ro_conn=ro_conn, cfg=cfg, probe_candidates=bool(opts.get("deep")))
                ep = int(nd.get("epoch") or time.time())
                fast_snap = {
                    "schema_version": SCHEMA_VERSION,
                    "version": VERSION,
                    "mode": "network_diagnose",
                    "read_only": True,
                    "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ep)),
                    "epoch": ep,
                    "network_diagnose": nd,
                }
                if opts["json"]:
                    print(json.dumps(fast_snap, indent=2))
                else:
                    _print_section_text(mode, fast_snap, {"dry_run": bool(opts.get("dry_run"))})
                return 0

            if mode == "app_policies":
                from sys_optimizer.resources import collect_processes, evaluate_app_policies

                procs = collect_processes(limit=15)
                ep = int(time.time())
                ap = evaluate_app_policies(procs, cfg=cfg, rw_conn=None, now_epoch=ep)
                fast_snap = {
                    "schema_version": SCHEMA_VERSION,
                    "version": VERSION,
                    "mode": "app_policies",
                    "read_only": True,
                    "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ep)),
                    "epoch": ep,
                    "processes": procs,
                    "app_policies": ap,
                    "ram_guard_decisions": _ram_guard_view(cfg, now=ep),
                }
                if opts["json"]:
                    print(json.dumps(fast_snap, indent=2))
                else:
                    _print_section_text(mode, fast_snap, {"dry_run": bool(opts.get("dry_run"))})
                return 0

            if mode == "dry_run_optimize":
                from sys_optimizer.governor import evaluate_housekeeping_tier, get_m3_governor_snapshot
                from sys_optimizer.network import diagnose_network_and_dns, evaluate_and_heal_dns
                from sys_optimizer.resources import dispatch_app_advisory_notifications, evaluate_app_policies
                from sys_optimizer.storage import preview_dev_cache_housekeeping

                snap = build_snapshot(cfg, opts, ro_conn=ro_conn, read_only=True)
                tel = snap["telemetry"]
                gov_snap = get_m3_governor_snapshot(ro_conn, live=snap, cfg=cfg)
                sigs = gov_snap.get("signals") or {}
                tel_valid = bool(sigs.get("available", False))
                hk_tier = evaluate_housekeeping_tier(
                    gov_snap.get("state", "NORMAL"),
                    signals=sigs,
                    cfg=cfg,
                    ro_conn=ro_conn,
                    telemetry_valid=tel_valid,
                    now_epoch=tel["epoch"],
                )
                cache_preview = preview_dev_cache_housekeeping(cfg=cfg, now_epoch=tel["epoch"])
                net_diag = diagnose_network_and_dns(ro_conn=ro_conn, cfg=cfg, probe_candidates=False)
                dns_probe = net_diag.get("dns_probe") or {}
                gw_probe = net_diag.get("gateway_probe") or {}
                vpn_info = net_diag.get("vpn") or {}
                dns_heal_preview = evaluate_and_heal_dns(
                    rw_conn=ro_conn,
                    cfg=cfg,
                    dns_ms=dns_probe.get("latency_ms"),
                    dns_ok=bool(dns_probe.get("ok")),
                    gateway_rtt_ms=gw_probe.get("rtt_ms"),
                    vpn_active=vpn_info.get("vpn_active"),
                    now_epoch=tel["epoch"],
                    dry_run=True,
                )
                ap_eval = evaluate_app_policies(snap.get("processes"), cfg=cfg, rw_conn=None, now_epoch=tel["epoch"])
                notif_preview = dispatch_app_advisory_notifications(
                    ap_eval,
                    telemetry=tel,
                    cfg=cfg,
                    rw_conn=ro_conn,
                    dry_run=True,
                    now_epoch=tel["epoch"],
                )
                payload = {
                    "ok": True,
                    "dry_run": True,
                    "epoch": tel["epoch"],
                    "governor_state": gov_snap.get("state"),
                    "housekeeping_tier": hk_tier,
                    "dev_cache_preview": cache_preview,
                    "dns_self_heal": dns_heal_preview,
                    "app_notifications": notif_preview,
                }
                if opts["json"]:
                    print(json.dumps(payload, indent=2))
                else:
                    print("=== ORBIT 2.1 Dry-Run Optimization Preview (Read-Only) ===")
                    print(f"Governor State        : {gov_snap.get('state')} (power={sigs.get('power_source')}, batt={sigs.get('battery_pct')}%)")
                    print(f"Housekeeping Tier     : {hk_tier.get('tier') or 'DEFERRED'} ({hk_tier.get('reason')})")
                    print(
                        f"Eligible Cache Files  : {cache_preview['eligible_files']} files "
                        f"({format_bytes(cache_preview['eligible_bytes'])}) across {len(cache_preview.get('target_scope') or [])} scopes"
                    )
                    for sc_name, sc_stat in sorted((cache_preview.get("by_scope") or {}).items()):
                        print(f"  - {sc_name}: {sc_stat['files']} files ({format_bytes(sc_stat['bytes'])})")
                    print(
                        f"DNS Self-Heal         : eligible={dns_heal_preview.get('eligible')} "
                        f"reason={dns_heal_preview.get('reason')} "
                        f"(dns={dns_probe.get('latency_ms')}ms, gw={gw_probe.get('rtt_ms')}ms, vpn={vpn_info.get('vpn_active')})"
                    )
                    print(
                        f"App Notifications     : advisory_only=True, eligible={len(notif_preview.get('eligible') or [])}, "
                        f"safari={notif_preview.get('safari_footprint_mb')} MiB "
                        f"({notif_preview.get('safari_helpers')} WebKit helpers, streak={notif_preview.get('safari_streak')})"
                    )
                return 0

            if opts["dry_run"] and mode in ("dry_run", "run") and not opts["gui"] and not opts["dupes"]:
                from sys_optimizer.dev_env import perform_colima_idle_check
                from sys_optimizer.resources import (
                    perform_idle_app_warning,
                    perform_orphan_sweep,
                    perform_pressure_alert,
                )
                from sys_optimizer.storage import perform_heavy_cleanup

                snap = build_snapshot(cfg, opts, ro_conn=ro_conn, read_only=True)
                tel = snap["telemetry"]
                mem = tel["memory"]
                disk = tel["disk"]
                sl = tel["sysload"]
                pwr = tel["power"]
                msgs: List[str] = [
                    "=== Mac Auto-Optimizer Dry Run ===",
                    f"Telemetry: free={mem['free_pct']}% pressure={mem['vm_pressure_label']} swap={mem['swap_used']} disk_free={disk['avail_gib']}GiB({disk['capacity_pct']}%) thermal={sl['thermal']} batt={pwr['batt_log_tag']} lpm={pwr['low_power_mode']}",
                ]
                col_res = perform_colima_idle_check(cfg, pwr, dry_run=True)
                msgs.extend(col_res["messages"])
                orp_res = perform_orphan_sweep(cfg, snap["processes"], dry_run=True)
                msgs.extend(orp_res["messages"])
                alt_res = perform_pressure_alert(cfg, tel, snap["processes"]["top_single_label"], dry_run=True)
                msgs.extend(alt_res["messages"])
                idl_res = perform_idle_app_warning(cfg, snap["processes"], dry_run=True)
                msgs.extend(idl_res["messages"])
                hp = tel["heavy_pass"]
                if opts["clean"]:
                    msgs.append("[dry-run] Heavy cleanup forced (--clean/--deep-clean):")
                elif hp["eligible_now"]:
                    msgs.append(f"[dry-run] Heavy cleanup eligible ({hp['gate_reason']}):")
                else:
                    msgs.append(f"[dry-run] Heavy cleanup currently gated ({hp['gate_reason']}); previewing targets:")
                hcl = perform_heavy_cleanup(cfg, colima_running=snap["colima"]["running"], deep_clean=opts["deep_clean"], dry_run=True)
                msgs.extend(hcl["messages"])
                if opts["json"]:
                    snap["dry_run_messages"] = msgs
                    print(json.dumps(snap, indent=2))
                else:
                    print("\n".join(msgs))
                return 0

            if opts["dry_run"] and mode == "self_heal":
                from sys_optimizer.self_heal import run_self_heal

                snap = build_snapshot(cfg, opts, ro_conn=ro_conn, read_only=True)
                sh_res = run_self_heal(cfg, snap["telemetry"], conn=ro_conn, dry_run=True, rule_filter=opts["rule"])
                if opts["json"]:
                    snap["self_heal"] = sh_res
                    print(json.dumps(snap, indent=2))
                else:
                    if not sh_res["ok"]:
                        sys.stderr.write(sh_res["error"] + "\n")
                        return 2
                    for r in sh_res["results"]:
                        print(f"[{r['status']}] [Class {r.get('risk_class', '?')}] {r['rule']}: {r['detail']}")
                return 0 if sh_res["ok"] else 2

            if opts["dry_run"] and mode == "rollback":
                from sys_optimizer.backup import rollback_backup

                rb = rollback_backup(backup_id=opts["rollback_id"], dry_run=True)
                if opts["json"]:
                    print(json.dumps(rb, indent=2))
                else:
                    if not rb["ok"]:
                        sys.stderr.write(rb["error"] + "\n")
                        return 1
                    print(f"[dry-run] Verified backup {rb['backup_id']} ({rb['verified_items']} items)")
                    for it in rb["would_restore"]:
                        print(f"  would restore ({it['kind']}): {it['target']}")
                return 0 if rb["ok"] else 1

            if opts["dry_run"] and mode == "backup":
                msg = {"ok": True, "dry_run": True, "reason": opts["reason"], "message": f"[dry-run] Would create SHA-256 backup snapshot (reason={opts['reason']})"}
                print(json.dumps(msg, indent=2) if opts["json"] else msg["message"])
                return 0

            if opts["dry_run"] and mode == "profiles" and opts["profile_name"]:
                from sys_optimizer.governor import set_profile

                pr = set_profile(None, opts["profile_name"], reason=opts["reason"], dry_run=True, user_selected=True)
                if opts["json"]:
                    print(json.dumps(pr, indent=2))
                elif not pr.get("ok"):
                    sys.stderr.write(pr.get("error", "profile error") + "\n")
                    return 2
                else:
                    print(f"[dry-run] Would set Governor profile '{pr['requested_profile']}' -> {pr['runtime_conf_path']}")
                return 0 if pr.get("ok") else 2

            if opts["dry_run"] and mode == "alerts" and (opts["ack_id"] or opts["resolve_id"]):
                action_lbl = f"ack alert #{opts['ack_id']}" if opts["ack_id"] else f"resolve alert #{opts['resolve_id']}"
                msg = {"ok": True, "dry_run": True, "message": f"[dry-run] Would {action_lbl}"}
                print(json.dumps(msg, indent=2) if opts["json"] else msg["message"])
                return 0

            if opts["dry_run"] and mode == "approvals" and (opts["approve_id"] or opts["reject_id"]):
                action_lbl = f"approve proposal #{opts['approve_id']}" if opts["approve_id"] else f"reject proposal #{opts['reject_id']}"
                msg = {"ok": True, "dry_run": True, "message": f"[dry-run] Would {action_lbl}"}
                print(json.dumps(msg, indent=2) if opts["json"] else msg["message"])
                return 0

            if opts["dry_run"] and mode == "gui":
                from sys_optimizer.dashboard import write_gui_dashboard

                snap = build_snapshot(cfg, opts, ro_conn=ro_conn, read_only=True)
                hist = _fetch_history_payload(ro_conn, limit=96)
                gui_res = write_gui_dashboard(snap, hist, dry_run=True, open_browser=not opts["no_open"])
                if opts["json"]:
                    snap["gui"] = gui_res
                    print(json.dumps(snap, indent=2))
                else:
                    print(gui_res["message"])
                return 0

            if mode in ("culprit", "dev_cache", "watchdog", "perf_audit"):
                from sys_optimizer import perf_plus as _pp

                if mode == "culprit":
                    from sys_optimizer.resources import collect_processes

                    _procs = collect_processes(limit=15)
                    _payload = {"ok": True, "read_only": True,
                                "culprit": _pp.culprit_payload(_procs),
                                "log_field": _pp.format_culprit(_procs)}
                elif mode == "dev_cache":
                    _payload = _pp.scan_dev_caches()
                elif mode == "watchdog":
                    _payload = _pp.watchdog_check(
                        notify_fn=_deduped_notify_fn("watchdog", "high"),
                        dry_run=bool(opts.get("dry_run")))
                    if not opts.get("dry_run"):
                        try:
                            _payload["log_rotation"] = _pp.rotate_log()
                        except Exception:
                            pass
                else:
                    from sys_optimizer.resources import collect_processes

                    _payload = _pp.collect_perf_audit(
                        profile=str(cfg.get("GOVERNOR_PROFILE", "balanced")),
                        processes=collect_processes(limit=15))
                if opts["json"]:
                    print(json.dumps(_payload, indent=2))
                else:
                    print(json.dumps(_payload, indent=2))
                return 0

            snap = build_snapshot(cfg, opts, ro_conn=ro_conn, read_only=True)
            extra: Dict[str, Any] = {"dry_run": bool(opts.get("dry_run"))}
            exit_code = 0

            if mode == "doctor":
                from sys_optimizer.dev_env import run_doctor

                doc = run_doctor(cfg, snap["services"], snap["developer"] or {}, ro_conn=ro_conn)
                extra["doctor"] = doc
                snap["doctor"] = doc
                exit_code = 0 if doc["ok"] else 1
            elif mode == "storage" and opts["dupes"]:
                from sys_optimizer.storage import find_duplicates

                dp = find_duplicates(opts["dupes_path"])
                extra["dupes"] = dp
                snap["storage"]["dupes"] = dp
            elif mode == "history":
                hist = _fetch_history_payload(ro_conn, limit=opts["limit"], hours=opts["hours"])
                extra["history"] = hist
                snap["history"] = hist
            elif mode == "twin" and opts["what_if"]:
                from sys_optimizer.twin import simulate_what_if

                wi = simulate_what_if(opts["what_if"], snapshot=snap, ro_conn=ro_conn)
                extra["what_if"] = wi
                snap["what_if"] = wi
                if not wi.get("ok"):
                    exit_code = 2
            elif mode == "copilot":
                from sys_optimizer.copilot import answer_question

                q_txt = opts["ask"] or "Is my system healthy?"
                cp = answer_question(q_txt, snapshot=snap, ro_conn=ro_conn)
                extra["copilot"] = cp
                snap["copilot"] = cp
            elif mode == "plugins" and opts["plugin_id"]:
                if snap.get("plugins", {}).get("error"):
                    exit_code = 1

            if opts["json"] and mode == "performance":
                from sys_optimizer.cpu_output import performance_json_view

                # Build the entire strict document before printing. An invalid field
                # outside the CPU display surface is an error, not data to discard.
                try:
                    payload = json.dumps(performance_json_view(snap), indent=2, allow_nan=False)
                except (TypeError, ValueError, RecursionError, OverflowError):
                    sys.stderr.write("sys-auto-optimize: performance snapshot is not valid JSON.\n")
                    return 2
                print(payload)
            elif opts["json"]:
                print(json.dumps(snap, indent=2))
            elif mode in ("status", "json"):
                _print_status_text(snap)
            elif mode == "dashboard":
                from sys_optimizer.dashboard import render_tui

                print(render_tui(snap))
            else:
                _print_section_text(mode, snap, extra)
            return exit_code
        finally:
            if ro_conn is not None:
                ro_conn.close()

    # Explicit UI-artifact mode: --gui writes dashboard.html without DB lock or SQLite mutation
    if mode == "gui":
        from sys_optimizer.dashboard import write_gui_dashboard

        ro_conn = open_readonly_db()
        try:
            snap = build_snapshot(cfg, opts, ro_conn=ro_conn, read_only=True)
            hist = _fetch_history_payload(ro_conn, limit=96)
            gui_res = write_gui_dashboard(snap, hist, dry_run=False, open_browser=not opts["no_open"])
            if opts["json"]:
                snap["gui"] = gui_res
                print(json.dumps(snap, indent=2))
            else:
                print(
                    f"Generated 18-section dark-mode dashboard: {gui_res['path']} ({format_bytes(gui_res['bytes'])})"
                    + (" [opened]" if gui_res["opened"] else "")
                )
            return 0
        finally:
            if ro_conn is not None:
                ro_conn.close()

    # Pre-validate mutating CLI arguments BEFORE acquiring flock or opening writer DB
    if mode == "profiles" and opts["profile_name"]:
        from sys_optimizer.governor import _PROFILES, _resolve_profile_name

        if _resolve_profile_name(opts["profile_name"]) is None:
            err = f"Unknown profile '{opts['profile_name']}'. Supported: {', '.join(_PROFILES.keys())}"
            if opts["json"]:
                print(json.dumps({"ok": False, "error": err}, indent=2))
            else:
                sys.stderr.write(err + "\n")
            return 2

    if mode == "self_heal" and opts["rule"]:
        from sys_optimizer.self_heal import ALLOWLISTED_RULES, CLASS_C_BLOCKED_RULES

        r_id = opts["rule"]
        if r_id in CLASS_C_BLOCKED_RULES:
            err = f"Class C rule '{r_id}' is hard-blocked and can never be executed or queued."
            if opts["json"]:
                print(
                    json.dumps(
                        {"ok": False, "blocked": True, "risk_class": "C", "error": err, "results": []},
                        indent=2,
                    )
                )
            else:
                sys.stderr.write(err + "\n")
            return 2
        if r_id not in ALLOWLISTED_RULES:
            err = f"Unknown self-heal rule '{r_id}'. Allowed: {', '.join(ALLOWLISTED_RULES)}"
            if opts["json"]:
                print(json.dumps({"ok": False, "error": err, "results": []}, indent=2))
            else:
                sys.stderr.write(err + "\n")
            return 2

    if mode == "rollback":
        from sys_optimizer.backup import list_backups

        snaps = list_backups()
        rid = opts.get("rollback_id")
        if not snaps:
            err = "No verified backups found to roll back."
            if opts["json"]:
                print(json.dumps({"ok": False, "error": err}, indent=2))
            else:
                sys.stderr.write(err + "\n")
            return 1
        if rid and not any(s.get("backup_id") == rid for s in snaps):
            err = f"Backup '{rid}' not found."
            if opts["json"]:
                print(json.dumps({"ok": False, "error": err}, indent=2))
            else:
                sys.stderr.write(err + "\n")
            return 1

    if mode == "alerts" and (opts["ack_id"] or opts["resolve_id"]):
        target_id = opts["ack_id"] or opts["resolve_id"]
        ro_check = open_readonly_db()
        found_alert = False
        if ro_check is not None:
            try:
                row = ro_check.execute("SELECT id FROM alerts WHERE id = ?", (int(target_id),)).fetchone()
                found_alert = row is not None
            except Exception:
                found_alert = False
            finally:
                ro_check.close()
        if not found_alert:
            err = f"Alert #{target_id} not found"
            if opts["json"]:
                print(json.dumps({"ok": False, "error": err}, indent=2))
            else:
                sys.stderr.write(err + "\n")
            return 1

    if mode == "approvals" and (opts["approve_id"] or opts["reject_id"]):
        target_id = opts["approve_id"] if opts["approve_id"] is not None else opts["reject_id"]
        ro_check = open_readonly_db()
        found_appr = False
        if ro_check is not None:
            try:
                row = ro_check.execute("SELECT id FROM approvals WHERE id = ?", (int(target_id),)).fetchone()
                found_appr = row is not None
            except Exception:
                found_appr = False
            finally:
                ro_check.close()
        if not found_appr:
            err = f"Approval #{target_id} not found"
            if opts["json"]:
                print(json.dumps({"ok": False, "error": err}, indent=2))
            else:
                sys.stderr.write(err + "\n")
            return 1

    # Mutating modes acquire flock when not already held by the zsh entrypoint
    py_lfd: Optional[int] = None
    wrapper_locked = os.environ.get("SYSOPT_FLOCK_HELD") == "1"
    legacy_linux_lock = sys.platform.startswith("linux")
    if not wrapper_locked or (mode == "dup_undo" and legacy_linux_lock):
        os.makedirs(SHARE_DIR, exist_ok=True)
        py_lfd = os.open(LOCK_FILE, os.O_CREAT | os.O_RDWR, 0o644)
        try:
            if not wrapper_locked:
                # zsh zsystem flock uses a POSIX record lock; a BSD flock
                # by itself does not serialize with it on Linux.
                fcntl.lockf(py_lfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            # On Linux local filesystems the independent BSD lock honors
            # older direct clients. Darwin shares the lock namespace: never
            # acquire a second overlapping lock against our own zsh parent.
            if legacy_linux_lock:
                fcntl.flock(py_lfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            os.close(py_lfd)
            if exc.errno not in (errno.EACCES, errno.EAGAIN):
                raise
            if mode == "dup_undo":
                print(json.dumps({"ok": False, "ran": False, "reason": "lock_busy", "actions": []}))
                return 1
            if opts["manual_mode"] or sys.stdout.isatty():
                print("sys-auto-optimize: another run is already in progress (lock busy); exiting cleanly.")
            return 0

    conn = None
    try:
        # Only restore the requested incident entries under the normal single-writer
        # lock. Never fall through to unrelated recovery, scans or optimization.
        if mode == "dup_undo":
            from sys_optimizer.perf_plus import dup_restore_cycle, restore_selected_dup_batch
            out = (restore_selected_dup_batch(opts["dup_batch_id"],confirm=bool(opts["confirm"]),cfg=cfg)
                   if opts["dup_batch_id"] else dup_restore_cycle())
            print(json.dumps(out, indent=2))
            return 0 if out["ok"] else 1

        conn = open_writer_db()

        # Transaction-journal recovery first, before any removal /
        # termination path in this process (unresolved evidence pauses auto actions).
        _journal_recovery = _startup_journal_recovery(cfg)

        if mode == "dev_cache":
            from sys_optimizer import perf_plus as _pp

            from sys_optimizer import hardening as _hard_j
            def recovery_pending():
                return (_journal_recovery.get("unresolved") != 0
                        or _hard_j.legacy_journal_state() != "absent")

            _manifest = None if recovery_pending() else _pp.scan_dev_caches()
            if _manifest is None or recovery_pending():
                _res = {"ok": False, "applied": False, "moved": [],
                        "reason": "pending_recovery", "recovery_status": _journal_recovery.get("status")}
                print(json.dumps(_res, indent=2) if opts["json"] else
                      "Dev-cache paused: prior recovery is unresolved. No files staged.")
                return 1

            # The cache writer journals its exact unique Trash destination before
            # each rename. Never replace/retire an older legacy intent here with
            # a second journal containing guessed basenames.
            _res = _pp.apply_dev_cache_manifest(_manifest, confirm=True, cfg=cfg)
            if opts["json"]:
                print(json.dumps(_res, indent=2))
            else:
                print(f"Dev-cache: moved {len(_res.get('moved') or [])} items "
                      f"to Trash, freed {_res.get('freed_bytes', 0)} bytes, "
                      f"undo manifest: {_res.get('undo_manifest')}")
            return 0 if _res.get("ok") else 1

        if mode == "backup":
            from sys_optimizer.backup import create_backup

            bres = create_backup(reason=opts["reason"], cfg=cfg, conn=conn)
            append_timeline_event(
                conn, "backups", "create_backup", "info", f"Created verified backup {bres['backup_id']}"
            )
            if opts["json"]:
                print(json.dumps(bres, indent=2))
            else:
                print(f"Backup created & verified: {bres['backup_id']} ({bres['item_count']} items) at {bres['path']}")
            return 0

        if mode == "rollback":
            from sys_optimizer.backup import rollback_backup

            rb = rollback_backup(backup_id=opts["rollback_id"], dry_run=False, conn=conn)
            if rb.get("ok"):
                append_timeline_event(
                    conn, "backups", "rollback", "warning", f"Rolled back to {rb['backup_id']}"
                )
            if opts["json"]:
                print(json.dumps(rb, indent=2))
            elif not rb["ok"]:
                sys.stderr.write(rb["error"] + "\n")
                return 1
            else:
                print(f"Rolled back to {rb['backup_id']} ({rb['restored_count']} items restored)")
            return 0 if rb["ok"] else 1

        if mode == "network_quality":
            from sys_optimizer.governor import get_m3_governor_snapshot
            from sys_optimizer.network import run_network_quality_on_demand

            gm = get_m3_governor_snapshot(ro_conn=conn, live=None, cfg=cfg)
            nq_res = run_network_quality_on_demand(
                confirm=bool(opts.get("confirm")),
                governor_state=gm.get("state", "NORMAL"),
                telemetry_valid=True,
                rw_conn=conn,
                cfg=cfg,
            )
            complete = (nq_res.get("ok") is True and nq_res.get("measured") is True
                        and nq_res.get("saved") is True)
            if opts["json"]:
                print(json.dumps({"ok": complete, "network_quality": nq_res}, indent=2))
            else:
                print(json.dumps(nq_res, indent=2))
            return 0 if complete or nq_res.get("confirmation_required") else 2

        if mode == "network_optimize":
            from sys_optimizer.network import set_network_profile

            np_name = opts.get("profile_name") or "balanced"
            np_res = set_network_profile(conn, np_name)
            if opts["json"]:
                print(json.dumps(np_res, indent=2))
            else:
                print(json.dumps(np_res, indent=2))
            return 0 if np_res.get("ok") else 2

        if mode == "profiles" and opts["profile_name"]:
            from sys_optimizer.governor import set_profile

            pr = set_profile(conn, opts["profile_name"], reason=opts["reason"], dry_run=False, user_selected=True)
            if opts["json"]:
                print(json.dumps(pr, indent=2))
            elif not pr.get("ok"):
                sys.stderr.write(pr.get("error", "profile switch failed") + "\n")
                return 2
            else:
                print(f"Governor profile set to '{pr['active_profile']}' (idle={pr['settings']['idle_seconds']}s, runtime={pr['runtime_conf_path']})")
            return 0 if pr.get("ok") else 2

        if mode == "alerts" and (opts["ack_id"] or opts["resolve_id"]):
            from sys_optimizer.incidents import ack_alert, resolve_alert

            ares = ack_alert(conn, opts["ack_id"]) if opts["ack_id"] else resolve_alert(conn, opts["resolve_id"])
            if opts["json"]:
                print(json.dumps(ares, indent=2))
            elif not ares.get("ok"):
                sys.stderr.write(ares.get("error", "alert update failed") + "\n")
                return 1
            else:
                print(f"Alert #{ares['id']} -> {ares['status']}")
            return 0 if ares.get("ok") else 1

        if mode == "approvals" and (opts["approve_id"] or opts["reject_id"]):
            from sys_optimizer.approvals import decide_approval

            is_approve = opts["approve_id"] is not None
            aid = opts["approve_id"] if is_approve else opts["reject_id"]
            dres = decide_approval(conn, aid, approve=is_approve, note=opts["reason"])
            if is_approve and dres.get("ok"):
                from sys_optimizer.self_heal import execute_approved_proposal
                from sys_optimizer.telemetry import collect_fast_telemetry

                if dres.get("rule_id") == "governor_profile_change" and not _finish_cli_transaction(conn):
                    dres.update(ok=False, error="approval_commit_unconfirmed")
                    exec_res = {"executed": False, "status": "unconfirmed"}
                else:
                    tel_now = collect_fast_telemetry(cfg, ro_conn=conn)
                    exec_res = execute_approved_proposal(conn, dres, cfg, tel_now)
                dres["execution"] = exec_res
            if opts["json"]:
                print(json.dumps(dres, indent=2))
            elif not dres.get("ok"):
                sys.stderr.write(dres.get("error", "approval decision failed") + "\n")
                return 1
            else:
                ex = dres.get("execution") or {}
                suffix = f" ({ex.get('detail')})" if ex.get("detail") else ""
                print(f"Approval #{dres['id']} -> {dres['status']}{suffix}")
            return 0 if dres.get("ok") else 1

        if mode == "security" and opts["accept_baseline"]:
            from sys_optimizer.security import accept_security_baseline

            ab = accept_security_baseline(conn)
            record_cleanup_event(conn, "security", "accept_baseline", "accepted", status="ok", detail=ab)
            append_timeline_event(conn, "security", "accept_baseline", "info", "Security SHA-256 & socket baseline updated", ab)
            snap = build_snapshot(cfg, opts, ro_conn=conn, read_only=False)
            if opts["json"]:
                snap["accepted_baseline"] = ab
                print(json.dumps(snap, indent=2))
            else:
                _print_section_text("security", snap, {"accepted_baseline": ab})
            return 0

        snap = build_snapshot(cfg, opts, ro_conn=conn, read_only=False)
        tel = snap["telemetry"]
        actions: List[str] = []
        hk_res, _rg = {}, {}

        if mode == "self_heal":
            from sys_optimizer.self_heal import run_self_heal

            sh_res = run_self_heal(cfg, tel, conn=conn, dry_run=False, rule_filter=opts["rule"],
                                   confirm_orphans=opts.get("confirm") is True)
            if not sh_res["ok"]:
                sys.stderr.write(sh_res["error"] + "\n")
                return 2
            actions.extend(sh_res["actions"])
            _persist_snapshot(conn, cfg, snap, mode_tag="self_heal")
            if opts["json"]:
                snap["self_heal"] = sh_res
                print(json.dumps(snap, indent=2))
            else:
                for r in sh_res["results"]:
                    print(f"[{r['status']}] [Class {r.get('risk_class', '?')}] {r['rule']}: {r['detail']}")
            return 0

        if mode == "collect":
            _persist_snapshot(conn, cfg, snap, mode_tag="collect", warm_heavy_caches=True)
            record_cleanup_event(conn, "collect", "snapshot", "collected", status="ok", epoch=tel["epoch"])
            if opts["json"]:
                print(json.dumps(snap, indent=2))
            else:
                print(f"Collected snapshot at {tel['timestamp']} (Health Score {snap['health_score']['total']}/100)")
            return 0

        # Standard background / --clean / --deep-clean run
        from sys_optimizer.dev_env import perform_colima_idle_check
        from sys_optimizer.resources import (
            dispatch_app_advisory_notifications,
            evaluate_app_policies,
            perform_idle_app_warning,
            perform_orphan_sweep,
            perform_pressure_alert,
            record_m5_effectiveness,
        )
        from sys_optimizer.self_heal import capture_effect_metrics, record_effectiveness
        from sys_optimizer.storage import (
            collect_cache_sizes,
            perform_heavy_cleanup,
            run_autonomous_housekeeping,
        )

        from sys_optimizer.governor import (
            evaluate_admission,
            evaluate_governor_step,
            evaluate_housekeeping_tier,
        )

        gov_step = evaluate_governor_step(conn, cfg, snap, now_epoch=tel["epoch"])
        tel_valid = bool((gov_step.get("signals") or {}).get("available", False))
        if gov_step.get("transitioned"):
            actions.append(f"gov:{gov_step['previous_state']}->{gov_step['state']}")

        # Emergency-stop / safe-mode gate for ALL automatic actions in
        # this cycle (termination, removal, notification, profile
        # switch). Telemetry/governor observation above and snapshot
        # persistence below still run; explicit --clean heavy cleanup
        # is a manual invocation and stays allowed.
        _pause = _pause_with_pending_recovery(_auto_actions_paused(cfg), _journal_recovery)
        _paused = bool(_pause.get("paused"))
        _sec_tiers: List[Dict[str, Any]] = []
        if int((_journal_recovery or {}).get("recovered") or 0) > 0:
            actions.append(
                f"journal_recovered:{_journal_recovery['recovered']}")
        if _paused:
            actions.append("emergency_stop" if _pause.get("emergency_stop")
                           else "safe_mode")

        if _paused:
            col_res = {"actions": [],
                       "colima": {"running": snap["colima"].get("running")}}
        else:
            col_res = perform_colima_idle_check(cfg, tel["power"], dry_run=False)
            actions.extend(col_res["actions"])
            snap["colima"]["running"] = col_res["colima"]["running"]
            # Only the last observation (not an earlier cached result) informs
            # the separate profile advisor. A just-updated VM needs a new sample.
            for field in ("governor_colima_observation","governor_tracked_commands_observed","active_docker_cmds"):
                snap["colima"][field] = (None if col_res.get("actions") else col_res["colima"].get(field))


        adm_orp = evaluate_admission(
            "orphan_sweep",
            priority="low",
            governor_state=gov_step["state"],
            cfg=cfg,
            defer_queue=gov_step["deferred_tasks"],
            now_epoch=tel["epoch"],
            task_ledger=gov_step.get("task_ledger"),
            telemetry_valid=tel_valid,
        )
        if not _paused and adm_orp["decision"] == "admit":
            orp_res = perform_orphan_sweep(cfg, snap["processes"], dry_run=True)
            if orp_res.get("candidates"):
                actions.append(f"orphan_preview:{len(orp_res['candidates'])}")
            actions.extend(orp_res["actions"])
        elif not _paused:
            actions.append(f"defer_orphan_sweep:{gov_step['state']}")

        adm_alt = evaluate_admission(
            "pressure_alert",
            priority="critical",
            governor_state=gov_step["state"],
            cfg=cfg,
            now_epoch=tel["epoch"],
            telemetry_valid=tel_valid,
            telemetry_independent_safe=True,
        )
        if not _paused and adm_alt["decision"] == "admit":
            alt_res = perform_pressure_alert(cfg, tel, snap["processes"]["top_single_label"], dry_run=False)
            actions.extend(alt_res["actions"])

        adm_idl = evaluate_admission(
            "idle_app_warning",
            priority="normal",
            governor_state=gov_step["state"],
            cfg=cfg,
            defer_queue=gov_step["deferred_tasks"],
            now_epoch=tel["epoch"],
            task_ledger=gov_step.get("task_ledger"),
            telemetry_valid=tel_valid,
        )
        if not _paused and adm_idl["decision"] == "admit":
            idl_res = perform_idle_app_warning(cfg, snap["processes"], dry_run=False)
            actions.extend(idl_res["actions"])
        elif not _paused:
            actions.append(f"defer_idle_warn:{gov_step['state']}")

        from sys_optimizer.cleanup_policy import Gate as _StoragePolicy
        _cleanup_gate = _StoragePolicy(cfg)
        def storage_mode(scope):
            current = _cleanup_gate.snapshot()
            current[scope] = _cleanup_gate.admission(scope,current[scope])
            return current[scope]["mode"]
        storage_mode("global")
        adm_ap = evaluate_admission(
            "app_policy_eval",
            priority="normal",
            governor_state=gov_step["state"],
            cfg=cfg,
            defer_queue=gov_step["deferred_tasks"],
            now_epoch=tel["epoch"],
            task_ledger=gov_step.get("task_ledger"),
            telemetry_valid=tel_valid,
        )
        if not _paused and adm_ap["decision"] == "admit":
            ap_res = evaluate_app_policies(snap["processes"], cfg=cfg, rw_conn=conn, now_epoch=tel["epoch"])
            if ap_res.get("advisories"):
                actions.append(f"app_advisory:{len(ap_res['advisories'])}")
            notif_res = dispatch_app_advisory_notifications(
                ap_res,
                telemetry=tel,
                cfg=cfg,
                rw_conn=conn,
                dry_run=False,
                now_epoch=tel["epoch"],
            )
            if notif_res.get("sent"):
                actions.append(f"app_notify:{len(notif_res['sent'])}")
        elif not _paused:
            actions.append(f"defer_app_policy:{gov_step['state']}")

        _heavy_defer = _heavy_scan_deferral(
            snap, cfg, manual=bool(opts["clean"]))
        if _heavy_defer["defer"] and not _paused:
            actions.append(
                "defer_heavy_scans:{}".format(_heavy_defer["reason"]))
        hk_tier = evaluate_housekeeping_tier(
            governor_state=gov_step["state"],
            signals=gov_step.get("signals"),
            cfg=cfg,
            ro_conn=conn,
            telemetry_valid=tel_valid,
            now_epoch=tel["epoch"],
        )
        if not _paused and not _heavy_defer["defer"] and storage_mode("global") == "apply" and hk_tier["decision"] == "admit" and hk_tier.get("tier"):
            hk_res = run_autonomous_housekeeping(
                conn,
                cfg=cfg,
                snapshot=snap,
                dry_run=False,
                now_epoch=tel["epoch"],
                include_dev_caches=True,
                tier=hk_tier["tier"], cache_checkpoint=_finish_cli_transaction,
            )
            if (hk_res.get("ok") is True and hk_res.get("dry_run") is False
                    and (hk_res.get("files_deleted", 0) > 0 or hk_res.get("bytes_reclaimed", 0) > 0)):
                actions.append(f"hk_{hk_tier['tier']}:{hk_res['files_deleted']}f")
                # Separate confirmed logical removals from unrelated changes
                # in whole-volume free capacity. No estimates/Trash moves.
                amount = hk_res.get("bytes_reclaimed")
                if type(amount) is int and amount > 0:
                    actions.append(f"hk_removed:{amount}bytes")
                    before = hk_res.get("free_disk_before_bytes")
                    after = hk_res.get("free_disk_after_bytes")
                    if all(type(v) is int and v >= 0 for v in (before, after)):
                        actions.append(f"hk_volume_delta:{after - before}bytes")
                record_m5_effectiveness(
                    conn,
                    hk_tier["task"],
                    "unlink_allowlisted",
                    {
                        "metric": "disk_free_bytes", "value": hk_res.get("free_disk_before_bytes"),
                        "files_deleted": hk_res.get("files_deleted", 0),
                        "tier": hk_tier["tier"],
                        "target_scope": hk_res.get("target_scope", []),
                    },
                    {
                        "metric": "disk_free_bytes", "value": hk_res.get("free_disk_after_bytes"),
                        "duration_ms": hk_res.get("duration_ms"),
                        "bytes_reclaimed": int(hk_res.get("bytes_reclaimed") or 0),
                    },
                    bytes_reclaimed=int(hk_res.get("bytes_reclaimed") or 0),
                    now_epoch=tel["epoch"],
                )
            cache_view = _cache_retention_view(hk_res)
            snap["orbit_cache_retention"] = cache_view
            if cache_view["confirmed_rows_pruned"]:
                actions.append(f"kv_prune:{cache_view['confirmed_rows_pruned']}")
            # A smaller count of Orbit cache rows isn't a measured RAM/disk
            # improvement. The scoped counts go in the cycle evidence instead.
        elif storage_mode("global") == "apply" and not _paused and not _heavy_defer["defer"]:
            actions.append(f"defer_hk:{gov_step['state']}")

        adm_clean = evaluate_admission(
            "heavy_cleanup",
            priority="low",
            governor_state=gov_step["state"],
            cfg=cfg,
            defer_queue=gov_step["deferred_tasks"] if not opts["clean"] else None,
            now_epoch=tel["epoch"],
            task_ledger=gov_step.get("task_ledger"),
            telemetry_valid=tel_valid,
        )
        if not _paused and not opts["clean"] and storage_mode("global") == "apply" and tel["heavy_pass"]["eligible_now"] and adm_clean["decision"] == "defer":
            actions.append(f"defer_heavy_clean:{gov_step['state']}")
        elif opts["clean"] or (not _paused and not _heavy_defer["defer"] and storage_mode("global") == "apply" and tel["heavy_pass"]["eligible_now"] and adm_clean["decision"] == "admit"):
            pre_m = capture_effect_metrics(
                telemetry=tel, reclaimable_bytes=snap["storage"]["total_reclaimable_bytes"]
            )
            t_clean = time.monotonic()
            hcl = perform_heavy_cleanup(
                cfg,
                colima_running=col_res["colima"]["running"],
                deep_clean=opts["deep_clean"],
                dry_run=False, automatic=not bool(opts["clean"]),
            )
            el_ms = (time.monotonic() - t_clean) * 1000.0
            actions.extend(hcl["actions"])
            if hcl["bytes_reclaimed"] > 0 or hcl["actions"]:
                record_cleanup_event(
                    conn,
                    "clean" if opts["clean"] else "auto",
                    "heavy_cleanup",
                    ",".join(hcl["actions"]) or "clean",
                    bytes_reclaimed=hcl["bytes_reclaimed"],
                    status="applied",
                    detail={"events": hcl["events"]},
                    epoch=tel["epoch"],
                )
                snap["storage"] = collect_cache_sizes(force_live=True)
                snap["caches_kb"] = snap["storage"]["caches_kb"]
                post_m = capture_effect_metrics(
                    refresh_telemetry=True,
                    cfg=cfg,
                    reclaimable_bytes=snap["storage"]["total_reclaimable_bytes"],
                )
                record_effectiveness(
                    conn,
                    "heavy_cleanup",
                    ",".join(hcl["actions"]) or "clean",
                    pre_m,
                    post_m,
                    el_ms,
                    bytes_reclaimed=hcl["bytes_reclaimed"],
                    epoch=tel["epoch"],
                )

        dns_repair_block = None
        if _pause.get("paused") is not False:
            dns_repair_block = _pause.get("reason") or "safety_unverified:pause_state"
        elif not tel_valid:
            dns_repair_block = "safety_unverified:telemetry"
        elif opts["clean"]:
            dns_repair_block = "manual_observation_only"
        _persist_snapshot(
            conn,
            cfg,
            snap,
            mode_tag=("deep_clean" if opts["deep_clean"] else ("clean" if opts["clean"] else "run")),
            dns_repair_block=dns_repair_block,
        )
        dns_outcome = snap.get("dns_self_heal") or {}
        if dns_outcome.get("evaluation_skipped"):
            actions.append("dns_repair_skipped:{}".format(dns_outcome["reason"]))

        # ORBIT 2.1 Phase 3 & 4: Automated 24h daily latency baseline + daily 8-point self-test (<1ms on cooldown)
        if not opts["clean"] and not _paused:
            from sys_optimizer.core import run_daily_selftest
            from sys_optimizer.network import run_daily_latency_update

            dl_res = ({"skipped": "defer_heavy_scans"}
                      if _heavy_defer["defer"] else
                      run_daily_latency_update(
                          rw_conn=conn,
                          cfg=cfg,
                          governor_state=gov_step["state"],
                          signals=gov_step.get("signals"),
                          now_epoch=tel["epoch"],
                      ))
            if not dl_res.get("skipped") and dl_res.get("ok"):
                actions.append(f"daily_lat:{dl_res.get('responsiveness_rpm')}rpm")
            st_res = run_daily_selftest(
                conn=conn,
                cfg=cfg,
                now_epoch=tel["epoch"],
                read_only=False,
            )
            if not st_res.get("skipped"):
                actions.append(f"selftest:{st_res.get('overall_status')}({st_res.get('passed_count')}/{st_res.get('total_count')})")

        # S+ intelligence (fail-open, notify-only findings). Pause gate was
        # already applied to every automatic action above; hardening
        # cycle still runs so safe-mode/journal state stays current.
        _ic: Dict[str, Any] = {}
        try:
            from sys_optimizer import intelligence as _intel

            try:
                from sys_optimizer import hardening as _hard

                _hc = _hard.hardening_cycle(now=tel["epoch"], cfg=cfg)
                for _tok in _hc.get("actions") or []:
                    if _tok not in actions:
                        actions.append(_tok)
                late = _hc.get("journal_recovery") or {}
                if late.get("unresolved"):
                    if late != _journal_recovery:
                        _journal_recovery = dict(_journal_recovery, later_check=late)
                    _pause = _pause_with_pending_recovery(_pause, late)
                    _paused = bool(_pause.get("paused"))
                    token = "emergency_stop" if _pause.get("emergency_stop") else "safe_mode"
                    if token not in actions:
                        actions.append(token)
                if _hc.get("safe_mode") and not _paused:
                    _paused = True
                    _pause = {"paused": True, "emergency_stop": False,
                              "safe_mode": True, "reason": "safe_mode"}
                    if "safe_mode" not in actions:
                        actions.append("safe_mode")
            except Exception:
                pass
            if not _paused:
                _ic = _intel.intelligence_cycle(
                    now=tel["epoch"], cfg=cfg,
                    telemetry={"battery_pct": tel["power"].get("battery_pct"),
                               "on_battery": tel["power"].get("on_battery"),
                               "disk_free_gb": tel["disk"].get("avail_gib"),
                               "disk_total_gb": (tel["disk"].get("total_bytes") or 0) / 1073741824.0},
                    processes=snap.get("processes"),
                    notify_fn=_deduped_notify_fn("intelligence", "high"))
                actions.extend(_ic.get("actions") or [])
        except Exception:
            pass

        # Perf-Plus full autonomy (fail-open): Tier-A auto-clean, governor
        # auto-switch with hysteresis, log rotation, weekly summary.
        try:
            if _paused:
                raise RuntimeError(str(_pause.get("reason") or "paused"))
            from sys_optimizer import perf_plus as _pp_ac

            _disk = tel["disk"]
            _free_pct = None
            try:
                _free_pct = 100.0 - float(_disk["capacity_pct"])
            except Exception:
                pass
            # Battery-drain anomaly on battery also defers heavy scans
            # this cycle (intelligence finding -> genuine action).
            if (not _heavy_defer["defer"]
                    and (_ic.get("battery_drain") or {}).get("status")
                    == "anomaly"
                    and tel["power"].get("on_battery")
                    and not opts["clean"]
                    and not tel["disk"].get("critical")):
                _heavy_defer = {"defer": True,
                                "reason": "battery_drain_anomaly"}
                actions.append("defer_heavy_scans:battery_drain_anomaly")
            # Storage prediction <=7 days to full: run Tier-A clean
            # early instead of waiting for the 6h clock (all removal
            # gates/budgets/Trash+undo still apply inside).
            _pred = _ic.get("storage_prediction") or {}
            _urgent = (_pred.get("status") == "growing"
                       and _pred.get("days_until_full") is not None
                       and float(_pred["days_until_full"]) <= 7)
            if _heavy_defer["defer"] or storage_mode("tier_a") == "off":
                _ac = {"actions": []}
            else:
                _ac = _pp_ac.auto_clean_cycle(
                    now=tel["epoch"], cfg=cfg, disk_free_pct=_free_pct,
                    force_due=bool(_urgent))
                if _urgent and _ac.get("ran"):
                    actions.append("auto_clean_early:storage_prediction")
            actions.extend(_ac.get("actions") or [])
            try:
                _pp_ac.rotate_log()
            except Exception:
                pass
            # A candidate/cooldown is not a verified runtime change.
            _profile = _profile_tick(conn, cfg, snap, gov_step.get("signals"), _journal_recovery)
            snap["profile_decision"] = _profile
            if _profile["applied"]:
                actions.append("profile:{}->{}".format(_profile["from"] or "unconfigured", _profile["to"]))
            elif _profile.get("status") == "apply_unconfirmed":
                actions.append("profile_unconfirmed:{}".format(_profile["reason"]))
            # Read the current approval queue and bounded activity log only
            # when a report is due; neither establishes total manual work.
            try:
                try:
                    _ws_due = _pp_ac.weekly_summary_due(tel["epoch"])
                except Exception:
                    _ws_due = True
                if _ws_due:
                    _ws = _pp_ac.weekly_summary_cycle(
                        tel["epoch"], read_recent_legacy_logs(limit=2200),
                        notify_fn=_deduped_notify_fn("weekly_summary", "low"),
                        pending_approvals=_weekly_pending_approvals(conn))
                    actions.extend(_ws.get("actions") or [])
            except Exception:
                pass
            # Aggressive RAM guard (fail-open): sensitive alert with
            # culprit + graceful quit of idle allowlisted apps.
            try:
                _rg_notify = _deduped_notify_fn("ram_guard", "high")
                _front = ""
                try:
                    from sys_optimizer.resources import (
                        _get_frontmost_app_name,
                    )
                    _front = _get_frontmost_app_name()
                except Exception:
                    pass
                _prev_rg = read_recent_legacy_logs(limit=1)
                _rg = _pp_ac.ram_guard_cycle(
                    now=tel["epoch"], processes=snap.get("processes"),
                    pressure=tel["memory"]["vm_pressure_level"],
                    free_pct=tel["memory"]["free_pct"],
                    swap_used_bytes=tel["memory"].get("swap_used_bytes"),
                    prev_log_line=(_prev_rg[0] if _prev_rg else ""),
                    cfg=cfg, frontmost=_front, notify_fn=_rg_notify)
                actions.extend(_rg.get("actions") or [])
                if isinstance(_rg.get("decision_report"), dict):
                    snap["ram_guard_decisions"] = _ram_guard_view(cfg, report=_rg["decision_report"])
            except Exception:
                pass
            # Exact duplicate cleaner + report-only similarities (weekly;
            # hashing deferred with other heavy scans)
            try:
                if not _heavy_defer["defer"] and storage_mode("duplicates") != "off":
                    _dup = _pp_ac.dup_clean_cycle(now=tel["epoch"], cfg=cfg)
                    actions.extend(_dup.get("actions") or [])
                    from sys_optimizer import duplicate_evidence as _dup_evidence

                    _receipt = _dup_evidence.from_scheduled_cycle(_dup, int(tel["epoch"]))
                    if _receipt is not None:
                        # The stage journal and this transaction are distinct.
                        # A current-cycle view does not imply a cached receipt was committed.
                        snap["duplicate_stage_evidence"] = _dup_evidence.public_view(
                            {"origin": "current_cycle", "receipt": _receipt})
                        _dup_evidence.store_locked(conn, _receipt)
            except Exception:
                pass
            # Security guard (fail-open): baseline+diff suspicious watch,
            # notify new/unknown, quarantine only hard signals.
            try:
                _sec_notify = _deduped_notify_fn("security", "high")
                _sec = _pp_ac.security_guard_cycle(
                    now=tel["epoch"], cfg=cfg, notify_fn=_sec_notify)
                actions.extend(_sec.get("actions") or [])
                # Confidence tiers for every alert/quarantine + vault
                # isolation for quarantined files (fail-open).
                for _q in _sec.get("quarantined") or []:
                    _t = _reported_security_tier(_q)
                    _t["name"] = _q.get("name")
                    _sec_tiers.append(_t)
                    actions.append("sec_tier:{}:{}".format(
                        _t["tier"], _q.get("name")))
                for _a in _sec.get("alerts") or []:
                    _t = _reported_security_tier(_a)
                    _t["name"] = _a.get("name")
                    _sec_tiers.append(_t)
                    actions.append("sec_tier:{}:{}".format(
                        _t["tier"], _a.get("name")))
                actions.extend(_quarantine_security_moves(_sec))
                _rst = _pp_ac.dup_restore_cycle(notify_fn=_sec_notify)
                actions.extend(_rst.get("actions") or [])
            except Exception:
                pass
        except Exception:
            pass

        # Labels only: read one coherent current policy after any late pause.
        # Action selection above continues to use its own existing fresh checks.
        snap["automatic_cleanup_policy"] = _cleanup_gate.describe_scheduled(_pause, int(time.time()))
        # Dashboard regeneration (throttled, atomic, fail-open;
        # emergency stop skips, safe mode refreshes labelled PAUSED).
        _dash_res = _refresh_dashboard_cycle(
            conn, cfg, snap, paused=_pause, now_epoch=tel["epoch"],
            heavy_deferred=bool(_heavy_defer.get("defer")))
        if _dash_res.get("written"):
            actions.append("dashboard_refreshed")
        elif not _dash_res.get("ok"):
            actions.append("dashboard_refresh_failed")

        action_str = ",".join(actions) if actions else "noop"
        mem = tel["memory"]
        disk = tel["disk"]
        pwr = tel["power"]
        sl = tel["sysload"]
        ts_local = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(tel["epoch"]))
        log_line = (
            f"{ts_local} | free={mem['free_pct']}% | p={mem['vm_pressure_level']} | "
            f"swap={mem['swap_used']} | disk={disk['avail_gib']}G({disk['capacity_pct']}%) | "
            f"batt={pwr['batt_log_tag']} | therm={sl['thermal']} | actions={action_str}"
        )
        # Perf-Plus culprit naming on anomaly only (fail-open)
        try:
            from sys_optimizer import perf_plus as _pp_cu

            _prev = read_recent_legacy_logs(limit=1)
            log_line += _pp_cu.culprit_log_suffix(
                snap.get("processes"), mem["vm_pressure_level"],
                mem["free_pct"],
                swap_used_bytes=mem.get("swap_used_bytes"),
                prev_log_line=(_prev[0] if _prev else ""))
        except Exception:
            pass
        log_status = "write_failed"
        try:
            log_status = ("observed_on_readback" if append_legacy_log(log_line) is True
                          else "readback_unconfirmed")
        finally:
            # Even failure gets an accurately scoped lifecycle record if that
            # independent journal is available. Never claim the legacy line
            # is written before the writer has actually read its result back.
            evidence_saved = _write_cycle_lifecycle(
                tel["epoch"], actions, paused=_pause, governor_state=gov_step.get("state"),
                journal_recovery=_journal_recovery, security_tiers=_sec_tiers,
                legacy_log_status=log_status, measurements=_cycle_measurements(hk_res,dns_outcome,_rg),
                attempted_operations=_cycle_attempts(hk_res,dns_outcome,_rg))
        snap["cycle_recording"] = {"legacy_cycle_log":log_status, "lifecycle_readback":evidence_saved}

        if opts["json"]:
            snap["actions"] = actions
            snap["log_line"] = log_line
            print(json.dumps(snap, indent=2))
        elif opts["manual_mode"] or (sys.stdout.isatty() and not is_launched_by_launchd()):
            print(log_line)
        if log_status != "observed_on_readback" or evidence_saved is not True:
            sys.stderr.write("Cycle ran; its log or lifecycle record could not be confirmed.\n")
            return 2
        return 0
    finally:
        if mode == "network_quality" and conn is not None:
            # The benchmark owns and verifies its own explicit commit.
            # close_writer_db() also commits pending writes; never let
            # that convert a cancelled or partial benchmark into a record.
            conn.close()
        else:
            close_writer_db(conn)
        if py_lfd is not None:
            # Closing the descriptor releases this process's POSIX and BSD locks.
            try:
                os.close(py_lfd)
            except OSError:
                pass


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as _exc:
        try:
            _ts = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())
            append_legacy_log(f"{_ts} | ERROR: {type(_exc).__name__}: {_exc}")
        except Exception:
            pass
        raise
