"""ORBIT Intelligence additions (2026-12-18, S+ milestone).

Strictly additive, stdlib-only, offline-first, fail-open. Implements:
emergency stop, action lifecycle records (Observe->Analyze->Predict->
Cross-check->Act->Measure->Verify->Rollback), RAM growth/leak trend,
runaway CPU detection, battery drain anomaly, storage growth prediction,
network jitter/loss diagnostics (report-only), self-healing checks
(config validation, DB integrity, corrupted-state fallback, circuit
breaker), security confidence tiers, duplicate incremental index, and a
dashboard data section that labels observed/estimated/unavailable.
No placebo actions: this module observes, predicts and reports; removal
still goes through perf_plus cross-check gate only.
"""

import json
import math
import os
import re
import time
from typing import Any, Callable, Dict, List, Optional, Sequence

HOME = os.path.expanduser("~")
SHARE_DIR = os.path.join(HOME, ".local", "share", "sys-optimizer")
LIFECYCLE_FILE = os.path.join(SHARE_DIR, "lifecycle.jsonl")
INTEL_STATE = os.path.join(SHARE_DIR, "intelligence_state.json")
DUP_INDEX_FILE = os.path.join(SHARE_DIR, "dup_index.json")
LIFECYCLE_MAX_BYTES = 1024 * 1024


def _fmean(values):
    """Mean of values; avoids importing the statistics module at startup."""
    vals = list(values)
    return sum(vals) / len(vals) if vals else 0.0


# ------------------------------------------------------------ emergency stop
def emergency_stop_active(cfg: Optional[Dict] = None,
                          env: Optional[Dict] = None) -> bool:
    """PERF_PLUS_EMERGENCY_STOP=1 (env or cfg) pauses all auto actions."""
    env = os.environ if env is None else env
    for source in (env, cfg or {}):
        if "PERF_PLUS_EMERGENCY_STOP" not in source:
            continue
        value = source.get("PERF_PLUS_EMERGENCY_STOP")
        if isinstance(value, bool):
            if value:
                return True
            continue
        text = str(value).strip().lower()
        if text in ("1", "true", "yes", "on"):
            return True
        if text not in ("0", "false", "no", "off", ""):
            return True  # unrecognised: fail closed, never guess "off"
    return False


# ------------------------------------------------------------ lifecycle log
LIFECYCLE_STAGES = ("observe", "analyze", "predict", "crosscheck", "act",
                    "measure", "verify", "rollback")


def lifecycle_record(action: str, stages: Dict[str, Any],
                     now: Optional[float] = None) -> Dict[str, Any]:
    rec = {"epoch": int(now or time.time()), "action": str(action)}
    for stage in LIFECYCLE_STAGES:
        if stage in stages:
            rec[stage] = stages[stage]
    return rec


def append_lifecycle(rec: Dict[str, Any], path: str = LIFECYCLE_FILE,
                     max_bytes: int = LIFECYCLE_MAX_BYTES) -> bool:
    """Bounded append-only JSONL; rotates by truncation to last half."""
    try:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        if os.path.isfile(path) and os.path.getsize(path) > max_bytes:
            with open(path, "rb") as fh:
                lines = fh.readlines()
            if lines and not lines[-1].endswith(b"\n"):
                return False  # retain a torn prior record, including at rotation
            keep = lines[len(lines) // 2:]
            tmp = path + ".tmp"
            with open(tmp, "wb") as fh:
                fh.writelines(keep)
            os.replace(tmp, path)
        raw = (json.dumps(rec, separators=(",", ":")) + "\n").encode("utf-8")
        with open(path, "a+b") as fh:
            before_size = os.fstat(fh.fileno()).st_size
            if before_size:
                fh.seek(-1, os.SEEK_END)
                if fh.read(1) != b"\n":
                    return False  # do not join bytes to a torn previous record
                fh.seek(0,os.SEEK_END)
            if fh.write(raw) != len(raw):
                return False
            fh.flush()
            offset = fh.tell() - len(raw)
            written = os.fstat(fh.fileno())
            if offset < before_size or written.st_size < before_size + len(raw):
                return False
        # Bound this read to our one record, not the complete JSONL. A
        # regular readback is not a power-loss/durable-media guarantee.
        with open(path, "rb") as check:
            current = os.fstat(check.fileno())
            if (current.st_dev,current.st_ino) != (written.st_dev,written.st_ino):
                return False
            if offset:
                check.seek(offset-1)
                if check.read(1) != b"\n":
                    return False
            else:
                check.seek(0)
            return check.read(len(raw)) == raw
    except (OSError, ValueError, TypeError):
        return False


# ------------------------------------------------------------ trend analysis
def _slope_per_hour(samples: Sequence[Sequence[float]]) -> Optional[float]:
    """Least-squares slope (units/hour) for [(epoch, value), ...]."""
    pts = [(float(t), float(v)) for t, v in samples if v is not None]
    if len(pts) < 3:
        return None
    t0 = pts[0][0]
    xs = [(t - t0) / 3600.0 for t, _ in pts]
    ys = [v for _, v in pts]
    if max(xs) <= 0:
        return None
    mx, my = _fmean(xs), _fmean(ys)
    den = sum((x - mx) ** 2 for x in xs)
    if den == 0:
        return None
    return sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / den


def ram_growth_trend(samples: Sequence[Sequence[float]],
                     leak_mb_per_hour: float = 100.0) -> Dict[str, Any]:
    """samples: [(epoch, phys_footprint_mb)] for one app."""
    slope = _slope_per_hour(samples)
    if slope is None:
        return {"status": "insufficient_data", "slope_mb_per_hour": None}
    first = float(samples[0][1]); last = float(samples[-1][1])
    growing = slope >= leak_mb_per_hour and last > first * 1.2
    return {"status": "possible_leak" if growing else "stable",
            "slope_mb_per_hour": round(slope, 1),
            "first_mb": first, "last_mb": last,
            "severity": "high" if slope >= 300 else
                        "medium" if growing else "low"}


def culprit_notification(name: str, mb: float, reason: str,
                         severity: str, recommendation: str) -> Dict[str, str]:
    return {"title": "Orbit: {} memory pressure".format(severity),
            "body": "{} using {:.0f}MB. Reason: {}. Recommended: {}"
                    .format(name, mb, reason, recommendation)}


def runaway_cpu(processes: Optional[Dict[str, Any]],
                cpu_threshold: float = 150.0,
                sustained_samples: int = 3) -> List[Dict[str, Any]]:
    """Existing advisory gate; its output alone does not prove duration."""
    out = []
    rows = (processes or {}).get("top_coalitions") or \
        (processes or {}).get("top_apps") or []
    for row in rows:
        cpu = float(row.get("cpu_pct") or 0)
        if cpu >= cpu_threshold and \
                int(row.get("sustained") or sustained_samples) >= sustained_samples:
            out.append({"name": row.get("name"), "cpu_pct": cpu,
                        "category": row.get("category"),
                        "action": "notify_only"})
    return out


def battery_drain_anomaly(samples: Sequence[Sequence[float]],
                          baseline_pct_per_hour: float = 8.0) -> Dict[str, Any]:
    """samples: [(epoch, battery_pct)] while on battery."""
    slope = _slope_per_hour(samples)
    if slope is None:
        return {"status": "insufficient_data", "drain_pct_per_hour": None}
    drain = -slope
    return {"status": "anomaly" if drain > baseline_pct_per_hour * 1.5
            else "normal",
            "drain_pct_per_hour": round(drain, 2),
            "baseline_pct_per_hour": baseline_pct_per_hour}


def storage_growth_prediction(samples: Sequence[Sequence[float]],
                              free_gb_now: float) -> Dict[str, Any]:
    """samples: [(epoch, used_gb)]; predicts days until disk full."""
    slope = _slope_per_hour(samples)
    if slope is None or slope <= 0:
        return {"status": "stable_or_insufficient",
                "growth_gb_per_day": None if slope is None
                else round(slope * 24, 3),
                "days_until_full": None}
    per_day = slope * 24
    return {"status": "growing", "growth_gb_per_day": round(per_day, 3),
            "days_until_full": round(free_gb_now / per_day, 1)
            if per_day > 0 else None}


# ------------------------------------------------------------ network diag
def parse_ping_output(text: str) -> Dict[str, Any]:
    """Parse macOS ping summary; report-only diagnostics."""
    loss = re.search(r"(\d+(?:\.\d+)?)% packet loss", text or "")
    rtt = re.search(r"min/avg/max/(?:stddev|mdev) = "
                    r"([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+)", text or "")
    if not loss and not rtt:
        return {"status": "unavailable"}
    out: Dict[str, Any] = {"status": "observed",
                           "packet_loss_pct": float(loss.group(1))
                           if loss else None}
    if rtt:
        out.update({"rtt_min_ms": float(rtt.group(1)),
                    "rtt_avg_ms": float(rtt.group(2)),
                    "rtt_max_ms": float(rtt.group(3)),
                    "jitter_ms": float(rtt.group(4))})
    loss_pct = out["packet_loss_pct"] or 0
    jitter = out.get("jitter_ms") or 0
    out["bottleneck_hint"] = (
        "packet_loss" if loss_pct >= 5 else
        "jitter_wifi_or_isp" if jitter >= 20 else
        "latency" if (out.get("rtt_avg_ms") or 0) >= 150 else "healthy")
    return out


# ------------------------------------------------------------ self-healing
def validate_config(cfg: Dict[str, Any],
                    known_keys: Optional[Sequence[str]] = None) -> Dict[str, Any]:
    problems = []
    for key, value in (cfg or {}).items():
        if known_keys is not None and key not in known_keys:
            problems.append("unknown_key:{}".format(key))
        if isinstance(value, str) and "\x00" in value:
            problems.append("nul_byte:{}".format(key))
    return {"ok": not problems, "problems": problems}


def db_integrity_check(db_path: str) -> Dict[str, Any]:
    if not os.path.isfile(db_path):
        return {"status": "missing", "ok": False}
    try:
        import sqlite3  # lazy: only needed for this integrity check

        conn = sqlite3.connect("file:{}?mode=ro".format(db_path), uri=True)
        try:
            row = conn.execute("PRAGMA quick_check").fetchone()
        finally:
            conn.close()
        ok = bool(row) and str(row[0]).lower() == "ok"
        return {"status": "ok" if ok else "corrupt", "ok": ok,
                "detail": str(row[0]) if row else None}
    except Exception as exc:  # sqlite3.Error or import failure
        return {"status": "error", "ok": False, "detail": str(exc)}


def load_state_safe(path: str, default: Optional[Dict] = None) -> Dict[str, Any]:
    """Corrupted state falls back to default, never crashes the loop."""
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else dict(default or {})
    except (OSError, ValueError):
        return dict(default or {})


def circuit_breaker(state: Dict[str, Any], key: str, now: float,
                    max_failures: int = 3,
                    cooldown_sec: float = 3600) -> Dict[str, Any]:
    """Repeated failure prevention: open breaker skips the action."""
    entry = dict(state.get(key) or {})
    failures = int(entry.get("failures") or 0)
    last = float(entry.get("last_failure") or 0)
    if failures >= max_failures and now - last < cooldown_sec:
        return {"allowed": False, "reason": "circuit_open",
                "retry_after_sec": int(cooldown_sec - (now - last))}
    return {"allowed": True, "reason": "closed"}


def circuit_record(state: Dict[str, Any], key: str, success: bool,
                   now: float) -> Dict[str, Any]:
    new = dict(state)
    if success:
        new[key] = {"failures": 0, "last_failure": 0}
    else:
        entry = dict(new.get(key) or {})
        new[key] = {"failures": int(entry.get("failures") or 0) + 1,
                    "last_failure": now}
    return new


# ------------------------------------------------------------ security tiers
def security_confidence(signals: Sequence[str]) -> Dict[str, Any]:
    """Confidence tiers: low record, medium notify, high approval,
    verified quarantine. Single weak signal never quarantines."""
    hard = {"miner_pattern", "reverse_shell", "credential_access",
            "tmp_persistence", "unsigned_plus_network"}
    medium = {"new_launch_agent", "new_listening_port", "dns_change",
              "hosts_change", "proxy_change", "new_browser_extension",
              "shell_profile_change", "ssh_keys_change"}
    sig = set(signals or [])
    hard_hits = sig & hard
    med_hits = sig & medium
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


# ------------------------------------------------------------ dup index
def dup_index_lookup(index: Dict[str, Any], path: str, size: int,
                     mtime: float) -> Optional[str]:
    entry = (index or {}).get(path)
    if entry and entry.get("size") == size and \
            abs(float(entry.get("mtime") or 0) - mtime) < 1.0:
        return entry.get("sha256")
    return None


def dup_index_update(index: Dict[str, Any], path: str, size: int,
                     mtime: float, sha256: str,
                     max_entries: int = 20000) -> Dict[str, Any]:
    new = dict(index or {})
    new[path] = {"size": size, "mtime": mtime, "sha256": sha256}
    if len(new) > max_entries:  # bounded: drop oldest-inserted
        for key in list(new.keys())[:len(new) - max_entries]:
            del new[key]
    return new


# ------------------------------------------------------------ dashboard data
def dashboard_section(state: Dict[str, Any]) -> Dict[str, Any]:
    """Real data only; every value labelled observed/estimated/unavailable."""
    def labelled(key, kind="observed"):
        value = (state or {}).get(key)
        return {"value": value,
                "kind": kind if value is not None else "unavailable"}
    return {
        "security_alerts": labelled("security_alerts"),
        "duplicate_results": labelled("duplicate_results"),
        "undo_center": labelled("undo_manifests"),
        "action_explanations": labelled("recent_actions"),
        "storage_growth": labelled("storage_prediction", "estimated"),
        "battery_drain": labelled("battery_drain", "estimated"),
        "network": labelled("network_diag"),
    }


# ------------------------------------------------------------ cycle hook
def intelligence_cycle(now: Optional[float] = None,
                       cfg: Optional[Dict] = None,
                       telemetry: Optional[Dict] = None,
                       processes: Optional[Dict] = None,
                       state_path: str = INTEL_STATE,
                       lifecycle_path: str = LIFECYCLE_FILE,
                       notify_fn: Optional[Callable] = None) -> Dict[str, Any]:
    """Fail-open 5-min hook: observe/predict/notify, never removes or
    quits anything. Runaway-CPU / RAM-leak / battery-drain findings are
    notify-only by design (active work is never interrupted; protected
    apps included) -- the caller routes notify_fn through the deduper.
    Storage prediction + drain status are returned so the caller can
    act autonomously (early Tier-A clean / heavy-scan deferral)."""
    now = now or time.time()
    if emergency_stop_active(cfg):
        return {"actions": ["emergency_stop"], "paused": True}
    state = load_state_safe(state_path)
    actions: List[str] = []
    notified = 0
    drain = {"status": "insufficient_data"}
    tel = telemetry or {}

    def _notify(title, body, event_key=None):
        nonlocal notified
        if not notify_fn:
            return
        try:
            sender = getattr(notify_fn, "__dict__", {}).get("receipt") if event_key is not None else None
            if callable(sender):
                result = sender(title, body, event_key=event_key)
                accepted = isinstance(result, dict) and result.get("status") == "accepted_by_notifier"
            else:
                accepted = notify_fn(title, body) is not False
            if accepted:
                notified += 1
        except Exception:
            pass  # fail-open: notification must never break the cycle

    # RAM growth history per top app (bounded samples)
    history = dict(state.get("ram_history") or {})
    rows = (processes or {}).get("top_coalitions") or \
        (processes or {}).get("top_apps") or []
    for row in rows[:5]:
        name = str(row.get("name") or "unknown")
        mb = float(row.get("phys_footprint_mb") or 0)
        if mb <= 0:
            continue
        samples = list(history.get(name) or [])
        samples.append([now, mb])
        history[name] = samples[-72:]  # ~6h at 5-min cycles
        trend = ram_growth_trend(history[name])
        if trend["status"] == "possible_leak":
            actions.append("ram_leak_suspect:{}".format(name))
            note = culprit_notification(
                name, mb,
                "growing {:.0f}MB/hour".format(
                    trend["slope_mb_per_hour"] or 0),
                trend["severity"],
                "restart {} when convenient".format(name))
            _notify(note["title"], note["body"])
    state["ram_history"] = history

    for item in runaway_cpu(processes):
        name, cpu = item["name"], float(item.get("cpu_pct") or 0)
        actions.append("runaway_cpu:{}".format(name))
        title = "Orbit: runaway CPU"
        # Compatibility key only, never shown: keep the previous per-app
        # cooldown identity when correcting the visible advice wording.
        old_body = ("{} at {:.0f}% CPU sustained. Notify-only: Orbit never "
                    "interrupts active work; check/restart it when convenient.").format(name, cpu)
        key = title + "|" + re.sub(r"(?<![\w.])\d+(?:\.\d+)?\s*(MiB|GiB|MB|GB|%)", r"#\1", old_body, flags=re.I)
        observed = (f"{name} at {cpu:.0f}% CPU in the reported process sample."
                    if math.isfinite(cpu) else f"{name}: CPU reading unavailable.")
        _notify(title, observed + " Notify-only: this advisory does not close any app. "
                "Check it when convenient.", event_key=key)

    # Battery + storage samples from telemetry when present
    batt = tel.get("battery_pct")
    if batt is not None and tel.get("on_battery") is not False:
        # Drain is only meaningful on battery; charging samples would
        # mask it. Unknown source keeps legacy behaviour.
        samples = list(state.get("battery_samples") or [])
        samples.append([now, float(batt)])
        state["battery_samples"] = samples[-288:]
        recent = [s for s in state["battery_samples"]
                  if float(s[0]) >= now - 6 * 3600]
        drain = battery_drain_anomaly(recent)
        if drain["status"] == "anomaly":
            actions.append("battery_drain_anomaly")
            _notify("Orbit: battery drain anomaly",
                    "Draining {:.1f}%/hour (baseline {:.0f}%/hour). "
                    "Heavy scans deferred this cycle; top CPU apps are "
                    "in the dashboard.".format(
                        drain.get("drain_pct_per_hour") or 0,
                        drain.get("baseline_pct_per_hour") or 0))
    disk_free = tel.get("disk_free_gb")
    disk_total = tel.get("disk_total_gb")
    if disk_free is not None and disk_total:
        samples = list(state.get("storage_samples") or [])
        samples.append([now, float(disk_total) - float(disk_free)])
        state["storage_samples"] = samples[-2016:]  # ~7 days
        state["storage_prediction"] = storage_growth_prediction(
            state["storage_samples"], float(disk_free))

    append_lifecycle(lifecycle_record(
        "intelligence_cycle",
        {"observe": {"apps": len(rows)},
         "analyze": {"actions": actions},
         "predict": state.get("storage_prediction"),
         "act": "notify_only" if notified else "report_only",
         "verify": "ok"}, now=now),
        path=lifecycle_path)
    try:
        os.makedirs(os.path.dirname(state_path) or ".", exist_ok=True)
        tmp = state_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(state, fh)
        os.replace(tmp, state_path)
    except OSError:
        pass
    return {"actions": actions, "paused": False, "notified": notified,
            "battery_drain": drain,
            "storage_prediction": state.get("storage_prediction")}


# ------------------------------------------------- adaptive intelligence
# Pure functions, injectable data only: callers pass real signals/samples
# collected elsewhere. Nothing here reads the OS, invents a metric, or
# acts. Every result is labelled observed / estimated / unavailable and
# carries a confidence derived from how much real data backed it.

WORKLOADS = ("dev", "media", "idle", "heavy", "mixed", "unknown")
_DEV_CATEGORIES = {"ide", "vm_container", "database", "cli_agent", "dev"}
_MEDIA_CATEGORIES = {"media"}


def _clean_samples(samples):
    """[(epoch, value), ...] -> sorted [(float, float)] dropping junk."""
    pts = []
    for item in samples or []:
        try:
            t, v = float(item[0]), float(item[1])
        except (TypeError, ValueError, IndexError, KeyError):
            continue
        if v != v or t != t:  # NaN guard
            continue
        pts.append((t, v))
    pts.sort(key=lambda p: p[0])
    return pts


def _confidence_for(count: int, span_hours: float) -> str:
    if count >= 48 and span_hours >= 4:
        return "high"
    if count >= 12 and span_hours >= 1:
        return "medium"
    if count >= 3:
        return "low"
    return "none"


def percentile(values: Sequence[float], q: float) -> Optional[float]:
    """Linear-interpolation percentile, q in [0, 100]. None if empty."""
    vals = sorted(float(v) for v in (values or [])
                  if v is not None and float(v) == float(v))
    if not vals:
        return None
    if len(vals) == 1:
        return vals[0]
    q = max(0.0, min(100.0, float(q)))
    rank = (q / 100.0) * (len(vals) - 1)
    lo = int(rank)
    hi = min(lo + 1, len(vals) - 1)
    frac = rank - lo
    return vals[lo] + (vals[hi] - vals[lo]) * frac


def learned_baseline(samples, window_sec: Optional[float] = None,
                     now: Optional[float] = None) -> Dict[str, Any]:
    """Rolling median/percentile baseline from history samples.

    samples: [(epoch, value), ...]. With window_sec, only samples in
    [now-window_sec, now] count (now defaults to the last sample time),
    so the baseline learns from recent behaviour, not all-time history.
    """
    pts = _clean_samples(samples)
    if window_sec is not None and pts:
        end = float(now) if now is not None else pts[-1][0]
        pts = [p for p in pts if end - float(window_sec) <= p[0] <= end]
    if not pts:
        return {"kind": "unavailable", "count": 0, "confidence": "none",
                "median": None, "p10": None, "p90": None, "p95": None,
                "min": None, "max": None, "mean": None, "mad": None,
                "span_hours": 0.0,
                "reason": "no history samples supplied"}
    vals = [v for _, v in pts]
    med = percentile(vals, 50)
    mad = percentile([abs(v - med) for v in vals], 50)
    span_h = (pts[-1][0] - pts[0][0]) / 3600.0 if len(pts) > 1 else 0.0
    return {"kind": "observed", "count": len(vals),
            "confidence": _confidence_for(len(vals), span_h),
            "median": med, "p10": percentile(vals, 10),
            "p90": percentile(vals, 90), "p95": percentile(vals, 95),
            "min": min(vals), "max": max(vals),
            "mean": _fmean(vals), "mad": mad,
            "span_hours": round(span_h, 3),
            "window_sec": window_sec}


def baseline_deviation(value: Optional[float],
                       baseline: Dict[str, Any]) -> Dict[str, Any]:
    """How far a current value sits from its learned baseline.

    Uses a robust z-score (median/MAD) so one spike in history does not
    widen the band. status: normal | elevated | high | unavailable.
    """
    if value is None or not baseline or baseline.get("kind") != "observed":
        return {"status": "unavailable", "kind": "unavailable",
                "value": value, "robust_z": None, "ratio_to_median": None}
    med = float(baseline["median"])
    mad = float(baseline.get("mad") or 0.0)
    # 1.4826*MAD ~= stddev for normal data; floor avoids div-by-zero on
    # flat baselines (then any real move is genuinely notable).
    scale = max(1.4826 * mad, abs(med) * 0.01, 1e-9)
    z = (float(value) - med) / scale
    status = "high" if z >= 3.5 else "elevated" if z >= 2.0 else "normal"
    return {"status": status, "kind": "estimated", "value": float(value),
            "robust_z": round(z, 2),
            "ratio_to_median": round(float(value) / med, 3)
            if med not in (0, 0.0) else None,
            "baseline_median": med,
            "baseline_count": baseline.get("count")}


def adaptive_threshold(baseline: Dict[str, Any], factor: float = 1.5,
                       floor: Optional[float] = None,
                       ceiling: Optional[float] = None,
                       percentile_key: str = "p90") -> Dict[str, Any]:
    """Baseline-relative alert threshold with hard safety bounds.

    threshold = baseline[percentile_key] * factor, then clamped into
    [floor, ceiling] whenever those are given: learning can tune the
    threshold but can never push it past a safety bound. With no
    baseline, the floor (if any) is used and labelled as such; with
    neither, the threshold is honestly unavailable.
    """
    if floor is not None and ceiling is not None and floor > ceiling:
        raise ValueError("floor must be <= ceiling")
    base_val = (baseline or {}).get(percentile_key) \
        if (baseline or {}).get("kind") == "observed" else None
    if base_val is None:
        if floor is None:
            return {"kind": "unavailable", "threshold": None,
                    "basis": "no_baseline_no_floor",
                    "reason": "no learned baseline and no safety floor"}
        return {"kind": "estimated", "threshold": float(floor),
                "basis": "safety_floor_only", "clamped": False,
                "floor": floor, "ceiling": ceiling}
    raw = float(base_val) * float(factor)
    thr = raw
    if floor is not None:
        thr = max(thr, float(floor))
    if ceiling is not None:
        thr = min(thr, float(ceiling))
    return {"kind": "estimated", "threshold": thr, "basis": "baseline",
            "percentile_key": percentile_key, "factor": float(factor),
            "baseline_value": float(base_val),
            "baseline_count": baseline.get("count"),
            "clamped": thr != raw, "floor": floor, "ceiling": ceiling}


def classify_workload(signals: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Classify current workload: dev | media | idle | heavy | mixed.

    signals (all optional, real values passed in by the caller):
      processes / top_coalitions / top_apps: rows with category,
        cpu_pct, phys_footprint_mb (categories from resources.py:
        ide/vm_container/database/cli_agent = dev, media = media)
      cpu_busy_pct, load_1m, ncpu, idle_seconds (user idle),
      vm_pressure (1 normal .. 4 critical, macOS levels)
    No signals at all -> unknown/unavailable, never a guess.
    """
    sig = signals or {}
    rows = sig.get("processes") or sig.get("top_coalitions") or \
        sig.get("top_apps") or []
    if isinstance(rows, dict):
        rows = rows.get("top_coalitions") or rows.get("top_apps") or []
    cpu_busy = sig.get("cpu_busy_pct")
    load = sig.get("load_1m")
    ncpu = sig.get("ncpu")
    idle_sec = sig.get("idle_seconds")
    pressure = sig.get("vm_pressure")
    if not rows and cpu_busy is None and load is None \
            and idle_sec is None and pressure is None:
        return {"workload": "unknown", "kind": "unavailable",
                "confidence": "none", "scores": {}, "evidence": [],
                "reason": "no workload signals supplied"}

    dev_cpu = media_cpu = other_cpu = 0.0
    dev_mb = media_mb = 0.0
    for row in rows:
        if not isinstance(row, dict):
            continue
        cat = str(row.get("category") or "other").lower()
        cpu = float(row.get("cpu_pct") or 0)
        mb = float(row.get("phys_footprint_mb") or 0)
        if cat in _DEV_CATEGORIES:
            dev_cpu += cpu; dev_mb += mb
        elif cat in _MEDIA_CATEGORIES:
            media_cpu += cpu; media_mb += mb
        elif cat != "system":
            other_cpu += cpu
    evidence: List[str] = []
    scores = {"dev": 0.0, "media": 0.0, "idle": 0.0, "heavy": 0.0}
    if dev_cpu >= 20 or dev_mb >= 1500:
        scores["dev"] += 2.0
        evidence.append("dev apps {:.0f}% CPU / {:.0f}MB footprint"
                        .format(dev_cpu, dev_mb))
    elif dev_cpu > 0 or dev_mb > 0:
        scores["dev"] += 0.5
    if media_cpu >= 20 or media_mb >= 800:
        scores["media"] += 2.0
        evidence.append("media apps {:.0f}% CPU / {:.0f}MB footprint"
                        .format(media_cpu, media_mb))
    elif media_cpu > 0:
        scores["media"] += 0.5

    load_ratio = None
    if load is not None and ncpu:
        load_ratio = float(load) / max(1.0, float(ncpu))
    heavy = False
    if cpu_busy is not None and float(cpu_busy) >= 70:
        heavy = True
        evidence.append("CPU busy {:.0f}%".format(float(cpu_busy)))
    if load_ratio is not None and load_ratio >= 0.9:
        heavy = True
        evidence.append("load/core {:.2f}".format(load_ratio))
    if pressure is not None and int(pressure) >= 4:
        heavy = True
        evidence.append("memory pressure critical (level {})"
                        .format(int(pressure)))
    if heavy:
        scores["heavy"] += 3.0

    user_idle = idle_sec is not None and float(idle_sec) >= 300
    cpu_quiet = (cpu_busy is not None and float(cpu_busy) < 8) or \
        (cpu_busy is None and dev_cpu + media_cpu + other_cpu < 10)
    if user_idle and cpu_quiet and not heavy:
        scores["idle"] += 3.0
        evidence.append("user idle {:.0f}s, CPU quiet"
                        .format(float(idle_sec)))
    elif cpu_quiet and not rows:
        scores["idle"] += 1.0
        evidence.append("CPU quiet, no active app rows")

    present = sum(1 for v in (cpu_busy, load, idle_sec, pressure)
                  if v is not None) + (1 if rows else 0)
    confidence = "high" if present >= 4 else \
        "medium" if present >= 2 else "low"
    ranked = sorted(scores.items(), key=lambda kv: -kv[1])
    top, top_score = ranked[0]
    second_score = ranked[1][1]
    if top_score <= 0:
        workload = "idle" if cpu_quiet else "mixed"
        if workload == "mixed":
            evidence.append("activity present but no dominant category")
    elif top in ("dev", "media") and second_score >= top_score:
        workload = "mixed"
    elif top == "heavy" and (scores["dev"] >= 2 or scores["media"] >= 2):
        # Heavy load caused by a recognisable category: name both.
        workload = "heavy"
        evidence.append("heavy load with {} activity".format(
            "dev" if scores["dev"] >= scores["media"] else "media"))
    else:
        workload = top
    return {"workload": workload, "kind": "observed",
            "confidence": confidence,
            "scores": {k: round(v, 2) for k, v in scores.items()},
            "evidence": evidence,
            "signals_used": present,
            "dev_cpu_pct": round(dev_cpu, 1),
            "media_cpu_pct": round(media_cpu, 1)}


def _fit_line(pts):
    """Least squares (slope_per_hour, intercept_at_t0, r_squared)."""
    t0 = pts[0][0]
    xs = [(t - t0) / 3600.0 for t, _ in pts]
    ys = [v for _, v in pts]
    mx, my = _fmean(xs), _fmean(ys)
    den = sum((x - mx) ** 2 for x in xs)
    if den == 0:
        return None
    slope = sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / den
    intercept = my - slope * mx
    ss_tot = sum((y - my) ** 2 for y in ys)
    ss_res = sum((y - (intercept + slope * x)) ** 2
                 for x, y in zip(xs, ys))
    r2 = 1.0 - ss_res / ss_tot if ss_tot > 0 else 1.0
    return slope, intercept, max(0.0, min(1.0, r2)), t0


def predict_trend(samples, unit: str = "", horizon_hours: float = 24.0,
                  target: Optional[float] = None) -> Dict[str, Any]:
    """Slope-based projection from real history samples.

    current is the last observed value; slope/projection/ETA are
    estimated. Fewer than 3 samples or <10min span -> unavailable
    (a slope from two points minutes apart is noise, not a forecast).
    Confidence combines sample count, span and fit quality (R^2).
    """
    pts = _clean_samples(samples)
    if len(pts) < 3:
        return {"kind": "unavailable", "unit": unit,
                "sample_count": len(pts), "confidence": "none",
                "current": pts[-1][1] if pts else None,
                "slope_per_hour": None, "projected": None,
                "eta_hours_to_target": None,
                "reason": "need >= 3 history samples"}
    span_h = (pts[-1][0] - pts[0][0]) / 3600.0
    if span_h < (10.0 / 60.0):
        return {"kind": "unavailable", "unit": unit,
                "sample_count": len(pts), "confidence": "none",
                "current": pts[-1][1], "slope_per_hour": None,
                "projected": None, "eta_hours_to_target": None,
                "reason": "history span under 10 minutes"}
    fit = _fit_line(pts)
    if fit is None:
        return {"kind": "unavailable", "unit": unit,
                "sample_count": len(pts), "confidence": "none",
                "current": pts[-1][1], "slope_per_hour": None,
                "projected": None, "eta_hours_to_target": None,
                "reason": "degenerate sample times"}
    slope, _intercept, r2, _t0 = fit
    current = pts[-1][1]
    projected = current + slope * float(horizon_hours)
    eta = None
    if target is not None and slope != 0:
        delta = float(target) - current
        if (delta > 0) == (slope > 0):
            eta = round(delta / slope, 2)
    conf = _confidence_for(len(pts), span_h)
    if conf == "high" and r2 < 0.5:
        conf = "medium"
    if conf == "medium" and r2 < 0.25:
        conf = "low"
    return {"kind": "estimated", "unit": unit,
            "sample_count": len(pts), "span_hours": round(span_h, 2),
            "confidence": conf, "r_squared": round(r2, 3),
            "current": current, "current_kind": "observed",
            "slope_per_hour": round(slope, 4),
            "horizon_hours": float(horizon_hours),
            "projected": round(projected, 3),
            "target": target, "eta_hours_to_target": eta}


def predict_ram(samples_used_mb, capacity_mb: Optional[float] = None,
                horizon_hours: float = 24.0) -> Dict[str, Any]:
    """RAM used (MB) trend; ETA to 95% of capacity when capacity known."""
    target = float(capacity_mb) * 0.95 if capacity_mb else None
    out = predict_trend(samples_used_mb, unit="MB",
                        horizon_hours=horizon_hours, target=target)
    out["metric"] = "ram_used"
    out["capacity_mb"] = capacity_mb
    if out["kind"] == "estimated":
        out["pressure_risk"] = bool(
            target is not None and out["eta_hours_to_target"] is not None
            and out["eta_hours_to_target"] <= horizon_hours)
    return out


def predict_storage(samples_used_gb, free_gb_now: Optional[float] = None,
                    total_gb: Optional[float] = None,
                    horizon_hours: float = 24.0 * 30) -> Dict[str, Any]:
    """Disk used (GB) trend; days-until-full from observed free space."""
    target = float(total_gb) if total_gb else None
    out = predict_trend(samples_used_gb, unit="GB",
                        horizon_hours=horizon_hours, target=target)
    out["metric"] = "storage_used"
    slope = out.get("slope_per_hour")
    out["growth_gb_per_day"] = round(slope * 24, 3) \
        if slope is not None else None
    days = None
    if slope and slope > 0 and free_gb_now is not None:
        days = round(float(free_gb_now) / (slope * 24), 1)
    elif out.get("eta_hours_to_target") is not None:
        days = round(out["eta_hours_to_target"] / 24.0, 1)
    out["days_until_full"] = days
    out["free_gb_now"] = free_gb_now
    return out


def predict_battery(samples_pct, on_battery: Optional[bool] = None,
                    horizon_hours: float = 8.0) -> Dict[str, Any]:
    """Battery % trend. On AC power a drain forecast is meaningless,
    so it is labelled unavailable rather than extrapolated."""
    if on_battery is False:
        pts = _clean_samples(samples_pct)
        return {"kind": "unavailable", "metric": "battery_pct",
                "unit": "%", "sample_count": len(pts),
                "confidence": "none",
                "current": pts[-1][1] if pts else None,
                "drain_pct_per_hour": None, "eta_hours_to_20pct": None,
                "eta_hours_to_empty": None,
                "reason": "on AC power; drain forecast not applicable"}
    out = predict_trend(samples_pct, unit="%",
                        horizon_hours=horizon_hours, target=20.0)
    out["metric"] = "battery_pct"
    slope = out.get("slope_per_hour")
    out["drain_pct_per_hour"] = round(-slope, 3) \
        if slope is not None else None
    out["eta_hours_to_20pct"] = out.pop("eta_hours_to_target", None)
    eta_empty = None
    if slope and slope < 0 and out.get("current") is not None:
        eta_empty = round(float(out["current"]) / -slope, 2)
    out["eta_hours_to_empty"] = eta_empty
    if on_battery is None and out["kind"] == "estimated":
        out["note"] = "power source not supplied; assumes discharging"
    return out


def adaptive_snapshot(signals: Optional[Dict[str, Any]] = None,
                      history: Optional[Dict[str, Any]] = None,
                      current: Optional[Dict[str, Any]] = None,
                      window_sec: Optional[float] = 7 * 86400,
                      now: Optional[float] = None) -> Dict[str, Any]:
    """One-call adaptive bundle for UI/report consumers.

    history: {metric: [(epoch, value), ...]} for any of ram_free_pct,
    cpu_busy_pct, disk_used_gb, battery_pct. current: latest observed
    values by the same keys (+ ram_used_mb, ram_capacity_mb,
    disk_free_gb, disk_total_gb, on_battery). Missing inputs stay
    unavailable; nothing is synthesised.
    """
    hist = history or {}
    cur = current or {}
    baselines, deviations, thresholds = {}, {}, {}
    # Safety bounds: learning tunes inside these, never past them.
    bounds = {"ram_free_pct": (5.0, 60.0), "cpu_busy_pct": (50.0, 98.0),
              "battery_pct": (5.0, 50.0)}
    for metric in ("ram_free_pct", "cpu_busy_pct", "disk_used_gb",
                   "battery_pct"):
        if metric not in hist:
            continue
        base = learned_baseline(hist.get(metric),
                                window_sec=window_sec, now=now)
        baselines[metric] = base
        if cur.get(metric) is not None:
            deviations[metric] = baseline_deviation(cur[metric], base)
        floor, ceiling = bounds.get(metric, (None, None))
        thresholds[metric] = adaptive_threshold(
            base, factor=1.5, floor=floor, ceiling=ceiling)
    predictions = {}
    if "ram_used_mb" in hist:
        predictions["ram"] = predict_ram(
            hist.get("ram_used_mb"),
            capacity_mb=cur.get("ram_capacity_mb"))
    if "disk_used_gb" in hist:
        predictions["storage"] = predict_storage(
            hist.get("disk_used_gb"),
            free_gb_now=cur.get("disk_free_gb"),
            total_gb=cur.get("disk_total_gb"))
    if "battery_pct" in hist:
        predictions["battery"] = predict_battery(
            hist.get("battery_pct"), on_battery=cur.get("on_battery"))
    return {"workload": classify_workload(signals),
            "baselines": baselines, "deviations": deviations,
            "thresholds": thresholds, "predictions": predictions,
            "unavailable": {
                "gpu_utilisation": "GPU is outside this adaptive snapshot",
                "per_app_bandwidth": "needs NetworkExtension "
                                     "entitlement; not estimated"}}
