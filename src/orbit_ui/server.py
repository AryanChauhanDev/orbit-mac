#!/usr/bin/env python3
"""ORBIT Local-Only Zero-Daemon Web UI Server (127.0.0.1, Python 3.14 stdlib only)."""

import concurrent.futures
import gzip
import json
import os
import re
import secrets
import socket
import sqlite3
import stat
import subprocess
import threading
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional, Tuple

HOME = os.path.expanduser("~")
OPT_DIR = os.path.join(HOME, ".local", "share", "sys-optimizer")
DB_PATH = os.path.join(OPT_DIR, "history.db")
BACKUPS_DIR = os.path.join(OPT_DIR, "backups")
SYSOPT_BIN = os.path.join(HOME, ".local", "bin", "sysopt")
EMERGENCY_FILE = os.path.join(HOME, ".config", "sys-optimizer.emergency-disable")
UI_DIR = os.path.join(HOME, ".local", "share", "orbit-ui")
INDEX_HTML_PATH = os.path.join(UI_DIR, "index.html")
REBOOT_BASELINE_PATH = os.path.join(UI_DIR, "reboot_baseline.json")

PROTECTED_PATHS = (
    ("Colima VM", os.path.join(HOME, ".colima")),
    ("PostgreSQL Data", os.path.join(HOME, ".local", "pgdata")),
    ("Postgres.app", os.path.join(HOME, "Applications", "Postgres.app")),
    ("Playwright Cache", os.path.join(HOME, "Library", "Caches", "ms-playwright")),
    ("Safari Data", os.path.join(HOME, "Library", "Safari")),
)


def open_ro_db(db_path: str = DB_PATH) -> sqlite3.Connection:
    """Open history.db in strict read-only URI mode with PRAGMA query_only = ON."""
    uri = f"file:{urllib.request.pathname2url(os.path.abspath(db_path))}?mode=ro&immutable=0"
    conn = sqlite3.connect(uri, uri=True, timeout=3.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA query_only = ON")
    conn.execute("PRAGMA temp_store = MEMORY")
    conn.execute("PRAGMA cache_size = -8000")
    return conn


def _run_cmd(cmd: List[str], timeout: float = 15.0) -> Tuple[int, str, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except Exception as exc:
        return 1, "", str(exc)


def _run_sysopt_json(flag: str, timeout: float = 15.0) -> Dict[str, Any]:
    rc, out, err = _run_cmd([SYSOPT_BIN, flag, "--json"], timeout=timeout)
    if rc == 0 and out.strip():
        try:
            return json.loads(out)
        except ValueError:
            return {"_error": "invalid_json", "_raw": out[:300]}
    return {"_error": err.strip() or f"rc={rc}"}


def get_launchagent_info() -> Dict[str, Any]:
    uid = os.getuid()
    rc, out, _ = _run_cmd(["launchctl", "print", f"gui/{uid}/com.user.sys-optimizer"], timeout=5.0)
    runs = None
    last_exit = None
    state = "unknown"
    interval = None
    if rc == 0 and out:
        # launchd labels are shared across installations in this user's session.
        # A preview must never combine the daily agent's runs with preview data.
        program = re.search(r"^\s*program = (.+)$", out, re.MULTILINE)
        expected = os.path.join(HOME, ".local", "bin", "sys-auto-optimize")
        if (not program or not os.path.isabs(program[1]) or
                os.path.realpath(program[1]) != os.path.realpath(expected)):
            return {"loaded": False, "state": "unverified_installation",
                    "runs": None, "last_exit_code": None, "interval_sec": None}
        m = re.search(r"runs\s*=\s*(\d+)", out)
        if m:
            runs = int(m.group(1))
        m = re.search(r"last exit code\s*=\s*(-?\d+)", out)
        if m:
            last_exit = int(m.group(1))
        m = re.search(r"^\s*state\s*=\s*(.+)$", out, re.MULTILINE)
        if m:
            state = m.group(1).strip()
        m = re.search(r"run interval\s*=\s*(\d+)", out)
        if m:
            interval = int(m.group(1))
    return {
        "loaded": rc == 0 and bool(out),
        "state": state,
        "runs": runs,
        "last_exit_code": last_exit,
        "interval_sec": interval,
    }


def query_db_summary(db_path: str = DB_PATH) -> Dict[str, Any]:
    conn = open_ro_db(db_path)
    try:
        _sv = conn.execute("SELECT value FROM schema_meta WHERE key='schema_version'").fetchone()
        schema_ver = _sv[0] if _sv else None
        counts = {}
        for tbl in ("telemetry_samples", "network_samples", "governor_transitions", "cleanup_events", "effectiveness_log", "benchmark_runs"):
            counts[tbl] = int(conn.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0])

        latest_tel = conn.execute("SELECT epoch, ts_iso FROM telemetry_samples ORDER BY epoch DESC LIMIT 1").fetchone()
        min_tel = conn.execute("SELECT MIN(epoch) FROM telemetry_samples").fetchone()[0]
        max_tel = conn.execute("SELECT MAX(epoch) FROM telemetry_samples").fetchone()[0]
        elapsed_hrs = round(max(0, int(max_tel) - int(min_tel)) / 3600.0, 2) if (min_tel and max_tel) else 0.0

        # Real cleanup stats (only actual unlink/cleanup rules, not snapshot/accept_baseline)
        # Totals over ALL recorded housekeeping events (not just the
        # latest page) so the UI never under-reports reclaimed bytes.
        # Heavy cleanup log actions are the actual counted operations, not
        # preview/staging rows that happen to carry the same rule label.
        heavy_action = re.compile(r"(?:tmp_[0-9]+_items|logs_[0-9]+_items|caches_[0-9]+_items|pglog_rotated|pm_prune_[0-9]+)")
        conn.create_function("orbit_applied_heavy", 1, lambda action: int(isinstance(action, str)
            and 0 < len(action) <= 256 and all(heavy_action.fullmatch(t) for t in action.split(","))))
        _agg = conn.execute(
            "SELECT COALESCE(SUM(bytes_reclaimed),0), "
            "SUM(CASE WHEN bytes_reclaimed > 0 THEN 1 ELSE 0 END) "
            "FROM cleanup_events WHERE rule_id IN "
            "('orbit_housekeeping','orbit_micro_housekeeping',"
            "'orbit_deep_housekeeping','heavy_cleanup') "
            "AND status IN ('applied','partial','ok') AND bytes_reclaimed > 0 "
            "AND ((rule_id != 'heavy_cleanup' AND action IN ('unlink_allowlisted','delete')) "
            "OR (rule_id = 'heavy_cleanup' AND status = 'applied' AND orbit_applied_heavy(action)))"
        ).fetchone()
        real_bytes = int(_agg[0] or 0)
        real_deletions = int(_agg[1] or 0)

        # Latest benchmark
        bench_rows = [dict(r) for r in conn.execute(
            "SELECT id, epoch, suite, profile, status, duration_ms, network_down_mbps, network_up_mbps, network_rpm "
            "FROM benchmark_runs ORDER BY id DESC LIMIT 15"
        ).fetchall()]

        # Circuit breaker
        cb_row = conn.execute("SELECT payload_json FROM kv_cache WHERE key='orbit_m6_circuit_breaker'").fetchone()
        cb_open = None  # unknown until a parseable record proves otherwise
        now = int(time.time())
        if cb_row and cb_row[0]:
            try:
                cb_data = json.loads(cb_row[0])
                cb_open = False
                for v in (cb_data.values() if isinstance(cb_data, dict) else []):
                    if isinstance(v, dict) and now < int(v.get("open_until") or 0):
                        cb_open = True
            except (ValueError, TypeError):
                cb_open = None

        # Latest network_samples row for resilient fallback
        latest_net_row = conn.execute(
            "SELECT epoch, iface, dns_latency_ms, gateway_rtt_ms, link_speed_mbps, vpn_active FROM network_samples ORDER BY id DESC LIMIT 1"
        ).fetchone()
        latest_net = dict(latest_net_row) if latest_net_row else None
        # A valid latency probe can outlive missing interface counters.
        # This bounded cache has no peer addresses and never fills byte rates.
        partial_row = conn.execute(
            "SELECT updated_ts, ttl_sec, payload_json FROM kv_cache WHERE key=?",
            ("orbit_network_partial_observation_v1",),
        ).fetchone()
        if (partial_row and 0 <= now - partial_row["updated_ts"] <= partial_row["ttl_sec"]
                and (not latest_net or partial_row["updated_ts"] > latest_net["epoch"])):
            try:
                partial = json.loads(partial_row["payload_json"])
                if (isinstance(partial, dict) and partial.get("sample_kind") == "partial_probe"
                        and partial.get("epoch") == partial_row["updated_ts"]):
                    latest_net = partial
            except (ValueError, TypeError):
                pass

        # Daily latency baseline & daily 8-point self-test from kv_cache
        daily_lat = None
        daily_st = None
        for kv_k in ("orbit_daily_latency_last_run", "orbit_daily_selftest_last_run"):
            kv_r = conn.execute("SELECT payload_json FROM kv_cache WHERE key = ?", (kv_k,)).fetchone()
            if kv_r and kv_r[0]:
                try:
                    parsed_kv = json.loads(kv_r[0])
                    if kv_k == "orbit_daily_latency_last_run":
                        daily_lat = parsed_kv
                    else:
                        daily_st = parsed_kv
                except ValueError:
                    pass

        return {
            "schema_version": str(schema_ver) if schema_ver is not None else None,
            "counts": counts,
            "last_telemetry_epoch": int(latest_tel["epoch"]) if latest_tel else None,
            "last_telemetry_iso": latest_tel["ts_iso"] if latest_tel else None,
            "burnin_elapsed_hours": elapsed_hrs,
            "cleanup_real_bytes_reclaimed": real_bytes,
            "cleanup_real_deletion_events": real_deletions,
            "latest_benchmark": bench_rows[0] if bench_rows else None,
            "latest_network_sample": latest_net,
            "circuit_breaker": ("OPEN" if cb_open else "CLOSED") if cb_open is not None else "unavailable",
            "daily_latency_last_run": daily_lat,
            "daily_selftest_last_run": daily_st,
        }
    finally:
        conn.close()


def query_history_data(db_path: str = DB_PATH, range_key: str = "24h") -> Dict[str, Any]:
    now = int(time.time())
    cutoffs = {"1h": now - 3600, "6h": now - 21600, "24h": now - 86400, "all": 0}
    since = cutoffs.get(range_key, cutoffs["24h"])

    conn = open_ro_db(db_path)
    try:
        tel = [dict(r) for r in conn.execute(
            "SELECT epoch, ts_iso, free_pct, vm_pressure, cpu_user_pct, cpu_sys_pct, load_1m, "
            "disk_avail_bytes, disk_cap_pct, battery_pct, on_battery, battery_power_mw, health_score "
            "FROM telemetry_samples WHERE epoch >= ? ORDER BY epoch DESC LIMIT 500",
            (since,),
        ).fetchall()]

        net = [dict(r) for r in conn.execute(
            "SELECT epoch, iface, rx_bytes, tx_bytes, dns_latency_ms, gateway_rtt_ms, link_speed_mbps, vpn_active, quality_source "
            "FROM network_samples WHERE epoch >= ? ORDER BY epoch DESC LIMIT 500",
            (since,),
        ).fetchall()]

        gov = [dict(r) for r in conn.execute(
            "SELECT id, epoch, from_mode, to_mode, reason, trigger_metric, trigger_value, power_source "
            "FROM governor_transitions ORDER BY id DESC LIMIT 30"
        ).fetchall()]

        clean = [dict(r) for r in conn.execute(
            "SELECT id, epoch, ts_iso, source, rule_id, action, target, bytes_reclaimed, status "
            "FROM cleanup_events ORDER BY id DESC LIMIT 30"
        ).fetchall()]

        bench = [dict(r) for r in conn.execute(
            "SELECT id, epoch, suite, profile, status, duration_ms, network_down_mbps, network_up_mbps, network_rpm "
            "FROM benchmark_runs ORDER BY id DESC LIMIT 20"
        ).fetchall()]

        eff = [dict(r) for r in conn.execute(
            "SELECT id, epoch, rule_id, action, delta_summary, bytes_reclaimed "
            "FROM effectiveness_log ORDER BY id DESC LIMIT 20"
        ).fetchall()]

        tel.reverse()  # latest 500, back to chronological for charts
        net.reverse()
        hist_payload: Dict[str, Any] = {
            "range": range_key,
            "telemetry": tel,
            "network": net,
            "events": {
                "governor": gov,
                "cleanup": clean,
                "benchmarks": bench,
                "effectiveness": eff,
            },
        }
    finally:
        conn.close()
    # Graph-ready labelled series (RAM/CPU/SSD/network) from the same
    # real rows; unavailable per-series when a metric has no samples.
    builder = _load_adaptive_builder()
    if builder is not None:
        try:
            from sys_optimizer.dashboard import build_history_graphs

            hist_payload["graphs"] = build_history_graphs(hist_payload)
        except Exception:
            hist_payload["graphs"] = {"kind": "unavailable"}
    else:
        hist_payload["graphs"] = {"kind": "unavailable",
                                  "reason": "sys_optimizer not importable"}
    return hist_payload


def collect_live_snapshot(db_path: str = DB_PATH, emergency_file: str = EMERGENCY_FILE) -> Dict[str, Any]:
    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as ex:
        f_status = ex.submit(_run_sysopt_json, "--status", 15.0)
        f_gov = ex.submit(_run_sysopt_json, "--governor", 15.0)
        f_net = ex.submit(_run_sysopt_json, "--network-diagnose", 15.0)
        f_app = ex.submit(_run_sysopt_json, "--app-policies", 15.0)
        f_la = ex.submit(get_launchagent_info)
        status_d = f_status.result()
        gov_d = f_gov.result()
        net_d = f_net.result()
        app_d = f_app.result()
        la_d = f_la.result()

    try:
        db_sum = query_db_summary(db_path)
    except sqlite3.Error:
        # Live observations remain usable while the history writer starts.
        # Omit all history-derived counters instead of substituting zero.
        db_sum = {"availability": "unavailable"}
    now = int(time.time())
    last_ep = db_sum.get("last_telemetry_epoch")
    next_tick_sec = None
    if last_ep and la_d.get("loaded") and la_d.get("interval_sec"):
        rem = (int(last_ep) + int(la_d.get("interval_sec") or 300)) - now
        next_tick_sec = max(0, rem)

    backups: List[str] = []
    if os.path.isdir(BACKUPS_DIR):
        backups = sorted(
            [d for d in os.listdir(BACKUPS_DIR) if os.path.isdir(os.path.join(BACKUPS_DIR, d))],
            reverse=True,
        )[:12]

    reboot_base = None
    if os.path.isfile(REBOOT_BASELINE_PATH):
        try:
            with open(REBOOT_BASELINE_PATH, "r", encoding="utf-8") as f:
                reboot_base = json.load(f)
        except Exception:
            reboot_base = None

    gov_obj = gov_d.get("governor_m3") or status_d.get("governor_m3") or {}
    if not gov_obj.get("self_resource_budget"):
        import resource as _res
        import sys as _sys
        _raw = float(_res.getrusage(_res.RUSAGE_SELF).ru_maxrss)
        # ru_maxrss: bytes on macOS, KiB on Linux.
        self_mb = round(_raw / (1024.0 * 1024.0) if _sys.platform == "darwin" else _raw / 1024.0, 2)
        gov_obj = {**gov_obj, "self_resource_budget": {
            "ok": self_mb <= 128.0, "self_rss_mb": self_mb, "budget_mb": 128.0,
            "source": "ui_server_process_peak_rss",
            "budget_source": "built-in default ORBIT_SELF_RSS_BUDGET_MB"}}

    net_obj = dict(net_d.get("network_diagnose") or {})
    ln = db_sum.get("latest_network_sample")
    if ln:
        # Fill ONLY missing fields from the last stored sample and mark
        # them stale so the UI never presents old values as live.
        filled = []
        if not net_obj.get("primary_interface") and ln.get("iface"):
            net_obj["primary_interface"] = ln["iface"]; filled.append("primary_interface")
        if (net_obj.get("dns_probe") or {}).get("latency_ms") is None and ln.get("dns_latency_ms") is not None:
            net_obj["dns_probe"] = {"status": "from_db_stale", "latency_ms": ln["dns_latency_ms"],
                                    "sample_epoch": ln.get("epoch")}; filled.append("dns_probe")
        if (net_obj.get("gateway_probe") or {}).get("rtt_ms") is None and ln.get("gateway_rtt_ms") is not None:
            net_obj["gateway_probe"] = {"status": "from_db_stale", "rtt_ms": ln["gateway_rtt_ms"],
                                        "sample_epoch": ln.get("epoch")}; filled.append("gateway_probe")
        if (net_obj.get("vpn") or {}).get("vpn_active") is None and ln.get("vpn_active") is not None:
            net_obj["vpn"] = {"vpn_active": ln["vpn_active"], "status": "from_db_stale",
                              "sample_epoch": ln.get("epoch")}; filled.append("vpn")
        if filled:
            net_obj["stale_fields"] = filled
            net_obj["stale_sample_epoch"] = ln.get("epoch")

    try:
        hist_24h = query_history_data(db_path=db_path, range_key="24h")
    except Exception:
        hist_24h = {}
    snap_like = dict(status_d) if isinstance(status_d, dict) else {}
    snap_like.setdefault("governor", gov_obj)
    snap_like.setdefault("network", net_obj)
    emergency_paused = read_emergency_pause(emergency_file)
    snap_like["emergency_paused"] = emergency_paused
    adaptive = build_adaptive_section(snap_like, hist_24h)

    return {
        "ts_epoch": now,
        "ts_iso": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
        "emergency_paused": emergency_paused,
        "adaptive": adaptive,
        "launchagent": {**la_d, "next_tick_sec": next_tick_sec},
        "status": status_d,
        "governor": gov_obj,
        "network": net_obj,
        "app_policies": app_d.get("app_policies") or status_d.get("app_policies") or {},
        "db": db_sum,
        "protected_paths": [{"label": lbl, "path": p, "intact": os.path.exists(p)} for lbl, p in PROTECTED_PATHS],
        "backups": backups,
        "reboot_baseline": reboot_base,
    }


CONFIG_FILE = os.path.join(HOME, ".config", "sys-optimizer.conf")
UNDO_DIR = os.path.join(OPT_DIR, "dev-cache-undo")
_ADAPTIVE_BUILDER = None
_ADAPTIVE_BUILDER_TRIED = False


def _load_adaptive_builder():
    """dashboard.build_adaptive_ui_data if the sys_optimizer package is
    importable (repo src/ layout or installed ~/.local/lib). The UI
    server also runs standalone, so failure degrades to an honest
    'unavailable' section instead of crashing."""
    global _ADAPTIVE_BUILDER, _ADAPTIVE_BUILDER_TRIED
    if _ADAPTIVE_BUILDER_TRIED:
        return _ADAPTIVE_BUILDER
    _ADAPTIVE_BUILDER_TRIED = True
    import sys as _sys

    candidates = [
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        os.path.join(HOME, ".local", "lib"),
    ]
    for cand in candidates:
        if cand and cand not in _sys.path and os.path.isdir(
                os.path.join(cand, "sys_optimizer")):
            _sys.path.insert(0, cand)
    try:
        from sys_optimizer.dashboard import build_adaptive_ui_data

        _ADAPTIVE_BUILDER = build_adaptive_ui_data
    except Exception:
        _ADAPTIVE_BUILDER = None
    return _ADAPTIVE_BUILDER


def read_json_file(path: str, max_bytes: int = 2 * 1024 * 1024) -> Optional[Dict[str, Any]]:
    try:
        if os.path.getsize(path) > max_bytes:
            return None
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def _read_undo_inventory(undo_dir: str, limit: int = 20) -> Optional[List[Dict[str, Any]]]:
    """Return None if the directory was not observed; [] means a readable listing."""
    try:
        names = [n for n in os.listdir(undo_dir) if n.endswith(".json")]
    except OSError:
        return None
    paths = sorted((os.path.join(undo_dir, n) for n in names),
                   key=lambda p: os.path.getmtime(p)
                   if os.path.exists(p) else 0, reverse=True)
    out = []
    for path in paths[:limit]:
        data = read_json_file(path)
        if data is not None:
            data.setdefault("manifest_path", path)
            out.append(data)
    return out


def load_undo_manifests(undo_dir: str = UNDO_DIR, limit: int = 20) -> List[Dict[str, Any]]:
    """Compatibility list view; availability is preserved in the live UI inventory."""
    return _read_undo_inventory(undo_dir, limit) or []


def read_config_file(path: str = CONFIG_FILE) -> Optional[Dict[str, str]]:
    """Parse KEY=VALUE Orbit config (real values only, no defaults)."""
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            lines = fh.readlines()
    except OSError:
        return None
    cfg: Dict[str, str] = {}
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        cfg[key.strip()] = value.strip().strip('"').strip("'")
    return cfg


def build_adaptive_section(snapshot: Optional[Dict[str, Any]] = None,
                           history: Optional[Dict[str, Any]] = None,
                           state_dir: str = OPT_DIR,
                           config_path: str = CONFIG_FILE) -> Dict[str, Any]:
    """Adaptive UI data from real snapshot/history/state files."""
    builder = _load_adaptive_builder()
    if builder is None:
        return {"kind": "unavailable",
                "reason": "sys_optimizer package not importable from "
                          "the UI server; adaptive sections unavailable"}
    state: Dict[str, Any] = {}
    for name in ("intelligence_state.json", "perf_plus_state.json"):
        data = read_json_file(os.path.join(state_dir, name))
        if data:
            state.update(data)
    undo = _read_undo_inventory(os.path.join(state_dir, "dev-cache-undo"))
    if undo is None:
        # Explicitly unavailable now; do not fall back to stale saved inventory.
        state.pop("undo_manifests", None)
    try:
        view = builder(snapshot or {}, history or {}, state=state,
                       cfg=read_config_file(config_path),
                       undo_manifests=undo,
                       exists_fn=os.path.exists)
        if undo is None and isinstance(view.get("undo_center"), dict):
            view["undo_center"]["reason"] = "undo manifest directory could not be listed"
        return view
    except Exception as exc:  # UI must stay up; label, don't fabricate
        return {"kind": "unavailable",
                "reason": "adaptive builder failed: {}".format(exc)}


def read_emergency_pause(emergency_file: str = EMERGENCY_FILE) -> Optional[bool]:
    """Report sentinel presence, without treating read errors as permission to act."""
    try:
        os.lstat(emergency_file)
        return True
    except FileNotFoundError:
        return False
    except OSError:
        return None


def set_emergency_pause(paused: bool, emergency_file: str = EMERGENCY_FILE) -> Dict[str, Any]:
    """Set the requested pause state; a repeated request cannot reverse it."""
    if paused:
        os.makedirs(os.path.dirname(os.path.abspath(emergency_file)), exist_ok=True)
        try:
            fd = os.open(emergency_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            pass  # Preserve an existing pause marker without following or modifying it.
        else:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(f"paused_by_orbit_ui={int(time.time())}\n")
    else:
        try:
            marker = os.lstat(emergency_file)
            if not stat.S_ISREG(marker.st_mode) or marker.st_uid != os.getuid():
                raise OSError("The pause marker is not a regular file owned by this user.")
            os.unlink(emergency_file)
        except FileNotFoundError:
            pass
    if read_emergency_pause(emergency_file) is not paused:
        raise OSError("Unable to verify the requested emergency pause state.")
    return {"ok": True, "emergency_paused": paused, "action": "paused" if paused else "resumed"}


def toggle_emergency_pause(emergency_file: str = EMERGENCY_FILE) -> Dict[str, Any]:
    """Retain the legacy API for clients without an explicit desired state."""
    paused = read_emergency_pause(emergency_file)
    if paused is None:
        raise OSError("Unable to verify the current emergency pause state.")
    return set_emergency_pause(not paused, emergency_file)


class OrbitHTTPServer(ThreadingHTTPServer):
    """Keep a short private address for the lifetime of a long-home UI."""
    _alias = None

    def server_activate(self):
        super().server_activate()
        root = os.path.abspath(os.path.join(HOME, ".orbit-live"))
        self.live_endpoint = os.path.join(root, "metrics.sock")
        if len(os.fsencode(self.live_endpoint)) >= 104:
            import tempfile
            self._alias = tempfile.TemporaryDirectory(dir="/tmp", prefix="orbit-ui-")
            alias = os.path.join(self._alias.name, "live")
            os.symlink(root, alias, target_is_directory=True)
            self.live_endpoint = os.path.join(alias, "metrics.sock")

    def server_close(self):
        try:
            super().server_close()
        finally:
            if self._alias is not None:
                self._alias.cleanup()
                self._alias = None


def read_live_sample(endpoint: Optional[str] = None) -> Dict[str, Any]:
    endpoint = endpoint or os.path.join(HOME, ".orbit-live", "metrics.sock")
    try:
        with socket.socket(socket.AF_UNIX) as client:
            client.settimeout(0.2)
            client.connect(endpoint)
            with client.makefile("rb") as stream:
                row = json.loads(stream.readline(16384))
        if isinstance(row, dict) and 0 <= time.time() - row["at"] <= 3:
            return row
    except (OSError, KeyError, ValueError, TypeError):
        pass
    return {"available": False}


def create_server(
    host: str = "127.0.0.1",
    port: int = 47821,
    db_path: str = DB_PATH,
    emergency_file: str = EMERGENCY_FILE,
    index_html_path: str = INDEX_HTML_PATH,
) -> Tuple[ThreadingHTTPServer, str]:
    if host not in ("127.0.0.1", "localhost"):
        raise ValueError("orbit-ui strictly binds to 127.0.0.1 only")
    token = secrets.token_urlsafe(24)

    # Stale-While-Revalidate (SWR) in-memory cache (exists ONLY while UI server runs)
    cache_lock = threading.Lock()
    emergency_lock = threading.Lock()
    snap_state: Dict[str, Any] = {"data": None, "ts": 0.0, "refreshing": False}
    hist_state: Dict[str, Dict[str, Any]] = {}
    SNAP_TTL_SEC = 10.0
    HIST_TTL_SEC = 15.0

    def _refresh_snapshot_bg() -> None:
        try:
            fresh = collect_live_snapshot(db_path=db_path, emergency_file=emergency_file)
            with cache_lock:
                snap_state["data"] = fresh
                snap_state["ts"] = time.monotonic()
        except Exception:
            pass
        finally:
            with cache_lock:
                snap_state["refreshing"] = False

    def _get_snapshot_swr(force: bool = False) -> Dict[str, Any]:
        t0 = time.monotonic()
        if force:
            fresh = collect_live_snapshot(db_path=db_path, emergency_file=emergency_file)
            with cache_lock:
                snap_state["data"] = fresh
                snap_state["ts"] = time.monotonic()
                snap_state["refreshing"] = False
            out = dict(fresh)
            out["api_latency_ms"] = round((time.monotonic() - t0) * 1000.0, 2)
            out["cache_status"] = "forced"
            return out

        now_m = time.monotonic()
        with cache_lock:
            cached = snap_state["data"]
            age = now_m - snap_state["ts"]
            if cached is not None:
                status = "hit"
                if age >= SNAP_TTL_SEC:
                    status = "stale"
                    if not snap_state["refreshing"]:
                        snap_state["refreshing"] = True
                        threading.Thread(target=_refresh_snapshot_bg, daemon=True).start()
                out = dict(cached)
                out["api_latency_ms"] = round((time.monotonic() - t0) * 1000.0, 2)
                out["cache_status"] = status
                return out

        # Cold miss: populate synchronously once
        fresh = collect_live_snapshot(db_path=db_path, emergency_file=emergency_file)
        with cache_lock:
            snap_state["data"] = fresh
            snap_state["ts"] = time.monotonic()
            snap_state["refreshing"] = False
        out = dict(fresh)
        out["api_latency_ms"] = round((time.monotonic() - t0) * 1000.0, 2)
        out["cache_status"] = "miss"
        return out

    def _get_history_swr(rng: str, force: bool = False) -> Dict[str, Any]:
        now_m = time.monotonic()
        if not force:
            with cache_lock:
                ent = hist_state.get(rng)
                if ent is not None and (now_m - ent["ts"]) < HIST_TTL_SEC:
                    return ent["data"]
        fresh = query_history_data(db_path=db_path, range_key=rng)
        with cache_lock:
            hist_state[rng] = {"data": fresh, "ts": time.monotonic()}
        return fresh

    def _invalidate_caches() -> None:
        with cache_lock:
            snap_state["ts"] = 0.0
            snap_state["data"] = None
            hist_state.clear()

    # Pre-warm initial snapshot on startup so first browser paint is fast
    with cache_lock:
        snap_state["refreshing"] = True
    threading.Thread(target=_refresh_snapshot_bg, daemon=True).start()

    class OrbitHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_bytes(self, code: int, content_type: str, raw: bytes) -> None:
            ae = (self.headers.get("Accept-Encoding") or "").lower()
            use_gzip = "gzip" in ae and len(raw) >= 256
            body = gzip.compress(raw, compresslevel=5) if use_gzip else raw
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Cache-Control", "no-store")
            if use_gzip:
                self.send_header("Content-Encoding", "gzip")
                self.send_header("Vary", "Accept-Encoding")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _send_json(self, code: int, payload: Dict[str, Any]) -> None:
            raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            self._send_bytes(code, "application/json; charset=utf-8", raw)

        def _check_token(self) -> bool:
            hdr = self.headers.get("X-Orbit-Token", "")
            return bool(hdr and secrets.compare_digest(hdr, token))

        def _host_ok(self) -> bool:
            host = (self.headers.get("Host") or "").strip().lower()
            origin = (self.headers.get("Origin") or "").strip().lower()
            allowed = {"127.0.0.1", "localhost", "[::1]"}
            hostname = host.rsplit(":", 1)[0] if host else ""
            if hostname not in allowed:
                return False
            if origin:
                parsed = urllib.parse.urlparse(origin)
                if (parsed.hostname or "") not in allowed:
                    return False
            return True

        def do_GET(self) -> None:
            if not self._host_ok():
                self._send_json(403, {"ok": False, "error": "invalid_host"})
                return
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            qs = urllib.parse.parse_qs(parsed.query)
            if path in ("/", "/index.html"):
                try:
                    with open(index_html_path, "r", encoding="utf-8") as _f:
                        html = _f.read()
                    html = html.replace("__ORBIT_CSRF_TOKEN__", token)
                    self._send_bytes(200, "text/html; charset=utf-8", html.encode("utf-8"))
                except OSError as exc:
                    self._send_json(500, {"ok": False, "error": str(exc)})
                return
            if path == "/api/live":
                if not self._check_token():
                    self._send_json(403, {"ok": False})
                    return
                self._send_json(200, read_live_sample(self.server.live_endpoint))
                return
            if path == "/api/snapshot":
                try:
                    force_q = (qs.get("force") or ["0"])[0] in ("1", "true", "yes")
                    snapshot = _get_snapshot_swr(force=force_q)
                    # A cached telemetry snapshot may predate a pause set by
                    # this UI or by the terminal. Read the safety marker now.
                    paused = read_emergency_pause(emergency_file)
                    snapshot["emergency_paused"] = paused
                    adaptive = snapshot.get("adaptive") or {}
                    protection = adaptive.get("protection") or {}
                    if "emergency_paused" in protection:
                        emergency = {"kind": "observed" if paused is not None else "unavailable",
                                     "value": paused}
                        snapshot["adaptive"] = {**adaptive, "protection": {
                            **protection,
                            "emergency_paused": emergency,
                        }}
                    self._send_json(200, snapshot)
                except Exception as exc:
                    self._send_json(500, {"ok": False, "error": str(exc)})
                return
            if path == "/api/history":
                rng = (qs.get("range") or ["24h"])[0]
                force_q = (qs.get("force") or ["0"])[0] in ("1", "true", "yes")
                try:
                    self._send_json(200, _get_history_swr(rng, force=force_q))
                except sqlite3.Error:
                    self._send_json(503, {"ok": False, "error": "SQLite history unavailable"})
                except Exception as exc:
                    self._send_json(500, {"ok": False, "error": str(exc)})
                return
            self._send_json(404, {"ok": False, "error": "not_found"})

        def do_POST(self) -> None:
            if not self._host_ok():
                self._send_json(403, {"ok": False, "error": "invalid_host"})
                return
            if not self._check_token():
                self._send_json(403, {"ok": False, "error": "invalid_or_missing_token"})
                return
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            if path == "/api/action/emergency-pause":
                states = urllib.parse.parse_qs(parsed.query, keep_blank_values=True).get("state")
                if states is not None and states not in (["paused"], ["resumed"]):
                    self._send_json(400, {"ok": False, "error": "invalid_emergency_state"})
                    return
                try:
                    with emergency_lock:
                        if states is None:
                            res = toggle_emergency_pause(emergency_file=emergency_file)
                        else:
                            res = set_emergency_pause(states == ["paused"], emergency_file)
                        _invalidate_caches()
                    self._send_json(200, res)
                except Exception as exc:
                    self._send_json(500, {"ok": False, "error": str(exc)})
                return
            if path == "/api/action/doctor":
                rc, out, err = _run_cmd([SYSOPT_BIN, "--doctor"], timeout=20.0)
                self._send_json(200, {"ok": rc == 0, "rc": rc, "output": out, "stderr": err})
                return
            if path == "/api/action/network-quality":
                rc, out, err = _run_cmd([SYSOPT_BIN, "--network-quality", "--confirm", "--json"], timeout=45.0)
                _invalidate_caches()
                parsed_out: Any = None
                try:
                    parsed_out = json.loads(out) if out.strip() else None
                except ValueError:
                    parsed_out = None
                envelope = parsed_out if isinstance(parsed_out, dict) else {}
                detail = envelope.get("network_quality")
                detail = detail if isinstance(detail, dict) else {}
                measured = detail.get("ok") is True and detail.get("measured") is True
                saved = (measured and detail.get("saved") is True and
                         envelope.get("ok") is True and rc == 0)
                error = (None if saved else detail.get("save_error") or detail.get("error")
                         or err[:300] or "benchmark_result_unconfirmed")
                self._send_json(200, {"ok": saved, "measured": measured, "saved": saved,
                                      "rc": rc, "result": parsed_out, "error": error,
                                      "stderr": err[:300]})
                return
            if path == "/api/action/shutdown":
                self._send_json(200, {"ok": True, "message": "shutting_down"})
                threading.Thread(target=self.server.shutdown, daemon=True).start()
                return
            self._send_json(404, {"ok": False, "error": "unknown_action"})

    try:
        srv = OrbitHTTPServer(("127.0.0.1", port), OrbitHandler)
    except OSError:
        srv = OrbitHTTPServer(("127.0.0.1", 0), OrbitHandler)
    return srv, token
