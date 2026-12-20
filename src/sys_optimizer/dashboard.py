"""Dark-mode ANSI TUI, 18-section self-contained offline HTML GUI, and local 127.0.0.1 HTTP server."""

import html
import json
import os
import shutil
import signal
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import parse_qs, urlparse

from sys_optimizer import VERSION
from sys_optimizer.cpu_output import json_cpu_view as _json_cpu_view, snapshot_cpu_view as _dashboard_cpu_view
from sys_optimizer.core import (
    DASHBOARD_HTML,
    atomic_write_text,
    format_bytes,
    is_launched_by_launchd,
)


def _use_color() -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    return sys.stdout.isatty()


def _c(code: str, text: str, enabled: bool) -> str:
    if not enabled:
        return text
    return f"\033[{code}m{text}\033[0m"


def _bar(pct: Optional[float], width: int = 18, color_enabled: bool = True) -> str:
    if pct is None:
        return "[" + ("." * width) + "]"
    clamped = max(0.0, min(100.0, float(pct)))
    filled = int(round((clamped / 100.0) * width))
    bar_str = ("#" * filled) + ("-" * (width - filled))
    if not color_enabled:
        return f"[{bar_str}]"
    if clamped >= 85:
        code = "31"
    elif clamped >= 65:
        code = "33"
    else:
        code = "32"
    return "[" + _c(code, "#" * filled, True) + _c("90", "-" * (width - filled), True) + "]"


def _score_color(score: float) -> str:
    if score >= 90:
        return "32;1"
    if score >= 75:
        return "36;1"
    if score >= 55:
        return "33;1"
    return "31;1"


def render_tui(snapshot: Dict[str, Any], width: Optional[int] = None) -> str:
    """Render responsive dark-mode ANSI terminal dashboard (100% read-only)."""
    col_on = _use_color()
    term_w = width or shutil.get_terminal_size((108, 36)).columns
    w = max(72, min(132, term_w))
    sep = "-" * w

    tel = snapshot["telemetry"]
    mem = tel["memory"]
    cpu = tel["cpu"]
    cpu_use = snapshot.get("cpu_usage", {})
    disk = tel["disk"]
    disk_io = tel.get("disk_io", {})
    pwr = tel["power"]
    sysload = tel["sysload"]
    hs = snapshot["health_score"]
    sto = snapshot["storage"]
    pdet = snapshot["battery_detail"]
    sec = snapshot["security"]
    srv = snapshot["services"]
    procs = snapshot["processes"]
    preds = snapshot["predictions"]
    forecast = snapshot.get("forecast") or {}
    recs = snapshot["recommendations"]
    logs = snapshot.get("recent_logs", [])
    net = snapshot.get("network") or {}
    dev = snapshot.get("developer") or {}
    twin = snapshot.get("twin") or {}
    gov = snapshot.get("governor") or {}
    alerts = snapshot.get("alerts") or []
    approvals = snapshot.get("approvals") or []
    inc = snapshot.get("incidents") or {}
    bkp = snapshot.get("backups") or {}

    lines: List[str] = []
    ver = snapshot.get("version") or VERSION
    title = f" ORBIT v{ver} // MAC INTELLIGENCE & SELF-HEALING COMMAND CENTER "
    score_badge = f"HEALTH {hs['total']}/100 ({hs['grade']})"
    lines.append(_c("1;36", "=" * w, col_on))
    pad = max(1, w - len(title) - len(score_badge))
    lines.append(
        _c("1;37;44", title, col_on)
        + (" " * pad)
        + _c(_score_color(hs["total"]), score_badge, col_on)
    )
    prof_name = gov.get("active_profile") or "unavailable"
    open_alerts = sum(1 for a in alerts if a.get("status") == "open")
    pend_app = sum(1 for a in approvals if a.get("status") == "pending")
    lines.append(
        f"Host Time: {tel['timestamp']}  |  Profile: {prof_name}  |  Uptime: {tel['uptime_seconds'] // 3600}h {(tel['uptime_seconds'] % 3600) // 60}m  |  Alerts: {open_alerts} open  |  Approvals: {pend_app} pending"
    )
    lines.append(_c("90", sep, col_on))

    # Health breakdown row
    cats = hs["categories"]
    cat_line = "  ".join(
        [
            f"Resources {cats['resources']['score']}/{cats['resources']['max']}",
            f"Storage {cats['storage']['score']}/{cats['storage']['max']}",
            f"Battery/Therm {cats['battery_thermal']['score']}/{cats['battery_thermal']['max']}",
            f"Security {cats['security']['score']}/{cats['security']['max']}",
            f"Services {cats['services_dev']['score']}/{cats['services_dev']['max']}",
        ]
    )
    lines.append(_c("1;37", "HEALTH BREAKDOWN: ", col_on) + cat_line)
    lines.append(_c("90", sep, col_on))

    # CPU, Memory & Disk I/O
    busy_pct = cpu_use.get("busy_pct")
    ram_used_pct = max(0, 100 - mem["free_pct"]) if mem["free_pct"] >= 0 else None
    vm_b = mem.get("vm_stat", {}).get("bytes", {})
    lines.append(
        _c("1;33", "RESOURCES & DISK I/O", col_on)
        + f"   Cores: {cpu['hw_ncpu']} ({cpu['p_cores']}P+{cpu['e_cores']}E)  Load: {cpu['load_1m']:.2f} / {cpu['load_5m']:.2f} / {cpu['load_15m']:.2f}"
    )
    cpu_str = (
        f"{busy_pct:5.1f}% busy (user {cpu_use['user_pct']:.1f}%, sys {cpu_use['sys_pct']:.1f}%)"
        if busy_pct is not None
        else "sampling..."
    )
    lines.append(f"  CPU Usage : {_bar(busy_pct, 18, col_on)}  {cpu_str}")
    lines.append(
        f"  Memory    : {_bar(ram_used_pct, 18, col_on)}  {mem['free_pct']}% free of {mem['total_gib']} GiB | Pressure: {mem['vm_pressure_label']} | Swap: {mem['swap_used']}/{mem['swap_total']}"
    )
    lines.append(
        f"  VM Pages  : Active {format_bytes(vm_b.get('active', 0))} | Wired {format_bytes(vm_b.get('wired', 0))} | Compressed {format_bytes(vm_b.get('compressor_occupied', 0))} | Purgeable {format_bytes(vm_b.get('purgeable', 0))}"
    )
    if disk_io.get("available"):
        dio_d = disk_io.get("delta") or {}
        if disk_io.get("delta_available"):
            dio_s = (
                f"R {format_bytes(dio_d.get('read_bytes_per_sec', 0))}/s ({dio_d.get('read_iops', 0)} IOPS) | "
                f"W {format_bytes(dio_d.get('write_bytes_per_sec', 0))}/s ({dio_d.get('write_iops', 0)} IOPS) | errs={disk_io.get('total_errors', 0)}"
            )
        else:
            dio_s = (
                f"Cumul R={format_bytes(disk_io.get('read_bytes', 0))} W={format_bytes(disk_io.get('write_bytes', 0))} | "
                f"avg_lat R={disk_io.get('avg_read_latency_ms', 0)}ms W={disk_io.get('avg_write_latency_ms', 0)}ms | errs={disk_io.get('total_errors', 0)}"
            )
        lines.append(f"  Disk I/O  : {dio_s}")

    # Storage & Power
    lines.append(_c("90", sep, col_on))
    lines.append(_c("1;33", "STORAGE & BATTERY / THERMAL", col_on))
    lines.append(
        f"  APFS Data : {_bar(disk['capacity_pct'], 18, col_on)}  {disk['avail_gib']} GiB free ({disk['capacity_pct']}% used on {disk['mount']})"
    )
    lines.append(
        f"  Caches    : Reclaimable {sto['total_reclaimable_human']} (npm={format_bytes(sto['caches_kb']['npm_cacache']*1024)}, .cache={format_bytes(sto['caches_kb']['dot_cache']*1024)}, TCC skipped={sto['tcc_denied_count']})"
    )
    batt_w = pdet.get("power_watts")
    watt_str = f"{batt_w:+.2f}W" if batt_w is not None else "n/a"
    lines.append(
        f"  Battery   : {pwr['batt_log_tag']} ({pwr['battery_state']}) | Health: {pdet.get('effective_health_pct')}% ({pdet.get('health_status')}) | Cycles: {pdet.get('cycle_count')} | Draw: {watt_str}"
    )
    lines.append(
        f"  Thermal   : sysload={sysload['thermal']} (combined={sysload['combined']}) | NSProcessInfo={sysload['thermal_state_label']} | LPM={pwr['low_power_mode']}"
    )

    # Services, Network, Security & Developer/Twin/Alerts Overview
    lines.append(_c("90", sep, col_on))
    la = srv["launch_agent"]
    colima = srv["colima"]
    pg = srv["postgres"]
    post = sec["posture"]
    lines.append(_c("1;33", "SERVICES, NETWORK, SECURITY & TWIN", col_on))
    lines.append(
        f"  Services  : LaunchAgent={la['loaded']} (runs={la['runs']}, exit={la['last_exit_code']}) | Postgres5432={'UP' if pg['healthy'] else 'DOWN'} | Colima={'UP' if colima['running'] else 'DOWN'}"
    )
    if net:
        dr = net.get("default_route") or {}
        fl = net.get("flows") or {}
        lines.append(
            f"  Network   : iface={(net.get('primary_interface') or 'n/a')} gw={dr.get('gateway', 'n/a')} | DNS={','.join((net.get('dns') or {}).get('primary_nameservers', [])[:2]) or 'n/a'} | ext_flows={fl.get('external_flow_count') if fl.get('external_flow_count') is not None else 'unavailable'} | errs={net.get('total_interface_errors') if net.get('total_interface_errors') is not None else 'unavailable'}"
        )
    lines.append(
        f"  Security  : SIP={'ON' if post['sip_enabled'] else 'OFF'} GK={'ON' if post['gatekeeper_enabled'] else 'OFF'} FW={'ON' if post['firewall_enabled'] else 'OFF'} FV={'ON' if post['filevault_enabled'] else 'OFF'} | Listeners={sec['network']['total_listeners']} (wildcard={sec['network']['wildcard_count']}) | Drift={sec['integrity']['drift_count']}"
    )
    dev_tools_ok = sum(1 for t in (dev.get("tools") or []) if t.get("present")) if dev else None
    dev_txt = f"{dev_tools_ok}/{len(dev.get('tools', []))} tools" if dev_tools_ok is not None else "run --developer"
    twin_txt = (
        f"ready={twin.get('ready')} ({twin.get('sample_count', 0)} samples, {len([d for d in twin.get('deviations', []) if d.get('status') != 'within_normal'])} dev)"
        if twin
        else "n/a"
    )
    bkp_txt = (
        f"cfg={bkp.get('config_backups', {}).get('count', 0)} (recoverable={bkp.get('recoverable')}), TM={'yes' if bkp.get('time_machine', {}).get('destinations_configured') else 'no-dest'}"
        if bkp
        else "n/a"
    )
    lines.append(
        f"  ORBIT Ops : Dev={dev_txt} | Twin={twin_txt} | Backups={bkp_txt} | Reports={inc.get('total_reports', 0)}"
    )

    if alerts:
        open_list = [a for a in alerts if a.get("status") == "open"]
        if open_list:
            lines.append(_c("1;31", f"  Open Alerts ({len(open_list)}): ", col_on) + "; ".join(a.get("title", "")[:46] for a in open_list[:2]))

    # Top Coalitions
    lines.append(_c("90", sep, col_on))
    lines.append(_c("1;33", "TOP PROCESS COALITIONS (Mach phys_footprint)", col_on))
    lines.append(f"  {'Coalition':<32} {'Cat':<12} {'Procs':>5} {'Footprint':>10} {'RSS':>10} {'CPU%':>6}")
    for app in procs.get("top_coalitions", [])[:7]:
        nm = str(app["name"])[:31]
        lines.append(
            f"  {nm:<32} {app['category']:<12} {app['procs']:>5} {app['phys_footprint_mb']:>8.1f}M {app['rss_mb']:>8.1f}M {app['cpu_pct']:>5.1f}%"
        )

    # Forecast & Cross-Resource Correlation Summary
    lines.append(_c("90", sep, col_on))
    pred_status = preds.get("status", "insufficient_data")
    if pred_status == "ready":
        dt = preds["disk_trend"]
        lines.append(
            f"Forecast ({preds['sample_count']} samples): Disk {dt.get('status')} ({dt.get('mib_per_day', 0)} MiB/day) | RSS leaks: {len(preds.get('rss_leaks', []))}"
        )
    else:
        lines.append(
            f"Forecast: collecting baseline ({preds.get('sample_count', 0)}/{preds.get('min_samples', 6)} samples over >= {preds.get('min_span_minutes', 25)}m)"
        )
    corr_pairs = (forecast.get("correlations") or {}).get("pairs") or []
    if corr_pairs:
        lines.append(_c("1;33", "CROSS-RESOURCE CORRELATIONS (correlation != causation)", col_on))
        for cp in corr_pairs[:4]:
            lines.append(f"  - {cp['title']}: {cp['finding'][: max(30, w - len(cp['title']) - 8)]}")

    if recs:
        lines.append(_c("1;33", "TOP RECOMMENDATIONS", col_on))
        for r in recs[:4]:
            lines.append(f"  [{r['priority'].upper():<6}] {r['title']} -> {r['command']}")
    if logs:
        lines.append(_c("90", sep, col_on))
        lines.append(_c("1;33", "RECENT OPTIMIZER LOG", col_on))
        for ln in logs[-3:]:
            lines.append("  " + ln[: w - 2])
    # Adaptive summary from the same snapshot (observed signals only;
    # predictions need history, which the TUI snapshot does not carry).
    try:
        adaptive = build_adaptive_ui_data(snapshot)
        wl = adaptive["workload"]
        prot = adaptive["protection"]
        lines.append(_c("90", sep, col_on))
        lines.append(
            _c("1;33", "ADAPTIVE", col_on)
            + f"  Workload: {wl['workload']} ({wl['kind']}, "
              f"confidence {wl['confidence']})"
            + (f" — {'; '.join(wl['evidence'][:2])}"
               if wl.get("evidence") else "")
        )
        lines.append(
            f"  Protection: governor={prot['governor_state']['value']} "
            f"emergency_paused={prot['emergency_paused']['value']} "
            f"| GPU/per-app bandwidth: unavailable (no entitlement API)"
        )
    except Exception:
        pass  # TUI must never crash on the adaptive summary
    lines.append(_c("1;36", "=" * w, col_on))
    return "\n".join(lines)


def _safe_json_for_script(obj: Any) -> str:
    raw = json.dumps(obj, separators=(",", ":"))
    return (
        raw.replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


# ------------------------------------------------- adaptive UI data builders
# Pure builders over data passed in (snapshot / history / state dicts).
# Real data only: every value is labelled observed / estimated /
# unavailable, and missing inputs stay unavailable instead of being
# filled with plausible-looking numbers. GPU utilisation and per-app
# bandwidth have no public macOS API without entitlements, so they are
# reported unavailable with the reason, never estimated.

def labelled(value: Any, kind: str = "observed",
             reason: Optional[str] = None) -> Dict[str, Any]:
    if value is None:
        out: Dict[str, Any] = {"value": None, "kind": "unavailable"}
        if reason:
            out["reason"] = reason
        return out
    return {"value": value, "kind": kind}


def _num(value: Any) -> Optional[float]:
    try:
        if value is None:
            return None
        out = float(value)
    except (TypeError, ValueError):
        return None
    return out if out == out else None


def build_health_summary(snapshot: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    snap = snapshot or {}
    hs = snap.get("health_score") or {}
    tel = snap.get("telemetry") or {}
    mem = tel.get("memory") or {}
    disk = tel.get("disk") or {}
    cpu_use = snap.get("cpu_usage") or {}
    cats = {}
    for name, cat in (hs.get("categories") or {}).items():
        if isinstance(cat, dict):
            cats[name] = {"score": cat.get("score"), "max": cat.get("max"),
                          "kind": "observed" if cat.get("score") is not None
                          else "unavailable"}
    free_pct = _num(mem.get("free_pct"))
    return {
        "health_score": labelled(hs.get("total"),
                                 reason="no health score in snapshot"),
        "grade": labelled(hs.get("grade")),
        "categories": cats,
        "ram_free_pct": labelled(free_pct),
        "ram_used_pct": labelled(
            round(100.0 - free_pct, 1) if free_pct is not None else None,
            kind="estimated"),
        "ram_total_gib": labelled(_num(mem.get("total_gib"))),
        "memory_pressure": labelled(mem.get("vm_pressure_label")),
        "cpu_busy_pct": labelled(_num(cpu_use.get("busy_pct")),
                                 reason="CPU sampling not in snapshot"),
        "disk_free_gib": labelled(_num(disk.get("avail_gib"))),
        "disk_used_pct": labelled(_num(disk.get("capacity_pct"))),
        "open_alerts": labelled(
            sum(1 for a in (snap.get("alerts") or [])
                if isinstance(a, dict) and a.get("status") == "open")
            if snap.get("alerts") is not None else None),
        "gpu_utilisation": labelled(
            None, reason="no public macOS API without entitlements"),
        "per_app_bandwidth": labelled(
            None, reason="needs NetworkExtension entitlement"),
    }


def _series(points: List[List[float]], unit: str, kind: str = "observed",
            max_points: int = 240) -> Dict[str, Any]:
    pts = sorted(points, key=lambda p: p[0])
    total = len(pts)
    if total > max_points and max_points >= 2:
        stride = (total - 1) / float(max_points - 1)
        pts = [pts[round(i * stride)] for i in range(max_points)]
    if not pts:
        return {"kind": "unavailable", "unit": unit, "points": [],
                "sample_count": 0, "latest": None,
                "reason": "no history samples for this metric"}
    return {"kind": kind, "unit": unit, "points": pts,
            "sample_count": total, "latest": pts[-1][1]}


def build_history_graphs(history: Optional[Dict[str, Any]],
                         max_points: int = 240) -> Dict[str, Any]:
    """Graph-ready series from history rows passed in.

    Accepts the cli history payload ({telemetry: [rows]}) and/or the
    orbit-ui history payload ({telemetry: [...], network: [...]}).
    Derived series (RAM used %, CPU busy %, network byte rates) are
    labelled estimated; directly recorded columns are observed.
    """
    hist = history or {}
    tel_rows = [r for r in (hist.get("telemetry") or [])
                if isinstance(r, dict) and r.get("epoch") is not None]
    net_rows = [r for r in (hist.get("network") or [])
                if isinstance(r, dict) and r.get("epoch") is not None]

    def col(rows, key, scale=1.0):
        out = []
        for r in rows:
            v = _num(r.get(key))
            if v is not None:
                out.append([float(r["epoch"]), round(v * scale, 3)])
        return out

    ram_free = col(tel_rows, "free_pct")
    cpu_busy = []
    for r in tel_rows:
        u, s = _num(r.get("cpu_user_pct")), _num(r.get("cpu_sys_pct"))
        if u is not None and s is not None:
            cpu_busy.append([float(r["epoch"]), round(u + s, 2)])

    from sys_optimizer.network import COUNTER_SOURCE, counter_delta, observed_counter
    def rate(rows):
        rx_points, tx_points, prev = [], [], None
        for r in sorted((r for r in rows if observed_counter(r.get("epoch")) is not None),
                        key=lambda r: r["epoch"]):
            if r.get("quality_source") != COUNTER_SOURCE:
                prev = None
                continue
            d = counter_delta(r["epoch"], r.get("iface"), r, prev)
            if d["available"]:
                rx_points.append([r["epoch"], d["rx_bytes_per_second"]])
                tx_points.append([r["epoch"], d["tx_bytes_per_second"]])
            prev = r
        return rx_points, tx_points

    rx_rates, tx_rates = rate(net_rows)
    gib = 1.0 / float(1024 ** 3)
    return {
        "ram_free_pct": _series(ram_free, "%", max_points=max_points),
        "ram_used_pct": _series(
            [[t, round(100.0 - v, 2)] for t, v in ram_free], "%",
            kind="estimated", max_points=max_points),
        "cpu_busy_pct": _series(cpu_busy, "%", kind="estimated",
                                max_points=max_points),
        "load_1m": _series(col(tel_rows, "load_1m"), "load",
                           max_points=max_points),
        "ssd_free_gib": _series(col(tel_rows, "disk_avail_bytes", gib),
                                "GiB", max_points=max_points),
        "ssd_used_pct": _series(col(tel_rows, "disk_cap_pct"), "%",
                                max_points=max_points),
        "battery_pct": _series(col(tel_rows, "battery_pct"), "%",
                               max_points=max_points),
        "health_score": _series(col(tel_rows, "health_score"), "score",
                                max_points=max_points),
        "network_dns_ms": _series(col(net_rows, "dns_latency_ms"), "ms",
                                  max_points=max_points),
        "network_gateway_ms": _series(col(net_rows, "gateway_rtt_ms"),
                                      "ms", max_points=max_points),
        "network_rx_bytes_per_sec": _series(
            rx_rates, "B/s", kind="estimated",
            max_points=max_points),
        "network_tx_bytes_per_sec": _series(
            tx_rates, "B/s", kind="estimated",
            max_points=max_points),
    }


def build_process_rankings(snapshot: Optional[Dict[str, Any]],
                           limit: int = 10) -> Dict[str, Any]:
    snap = snapshot or {}
    procs = snap.get("processes") or {}
    rows = procs.get("top_coalitions") or procs.get("top_apps") or \
        snap.get("top_apps") or []
    clean = []
    for r in rows:
        if not isinstance(r, dict) or not r.get("name"):
            continue
        clean.append({
            "name": str(r["name"]),
            "category": r.get("category") or "other",
            "procs": r.get("procs"),
            "phys_footprint_mb": _num(r.get("phys_footprint_mb")),
            "rss_mb": _num(r.get("rss_mb")),
            "cpu_pct": _num(r.get("cpu_pct")),
        })
    if not clean:
        return {"kind": "unavailable", "by_footprint": [], "by_cpu": [],
                "reason": "no process rows in snapshot"}
    by_fp = sorted(clean, key=lambda r: -(r["phys_footprint_mb"] or 0))
    by_cpu = sorted(clean, key=lambda r: -(r["cpu_pct"] or 0))
    return {"kind": "observed", "by_footprint": by_fp[:limit],
            "by_cpu": by_cpu[:limit], "total_rows": len(clean)}


def build_protection_status(snapshot: Optional[Dict[str, Any]],
                            emergency_paused: Optional[bool] = None
                            ) -> Dict[str, Any]:
    snap = snapshot or {}
    sec = snap.get("security") or {}
    post = sec.get("posture") or {}
    gov = snap.get("governor") or snap.get("governor_m3") or {}
    if emergency_paused is None:
        emergency_paused = snap.get("emergency_paused")
    items = {}
    for key, label in (("sip_enabled", "System Integrity Protection"),
                       ("gatekeeper_enabled", "Gatekeeper"),
                       ("firewall_enabled", "Firewall"),
                       ("filevault_enabled", "FileVault")):
        items[key] = {"label": label,
                      **labelled(post.get(key),
                                 reason="posture not in snapshot")}
    return {
        "items": items,
        "governor_state": labelled(gov.get("state") or
                                   gov.get("active_profile")),
        "circuit_breaker": labelled(
            (snap.get("db") or {}).get("circuit_breaker")
            or snap.get("circuit_breaker")),
        "emergency_paused": labelled(emergency_paused),
        "listeners": labelled((sec.get("network") or {})
                              .get("total_listeners")),
        "wildcard_listeners": labelled((sec.get("network") or {})
                                       .get("wildcard_count")),
        "integrity_drift_count": labelled((sec.get("integrity") or {})
                                          .get("drift_count")),
    }


def build_security_alerts(source: Optional[Dict[str, Any]],
                          limit: int = 20) -> Dict[str, Any]:
    src = source or {}
    raw = src.get("security_alerts")
    if raw is None:
        raw = src.get("alerts")
    if raw is None:
        return {"kind": "unavailable", "alerts": [], "open_count": None,
                "reason": "no security alert data supplied"}
    alerts = []
    for a in raw if isinstance(raw, list) else []:
        if isinstance(a, dict):
            alerts.append({
                "title": a.get("title") or a.get("name") or "alert",
                "severity": a.get("severity") or a.get("tier"),
                "status": a.get("status") or "open",
                "epoch": a.get("epoch"),
                "detail": a.get("detail") or a.get("reason"),
            })
        else:
            alerts.append({"title": str(a), "severity": None,
                           "status": "open", "epoch": None,
                           "detail": None})
    return {"kind": "observed", "alerts": alerts[:limit],
            "open_count": sum(1 for a in alerts
                              if a["status"] == "open"),
            "total": len(alerts)}


def build_duplicate_results(state: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    st = state or {}
    dup = st.get("duplicate_results") or st.get("duplicates") or \
        st.get("last_duplicate_scan")
    if dup is None:
        return {"kind": "unavailable", "groups": None,
                "reclaimable_bytes": None,
                "reason": "no duplicate scan result supplied"}
    if isinstance(dup, (int, float)):
        return {"kind": "observed", "groups": int(dup),
                "reclaimable_bytes": None}
    if isinstance(dup, list):
        return {"kind": "observed", "groups": len(dup),
                "reclaimable_bytes": None, "items": dup[:20]}
    return {"kind": "observed",
            "groups": dup.get("groups", dup.get("group_count")),
            "exact_files": dup.get("exact_files"),
            "visual_files": dup.get("visual_files"),
            "reclaimable_bytes": dup.get("reclaimable_bytes",
                                         dup.get("bytes_reclaimed")),
            "mode": dup.get("mode"),
            "last_scan_epoch": dup.get("epoch") or
            dup.get("last_scan_epoch")}


def build_undo_center(manifests: Optional[List[Dict[str, Any]]],
                      exists_fn: Optional[Callable[[str], bool]] = None,
                      limit: int = 20) -> Dict[str, Any]:
    """Undo-center data from undo manifests passed in (dicts as written
    by perf_plus: {epoch, moved: [{from, to, size_bytes, category}]}).
    The legacy restorable_items key counts present destination paths; no
    current restore safety or file identity is verified here."""
    if manifests is None:
        return {"kind": "unavailable", "manifests": [],
                "total_items": None, "total_bytes": None,
                "reason": "no undo manifests supplied"}
    out, total_items, total_bytes, restorable = [], 0, 0, 0
    for m in manifests:
        if not isinstance(m, dict):
            continue
        moved = [x for x in (m.get("moved") or []) if isinstance(x, dict)]
        m_bytes = sum(int(x.get("size_bytes") or 0) for x in moved)
        total_items += len(moved)
        total_bytes += m_bytes
        if exists_fn is not None:
            restorable += sum(1 for x in moved
                              if x.get("to") and exists_fn(str(x["to"])))
        out.append({"epoch": m.get("epoch"), "item_count": len(moved),
                    "bytes": m_bytes,
                    "items": [{"from": x.get("from"), "to": x.get("to"),
                               "size_bytes": x.get("size_bytes"),
                               "category": x.get("category")}
                              for x in moved[:limit]]})
    out.sort(key=lambda m: -(m["epoch"] or 0))
    return {"kind": "observed", "manifests": out[:limit],
            "total_items": total_items, "total_bytes": total_bytes,
            "restorable_items": restorable if exists_fn is not None
            else None,
            "restorable_kind": "observed" if exists_fn is not None
            else "unavailable"}


_ACTION_EXPLANATIONS = (
    ("ram_leak_suspect", "An app's memory kept growing across cycles; "
     "Orbit notified only, nothing was closed."),
    ("runaway_cpu", "Orbit flagged CPU usage in a reported process sample. "
     "This advisory does not establish duration or stop a process."),
    ("battery_drain_anomaly", "Battery drained faster than the learned "
     "baseline; recorded for review."),
    ("emergency_stop", "Emergency stop was active, so automatic "
     "actions were paused."),
    ("auto_clean_report:", "Cache candidates were reported; no files were moved."),
    ("auto_clean_staged:", "Verified cache entries were staged in Trash with undo; this does not free disk space."),
    ("dup_plan:", "Duplicate candidates were identified; this is a plan, not a removal."),
    ("dup_staged:", "Orbit reported staging files in Trash. Any recorded undo batch is historical; "
     "restore readiness and disk space gained were not verified by this record."),
    ("auto_clean", "Cache activity was reported; this entry alone does not establish a move or space saving."),
    ("duplicate", "Duplicate activity was reported; this entry alone does not establish a move or space saving."),
    ("security", "Security Guard recorded or quarantined a suspicious "
     "change (Trash + undo for quarantine)."),
    ("governor", "Governor profile changed based on power/thermal/"
     "memory signals."),
    ("idle_app", "An idle allowlisted app was gracefully quit or "
     "flagged; protected apps are never auto-closed."),
    ("culprit", "The app using the most memory under pressure was "
     "named in a notification."),
)


def explain_action(action: Any) -> str:
    text = str(action or "")
    for prefix, explanation in _ACTION_EXPLANATIONS:
        if text.startswith(prefix) or prefix in text:
            return explanation
    return "Recorded Orbit action; no explanation template for this type."


def build_action_explanations(actions: Optional[List[Any]],
                              limit: int = 20) -> Dict[str, Any]:
    if actions is None:
        return {"kind": "unavailable", "actions": [],
                "reason": "no recent actions supplied"}
    out = []
    for a in actions[:limit]:
        if isinstance(a, dict):
            name = a.get("action") or a.get("name") or "action"
            out.append({"action": name, "epoch": a.get("epoch"),
                        "explanation": a.get("explanation") or
                        explain_action(name)})
        else:
            out.append({"action": str(a), "epoch": None,
                        "explanation": explain_action(a)})
    return {"kind": "observed", "actions": out, "total": len(actions)}


# Module toggles are read-only in the UI: state is shown from config,
# changing it happens in the config file / CLI, so every toggle is
# disabled with that reason instead of pretending to work.
_MODULE_DEFS = (
    ("governor", "Governor", "ORBIT_GOVERNOR_ENABLED", "1"),
    ("network", "Network intelligence", "ORBIT_NETWORK_ENABLED", "1"),
    ("auto_clean", "Auto-clean (Tier A)", "PERF_PLUS_AUTO_CLEAN", "1"),
    ("ram_guard", "RAM guard", "PERF_PLUS_RAM_GUARD", "1"),
    ("dup_clean", "Duplicate cleaner", "PERF_PLUS_DUP_CLEAN", "1"),
    ("dup_visual", "Visual duplicates", "PERF_PLUS_DUP_VISUAL", "0"),
    ("security_guard", "Security Guard", "PERF_PLUS_SECURITY", "1"),
    ("governor_auto", "Governor auto-switch", "PERF_PLUS_GOVERNOR_AUTO",
     "1"),
    ("daily_latency", "Daily latency check",
     "ORBIT_DAILY_LATENCY_ENABLED", "1"),
    ("daily_selftest", "Daily self-test",
     "ORBIT_DAILY_SELFTEST_ENABLED", "1"),
    ("emergency_stop", "Emergency stop", "PERF_PLUS_EMERGENCY_STOP", "0"),
)


def _module_state(raw: Any) -> str:
    text = str(raw).strip().lower()
    if text in ("1", "true", "yes", "on", "full"):
        return "on"
    if text in ("0", "false", "no", "off"):
        return "off"
    if text in ("report", "report_only", "report-only"):
        return "report_only"
    if text in ("notify", "notify_only"):
        return "notify_only"
    return "unknown"


def _scheduled_storage_module(key, label, cfg_key, row):
    """Render only a coherent producer receipt; never infer execution from a setting."""
    modes = {"apply":"eligible", "report":"report_only", "off":"off"}
    state, kind = "unknown", "unavailable"
    text = "No verified effective policy at the scheduled check."
    row = row if isinstance(row, dict) else {}
    mode, configured = row.get("mode"), row.get("configured_mode")
    sources, choices = row.get("sources"), row.get("configured_sources")
    timestamp = row.get("observed_epoch")
    hard, pause = row.get("safety_gate"), row.get("scheduler_pause")
    def source_list(values):
        return isinstance(values, list) and bool(values) and all(isinstance(v, str) and v for v in values)
    if (row.get("scope") == "policy_at_scheduled_check_not_action"
            and type(timestamp) is int and timestamp >= 0 and source_list(sources) and source_list(choices)
            and isinstance(mode, str) and mode in modes and (configured is None or (isinstance(configured, str) and configured in modes))
            and all(v is None or (isinstance(v,str) and v) for v in (hard,pause))
            and (configured is None) == any(v.endswith("_unverified") for v in choices)
            and sources == ((["existing_safety_gate"] if hard else []) + (["scheduler_pause"] if pause else []) or choices)
            and (mode == "off" if (hard or pause or configured is None) else mode == configured)):
        kind = "observed"
        state = ("blocked" if hard or pause or configured is None else modes[mode])
        text = "Configured: {} ({}). ".format(configured or "unavailable", ", ".join(choices))
        if hard or pause:
            reasons = list(dict.fromkeys(v for v in (hard,pause) if v))
            text += "Automatic cleanup blocked: {}.".format(", ".join(reasons))
        elif configured is None:
            text += "Automatic cleanup blocked: preference unavailable."
        elif key == "dup_clean" and mode == "apply":
            text += "Evaluation allowed at that check. No candidate is verified safe to move by this setting."
        else:
            text += "Effective at check: {}. This does not mean it ran.".format(modes[mode])
    return {"key":key, "label":label, "config_key":cfg_key, "state":state, "kind":kind,
            "source":"scheduled policy observation" if kind=="observed" else None,
            "toggleable":False, "disabled_reason":"Read-only UI. " + text}


def build_module_toggles(cfg: Optional[Dict[str, Any]] = None,
                         env: Optional[Dict[str, Any]] = None, *, cleanup_policy=None
                         ) -> Dict[str, Any]:
    modules = []
    # Only the three already-existing automatic storage scopes use this receipt.
    scopes = {"global_cleanup":"global", "auto_clean":"tier_a", "dup_clean":"duplicates"}
    defs = _MODULE_DEFS
    if cleanup_policy is not None:
        defs = (("global_cleanup", "Automatic storage cleanup", "AUTO_CLEAN", "1"),) + defs
    for key, label, cfg_key, default in defs:
        if cleanup_policy is not None and key in scopes:
            row = cleanup_policy.get(scopes[key]) if isinstance(cleanup_policy, dict) else None
            modules.append(_scheduled_storage_module(key,label,cfg_key,row))
            continue
        if cfg is not None and cfg_key in cfg:
            raw, source, kind = cfg[cfg_key], "config", "observed"
        elif env is not None and cfg_key in env:
            raw, source, kind = env[cfg_key], "environment", "observed"
        elif cfg is None and env is None:
            raw, source, kind = None, None, "unavailable"
        else:
            raw, source, kind = default, "built-in default", "estimated"
        if key == "dup_visual":
            modules.append({"key": key, "label": label, "config_key": cfg_key,
                            "state": "report_only" if cfg is not None or env is not None else "unknown",
                            "kind": "observed" if cfg is not None or env is not None else "unavailable",
                            "source": "fixed safety policy",
                            "toggleable": False, "disabled_reason": "Read-only UI: visual similarity cannot authorize a Trash move."})
            continue
        state = _module_state(raw) if raw is not None else "unknown"
        reason = f"Read-only UI: change {cfg_key} in the Orbit config file, then restart the cycle."
        if key == "dup_clean" and state == "on":
            setting = "Built-in default on" if kind == "estimated" else "Configured on"
            reason = f"Read-only UI. {setting}; effective policy unverified."
        modules.append({
            "key": key, "label": label, "config_key": cfg_key,
            "state": state,
            "kind": kind, "source": source,
            "toggleable": False,
            "disabled_reason": reason,
        })
    return {"kind": "observed" if (cfg is not None or env is not None or any(m["kind"]=="observed" for m in modules))
            else "unavailable", "modules": modules}


def build_adaptive_ui_data(snapshot: Optional[Dict[str, Any]] = None,
                           history: Optional[Dict[str, Any]] = None,
                           state: Optional[Dict[str, Any]] = None,
                           cfg: Optional[Dict[str, Any]] = None,
                           undo_manifests: Optional[List[Dict[str, Any]]]
                           = None,
                           exists_fn: Optional[Callable[[str], bool]] = None,
                           now: Optional[float] = None) -> Dict[str, Any]:
    """Assemble every adaptive-UI section from data passed in.

    snapshot/history use the existing cli/orbit-ui shapes; state is the
    intelligence/perf-plus state dict when the caller has it. Sections
    without backing data are labelled unavailable, never fabricated.
    """
    from sys_optimizer import intelligence as _intel

    snap = snapshot or {}
    st = state or {}
    hist = history or {}
    tel = snap.get("telemetry") or {}
    mem = tel.get("memory") or {}
    disk = tel.get("disk") or {}
    graphs = build_history_graphs(hist)

    def pts(series_key):
        return [(p[0], p[1]) for p in graphs[series_key]["points"]]

    intel_history: Dict[str, Any] = {}
    if graphs["ram_free_pct"]["points"]:
        intel_history["ram_free_pct"] = pts("ram_free_pct")
    if graphs["cpu_busy_pct"]["points"]:
        intel_history["cpu_busy_pct"] = pts("cpu_busy_pct")
    if graphs["battery_pct"]["points"]:
        intel_history["battery_pct"] = pts("battery_pct")
    # Disk-used GB series from telemetry rows (observed bytes column).
    disk_used = []
    for r in hist.get("telemetry") or []:
        if isinstance(r, dict) and r.get("epoch") is not None:
            v = _num(r.get("disk_used_bytes"))
            if v is not None:
                disk_used.append((float(r["epoch"]), v / float(1024 ** 3)))
    if disk_used:
        intel_history["disk_used_gb"] = disk_used
    # RAM-used MB series derived from free % x total when both observed.
    total_gib = _num(mem.get("total_gib"))
    if total_gib and graphs["ram_used_pct"]["points"]:
        intel_history["ram_used_mb"] = [
            (t, v / 100.0 * total_gib * 1024.0)
            for t, v in pts("ram_used_pct")]

    power = tel.get("power") or {}
    on_battery = power.get("on_battery")
    if on_battery is None:
        on_battery = (snap.get("battery_detail") or {}).get("on_battery")
    current = {
        "ram_free_pct": _num(mem.get("free_pct")),
        "cpu_busy_pct": _num((snap.get("cpu_usage") or {})
                             .get("busy_pct")),
        "battery_pct": _num(power.get("battery_pct")) or
        _num((snap.get("battery_detail") or {}).get("battery_pct")),
        "ram_capacity_mb": total_gib * 1024.0 if total_gib else None,
        "disk_free_gb": _num(disk.get("avail_gib")),
        "disk_total_gb": (_num(disk.get("avail_gib")) /
                          (1.0 - _num(disk.get("capacity_pct")) / 100.0)
                          if _num(disk.get("avail_gib")) is not None
                          and _num(disk.get("capacity_pct")) not in
                          (None, 100.0) else None),
        "on_battery": bool(on_battery) if on_battery is not None else None,
    }
    signals = {
        "processes": (snap.get("processes") or {}).get("top_coalitions")
        or snap.get("top_apps"),
        "cpu_busy_pct": current["cpu_busy_pct"],
        "load_1m": _num((tel.get("cpu") or {}).get("load_1m")),
        "ncpu": (tel.get("cpu") or {}).get("hw_ncpu"),
        "idle_seconds": snap.get("idle_seconds"),
        "vm_pressure": mem.get("vm_pressure"),
    }
    adaptive = _intel.adaptive_snapshot(signals=signals,
                                        history=intel_history,
                                        current=current, now=now)
    actions = st.get("recent_actions") or snap.get("recent_actions")
    from sys_optimizer.duplicate_evidence import public_view

    return {
        "health": build_health_summary(snap),
        "graphs": graphs,
        "processes": build_process_rankings(snap),
        "protection": build_protection_status(snap),
        "security_alerts": build_security_alerts(
            st if st.get("security_alerts") is not None else snap),
        "duplicates": build_duplicate_results(st),
        "duplicate_stage_evidence": public_view(snap.get("duplicate_stage_evidence"), now=now),
        "undo_center": build_undo_center(
            undo_manifests if undo_manifests is not None
            else st.get("undo_manifests"), exists_fn=exists_fn),
        "action_explanations": build_action_explanations(actions),
        "modules": build_module_toggles(
            cfg if cfg is not None else snap.get("config"), cleanup_policy=snap.get("automatic_cleanup_policy")),
        "workload": adaptive["workload"],
        "baselines": adaptive["baselines"],
        "deviations": adaptive["deviations"],
        "thresholds": adaptive["thresholds"],
        "predictions": adaptive["predictions"],
        "unavailable": adaptive["unavailable"],
    }


_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ORBIT Command Center — sysopt v__VERSION__</title>
<style>
  :root {
    --bg: #070b12;
    --bg-elev: #0c1320;
    --card: #111a2b;
    --card-2: #162136;
    --border: rgba(148, 163, 184, 0.16);
    --text: #e2e8f0;
    --muted: #94a3b8;
    --accent: #38bdf8;
    --accent-2: #818cf8;
    --good: #34d399;
    --warn: #fbbf24;
    --bad: #fb7185;
    --font: "Inter", -apple-system, BlinkMacSystemFont, "SF Pro Text", system-ui, sans-serif;
    --mono: "SF Mono", ui-monospace, Menlo, monospace;
  }
  [data-theme="light"] {
    --bg: #f4f6fb; --bg-elev: #ffffff; --card: #ffffff; --card-2: #eef2f8;
    --border: rgba(15, 23, 42, 0.12); --text: #0f172a; --muted: #52607a;
    --accent: #0369a1; --accent-2: #4f46e5; --good: #047857;
    --warn: #b45309; --bad: #be123c;
  }
  [data-theme="light"] body { background: var(--bg); }
  [data-theme="light"] header { background: var(--card); }
  [data-theme="light"] .sidebar { background: var(--card); }
  .btn:disabled { opacity: 0.55; cursor: not-allowed; }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    background: radial-gradient(circle at 10% 0%, rgba(56,189,248,0.10), transparent 36%),
                radial-gradient(circle at 90% 10%, rgba(129,140,248,0.09), transparent 34%),
                var(--bg);
    color: var(--text);
    font-family: var(--font);
    font-size: 13.5px;
    line-height: 1.48;
  }
  .wrap { max-width: 1440px; margin: 0 auto; padding: 20px 24px 48px; }
  header {
    display: flex; flex-wrap: wrap; gap: 16px; align-items: center; justify-content: space-between;
    background: linear-gradient(135deg, rgba(17,26,43,0.92), rgba(12,19,32,0.90));
    backdrop-filter: blur(12px);
    border: 1px solid var(--border); border-radius: 18px; padding: 16px 22px; margin-bottom: 20px;
    box-shadow: 0 12px 32px rgba(0,0,0,0.28);
  }
  .brand h1 { margin: 0; font-size: 19px; font-weight: 700; letter-spacing: -0.02em; }
  .brand .sub { color: var(--muted); font-size: 12.5px; margin-top: 3px; }
  .hdr-right { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
  .pill {
    display: inline-flex; align-items: center; gap: 6px; padding: 5px 11px;
    border-radius: 999px; font-size: 11.5px; font-weight: 600;
    border: 1px solid var(--border); background: rgba(255,255,255,0.03);
  }
  .pill.good { color: var(--good); border-color: rgba(52,211,153,0.35); background: rgba(52,211,153,0.08); }
  .pill.warn { color: var(--warn); border-color: rgba(251,191,36,0.35); background: rgba(251,191,36,0.08); }
  .pill.bad  { color: var(--bad);  border-color: rgba(251,113,133,0.35); background: rgba(251,113,133,0.08); }
  .pill.info { color: var(--accent); border-color: rgba(56,189,248,0.35); background: rgba(56,189,248,0.08); }
  .btn {
    background: rgba(56,189,248,0.12); color: var(--accent); border: 1px solid rgba(56,189,248,0.30);
    border-radius: 10px; padding: 7px 12px; font-size: 12px; font-weight: 600; cursor: pointer;
    transition: background 0.15s ease;
  }
  .btn:hover { background: rgba(56,189,248,0.22); }
  .btn.sm { padding: 4px 9px; font-size: 11px; border-radius: 7px; }
  .btn.copied { color: var(--good); border-color: rgba(52,211,153,0.45); background: rgba(52,211,153,0.14); }
  .shell { display: grid; grid-template-columns: 236px 1fr; gap: 20px; align-items: start; }
  @media (max-width: 980px) { .shell { grid-template-columns: 1fr; } }
  .sidebar {
    background: rgba(17,26,43,0.85); border: 1px solid var(--border); border-radius: 16px;
    padding: 14px; position: sticky; top: 16px;
  }
  @media (max-width: 980px) { .sidebar { position: static; } }
  .nav-search {
    width: 100%; padding: 8px 11px; border-radius: 10px; border: 1px solid var(--border);
    background: rgba(7,11,18,0.8); color: var(--text); font-size: 12.5px; margin-bottom: 12px;
  }
  .nav-list { display: flex; flex-direction: column; gap: 3px; max-height: 75vh; overflow-y: auto; }
  @media (max-width: 980px) { .nav-list { flex-direction: row; flex-wrap: wrap; max-height: none; } }
  .nav-grp {
    font-size: 10px; font-weight: 700; letter-spacing: 0.08em; text-transform: uppercase;
    color: rgba(148,163,184,0.65); padding: 10px 8px 4px; user-select: none;
  }
  .nav-grp:first-child { padding-top: 2px; }
  @media (max-width: 980px) { .nav-grp { display: none; } }
  .tab {
    display: flex; justify-content: space-between; align-items: center; text-align: left;
    padding: 8px 11px; border-radius: 10px; border: 1px solid transparent;
    background: transparent; color: var(--muted); font-weight: 500; font-size: 13px; cursor: pointer;
    transition: background 0.14s ease, color 0.14s ease;
  }
  .tab:hover { background: rgba(255,255,255,0.04); color: var(--text); }
  .tab.active { background: rgba(56,189,248,0.14); color: #f8fafc; font-weight: 600; border-color: rgba(56,189,248,0.38); }
  .tab .badge {
    display: inline-block;
    font-family: var(--mono); font-size: 10.5px; padding: 1px 7px; border-radius: 999px;
    background: rgba(255,255,255,0.05); color: rgba(148,163,184,0.85);
  }
  .tab .badge.hot { display: inline-block; background: rgba(251,113,133,0.18); color: var(--bad); }
  .grid { display: grid; gap: 16px; grid-template-columns: repeat(12, 1fr); }
  .col-3 { grid-column: span 3; }
  .col-4 { grid-column: span 4; }
  .col-5 { grid-column: span 5; }
  .col-7 { grid-column: span 7; }
  .col-6 { grid-column: span 6; }
  .col-8 { grid-column: span 8; }
  .col-12 { grid-column: span 12; }
  @media (max-width: 1180px) { .col-3, .col-4, .col-5, .col-6, .col-7, .col-8 { grid-column: span 12; } }
  .card {
    background: var(--card); border: 1px solid var(--border); border-radius: 14px; padding: 15px 17px;
    box-shadow: 0 10px 26px rgba(0,0,0,0.24);
  }
  .card h2 {
    margin: 0 0 11px; font-size: 12px; text-transform: uppercase; letter-spacing: 0.06em;
    color: var(--muted); display: flex; justify-content: space-between; align-items: center; gap: 8px; flex-wrap: wrap;
  }
  .kpi-val { font-size: 26px; font-weight: 700; letter-spacing: -0.02em; }
  .kpi-sub { font-size: 12px; color: var(--muted); margin-top: 2px; }
  .bar-track { width: 100%; height: 8px; background: rgba(255,255,255,0.06); border-radius: 999px; overflow: hidden; margin: 7px 0; }
  .bar-fill { height: 100%; border-radius: 999px; transition: width 0.22s ease; }
  .row-kv { display: flex; justify-content: space-between; gap: 10px; padding: 5.5px 0; border-bottom: 1px solid rgba(255,255,255,0.05); font-size: 12.5px; }
  .row-kv:last-child { border-bottom: none; }
  .mono { font-family: var(--mono); font-size: 12px; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; }
  th, td { text-align: left; padding: 7px 9px; border-bottom: 1px solid rgba(255,255,255,0.06); vertical-align: top; }
  th { color: var(--muted); font-weight: 600; font-size: 10.5px; text-transform: uppercase; letter-spacing: 0.04em; }
  th[data-sort] { cursor: pointer; }
  .proc-sort-btn {
    appearance: none; display: block; width: 100%; margin: 0;
    padding: 0; border: 0; background: none;
    color: inherit; font: inherit; text-align: inherit; text-transform: inherit;
    letter-spacing: inherit; cursor: inherit;
  }
  .proc-sort-btn:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
  tr:hover td { background: rgba(255,255,255,0.02); }
  .search-box, select.search-box {
    width: 220px; max-width: 100%; padding: 5.5px 9px; border-radius: 8px;
    border: 1px solid var(--border); background: var(--bg); color: var(--text); font-size: 12px;
  }
  .panel { display: none; }
  .panel.active { display: block; }
  .rec-card {
    background: var(--card-2); border: 1px solid var(--border); border-radius: 10px;
    padding: 11px 13px; margin-bottom: 9px;
  }
  .cli-bar { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-top: 7px; }
  .code-cmd {
    display: inline-block; padding: 3px 8px; border-radius: 6px;
    background: rgba(0,0,0,0.40); border: 1px solid var(--border); font-family: var(--mono); font-size: 11.5px; color: var(--accent);
  }
  .chart-box { width: 100%; height: 145px; }
  .note-banner {
    padding: 8px 11px; border-radius: 8px; background: rgba(56,189,248,0.07);
    border: 1px solid rgba(56,189,248,0.22); font-size: 12px; color: var(--text); margin-bottom: 10px;
  }
  .note-warn {
    padding: 8px 11px; border-radius: 8px; background: rgba(251,191,36,0.08);
    border: 1px solid rgba(251,191,36,0.28); font-size: 12px; color: var(--warn); margin-bottom: 10px;
  }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="brand">
      <h1>ORBIT Mac Control Center</h1>
      <div class="sub" id="hdr-meta">ORBIT v__VERSION__ &bull; loading snapshot...</div>
    </div>
    <div class="hdr-right">
      <span class="pill" id="live-pill">Snapshot</span>
      <span class="pill info" id="profile-pill">Mode: —</span>
      <span class="pill" id="ro-pill" style="display:none;">Read-Only GUI</span>
      <button class="btn" id="theme-btn" type="button" title="Toggle dark / light theme">Theme</button>
      <button class="btn" id="export-json-btn" type="button">Export JSON</button>
      <button class="btn" id="export-md-btn" type="button">Export Report</button>
    </div>
  </header>

  <div class="shell">
    <aside class="sidebar">
      <input class="nav-search" id="nav-filter" placeholder="Search sections...">
      <nav class="nav-list" id="tabs">
        <div class="nav-grp">Overview</div>
        <button class="tab active" data-tab="overview" aria-controls="panel-overview" aria-pressed="true"><span>Home Overview</span><span class="badge" id="bdg-overview">—</span></button>
        <button class="tab" data-tab="resources" aria-controls="panel-resources" aria-pressed="false"><span>CPU &amp; Memory</span><span class="badge" id="bdg-resources">—</span></button>
        <button class="tab" data-tab="processes" aria-controls="panel-processes" aria-pressed="false"><span>Running Apps</span><span class="badge" id="bdg-processes">—</span></button>
        <button class="tab" data-tab="storage" aria-controls="panel-storage" aria-pressed="false"><span>Storage &amp; Clean</span><span class="badge" id="bdg-storage">—</span></button>
        <button class="tab" data-tab="battery_thermal" aria-controls="panel-battery_thermal" aria-pressed="false"><span>Battery &amp; Heat</span><span class="badge" id="bdg-battery">—</span></button>
        <div class="nav-grp">Hardware &amp; Network</div>
        <button class="tab" data-tab="display_peripherals" aria-controls="panel-display_peripherals" aria-pressed="false"><span>Display &amp; USB</span><span class="badge" id="bdg-display">—</span></button>
        <button class="tab" data-tab="sleep_wake" aria-controls="panel-sleep_wake" aria-pressed="false"><span>Sleep &amp; Boot</span><span class="badge" id="bdg-sleep">—</span></button>
        <button class="tab" data-tab="network" aria-controls="panel-network" aria-pressed="false"><span>Network &amp; Wi-Fi</span><span class="badge" id="bdg-network">—</span></button>
        <div class="nav-grp">Security &amp; Apps</div>
        <button class="tab" data-tab="security" aria-controls="panel-security" aria-pressed="false"><span>Security</span><span class="badge" id="bdg-security">—</span></button>
        <button class="tab" data-tab="privacy" aria-controls="panel-privacy" aria-pressed="false"><span>Privacy</span><span class="badge" id="bdg-privacy">—</span></button>
        <button class="tab" data-tab="applications" aria-controls="panel-applications" aria-pressed="false"><span>Installed Apps</span><span class="badge" id="bdg-apps">—</span></button>
        <button class="tab" data-tab="developer" aria-controls="panel-developer" aria-pressed="false"><span>Dev, Docker &amp; DB</span><span class="badge" id="bdg-dev">—</span></button>
        <button class="tab" data-tab="backups" aria-controls="panel-backups" aria-pressed="false"><span>Backups</span><span class="badge" id="bdg-backups">—</span></button>
        <div class="nav-grp">Intelligence</div>
        <button class="tab" data-tab="incidents" aria-controls="panel-incidents" aria-pressed="false"><span>Crash Reports</span><span class="badge" id="bdg-incidents">—</span></button>
        <button class="tab" data-tab="timeline" aria-controls="panel-timeline" aria-pressed="false"><span>Activity Log</span><span class="badge" id="bdg-timeline">—</span></button>
        <button class="tab" data-tab="forecast_twin" aria-controls="panel-forecast_twin" aria-pressed="false"><span>Forecast &amp; Sim</span><span class="badge" id="bdg-forecast">—</span></button>
        <button class="tab" data-tab="governor_autopilot" aria-controls="panel-governor_autopilot" aria-pressed="false"><span>Auto-Optimize</span><span class="badge" id="bdg-gov">—</span></button>
        <button class="tab" data-tab="alerts_approvals_plugins_copilot" aria-controls="panel-alerts_approvals_plugins_copilot" aria-pressed="false"><span>Alerts &amp; Copilot</span><span class="badge" id="bdg-ops">—</span></button>
      </nav>
    </aside>

    <main>
      <!-- 1. Overview -->
      <section class="panel active" id="panel-overview">
        <div class="grid">
          <div class="card col-4">
            <h2>System Health Score <span id="hs-grade-pill" class="pill">—</span></h2>
            <div style="display:flex;align-items:center;gap:16px;">
              <svg width="112" height="112" viewBox="0 0 112 112" id="hs-gauge"></svg>
              <div style="flex:1;" id="hs-cats"></div>
            </div>
          </div>
          <div class="card col-4">
            <h2>Memory &amp; CPU <span class="mono" id="cpu-cores-lbl"></span></h2>
            <div class="kpi-val" id="ram-kpi">—</div>
            <div class="kpi-sub" id="ram-sub"></div>
            <div class="bar-track"><div class="bar-fill" id="ram-bar" style="width:0%;background:var(--accent);"></div></div>
            <div id="vm-breakdown"></div>
          </div>
          <div class="card col-4">
            <h2>Storage &amp; Battery <span class="mono" id="disk-mount-lbl"></span></h2>
            <div class="kpi-val" id="disk-kpi">—</div>
            <div class="kpi-sub" id="disk-sub"></div>
            <div class="bar-track"><div class="bar-fill" id="disk-bar" style="width:0%;background:var(--good);"></div></div>
            <div id="pwr-summary"></div>
          </div>
          <div class="card col-8">
            <h2>Apps Using Your Mac Right Now</h2>
            <div style="overflow-x:auto;">
              <table>
                <thead><tr><th>Coalition</th><th>Category</th><th>Procs</th><th>Footprint</th><th>RSS</th><th>CPU%</th></tr></thead>
                <tbody id="ov-procs-body"></tbody>
              </table>
            </div>
          </div>
          <div class="card col-4">
            <h2>Protection &amp; Background Services</h2>
            <div id="ov-srv-sec"></div>
          </div>
          <div class="card col-12">
            <h2>Smart System Insights <span class="pill info">Evidence-Based</span></h2>
            <div id="ov-corr"></div>
          </div>
          <div class="card col-12">
            <h2>Adaptive Intelligence <span class="pill info">observed / estimated / unavailable</span></h2>
            <div id="ov-adaptive"><div class="kpi-sub">Loading adaptive data…</div></div>
          </div>
        </div>
      </section>

      <!-- 2. Resources & Disk I/O -->
      <section class="panel" id="panel-resources">
        <div class="grid">
          <div class="card col-4">
            <h2>CPU Cores &amp; Mach Utilization</h2>
            <div id="perf-cpu-meta"></div>
            <div id="perf-cores" style="margin-top:10px;"></div>
          </div>
          <div class="card col-4">
            <h2>VM Page Counters (vm_stat)</h2>
            <div id="res-vm-pages"></div>
          </div>
          <div class="card col-4">
            <h2>Disk I/O (IOBlockStorageDriver)</h2>
            <div id="res-disk-io"></div>
          </div>
        </div>
      </section>

      <!-- 3. Process Coalitions -->
      <section class="panel" id="panel-processes">
        <div class="grid">
          <div class="card col-12">
            <h2>Tracked Process Coalitions
              <span>
                <input class="search-box" id="proc-filter" placeholder="Filter app or category...">
              </span>
            </h2>
            <div style="overflow-x:auto;">
              <table>
                <thead>
                  <tr>
                    <th scope="col" data-sort="name"><button class="proc-sort-btn" type="button">Name</button></th>
                    <th scope="col" data-sort="category"><button class="proc-sort-btn" type="button">Category</button></th>
                    <th scope="col" data-sort="procs"><button class="proc-sort-btn" type="button">Procs</button></th>
                    <th scope="col" data-sort="phys_footprint_mb" aria-sort="descending"><button class="proc-sort-btn" type="button">Footprint (MiB)</button></th>
                    <th scope="col" data-sort="rss_mb"><button class="proc-sort-btn" type="button">RSS (MiB)</button></th>
                    <th scope="col" data-sort="logical_writes_mb"><button class="proc-sort-btn" type="button">Writes (MiB)</button></th>
                    <th scope="col" data-sort="billed_energy"><button class="proc-sort-btn" type="button">Energy</button></th>
                    <th scope="col" data-sort="cpu_pct"><button class="proc-sort-btn" type="button">CPU %</button></th>
                  </tr>
                </thead>
                <tbody id="all-procs-body"></tbody>
              </table>
            </div>
          </div>
          <div class="card col-12">
            <h2>RAM Guard decisions</h2>
            <p class="kpi-sub">The M5 advisory never closes apps. These are the RAM Guard’s recorded decisions, not a live safety check or proof of memory saved.</p>
            <div id="ram-guard-decisions"></div>
          </div>
          <div class="card col-6">
            <h2>Top I/O &amp; Energy Coalitions</h2>
            <div id="proc-io-energy"></div>
          </div>
          <div class="card col-6">
            <h2>Runaway CPU &amp; Allowlisted Orphans</h2>
            <div id="proc-runaway-orphans"></div>
          </div>
        </div>
      </section>

      <!-- 4. Storage & Caches -->
      <section class="panel" id="panel-storage">
        <div class="grid">
          <div class="card col-6">
            <h2>Reclaimable Developer &amp; User Caches</h2>
            <div id="sto-caches"></div>
          </div>
          <div class="card col-6">
            <h2>Protected Boundaries &amp; Ecosystem Caches</h2>
            <div id="sto-protected"></div>
          </div>
          <div class="card col-12">
            <h2>Top ~/Library/Caches &amp; APFS Local Snapshots</h2>
            <div id="sto-top-snaps"></div>
          </div>
        </div>
      </section>

      <!-- 5. Battery & Thermal -->
      <section class="panel" id="panel-battery_thermal">
        <div class="grid">
          <div class="card col-6">
            <h2>AppleSmartBattery &amp; Calibrated Health</h2>
            <div id="bat-detail"></div>
          </div>
          <div class="card col-6">
            <h2>Thermal State &amp; Sleep Assertions</h2>
            <div id="therm-detail"></div>
          </div>
        </div>
      </section>

      <!-- 6. Display & Peripherals -->
      <section class="panel" id="panel-display_peripherals">
        <div class="grid">
          <div class="card col-6">
            <h2>Apple Silicon GPU &amp; Displays</h2>
            <div id="disp-detail"></div>
          </div>
          <div class="card col-6">
            <h2>Internal SSD SMART &amp; NVMe Wear</h2>
            <div id="ssd-detail"></div>
          </div>
          <div class="card col-12">
            <h2>USB, Bluetooth &amp; Audio Peripherals</h2>
            <div id="periph-detail"></div>
          </div>
        </div>
      </section>

      <!-- 7. Sleep, Wake & Boot -->
      <section class="panel" id="panel-sleep_wake">
        <div class="grid">
          <div class="card col-6">
            <h2>Sleep, DarkWake &amp; Battery Evidence</h2>
            <div id="sw-summary"></div>
          </div>
          <div class="card col-6">
            <h2>Boot History (kern.boottime &amp; last -10 reboot)</h2>
            <div id="boot-summary"></div>
          </div>
          <div class="card col-12">
            <h2>Recent pmset Sleep/Wake Transitions</h2>
            <div id="sw-events"></div>
          </div>
        </div>
      </section>

      <!-- 8. Network Intelligence -->
      <section class="panel" id="panel-network">
        <div class="grid">
          <div class="card col-5">
            <h2>Routing, DNS, Proxy &amp; Wi-Fi TCC Status</h2>
            <div id="net-summary"></div>
          </div>
          <div class="card col-7">
            <h2>Network Interfaces (netstat -ibn &amp; Private MAC)</h2>
            <div style="overflow-x:auto;">
              <table>
                <thead><tr><th>Iface</th><th>Status</th><th>MTU</th><th>Private MAC</th><th>RX</th><th>TX</th><th>Errs</th></tr></thead>
                <tbody id="net-ifaces-body"></tbody>
              </table>
            </div>
          </div>
          <div class="card col-12">
            <h2>Active Socket Flows (netstat -anv, Zero Packet Capture)
              <input class="search-box" id="net-flow-filter" placeholder="Filter process, state, addr...">
            </h2>
            <div style="overflow-x:auto;">
              <table>
                <thead><tr><th>Proto</th><th>Local</th><th>Foreign</th><th>State</th><th>Process</th><th>RX</th><th>TX</th></tr></thead>
                <tbody id="net-flows-body"></tbody>
              </table>
            </div>
          </div>
        </div>
      </section>

      <!-- 9. Security Watchdog -->
      <section class="panel" id="panel-security">
        <div class="grid">
          <div class="card col-4">
            <h2>Posture, Permissions &amp; SHA-256 Baseline</h2>
            <div id="sec-posture"></div>
          </div>
          <div class="card col-8">
            <h2>Listening Sockets (netstat -anv)
              <input class="search-box" id="sec-net-filter" placeholder="Filter port or process...">
            </h2>
            <div style="overflow-x:auto;">
              <table>
                <thead><tr><th>Proto</th><th>Local Address</th><th>Process</th><th>PID</th><th>Exposure</th></tr></thead>
                <tbody id="sec-net-body"></tbody>
              </table>
            </div>
          </div>
          <div class="card col-12">
            <h2>LaunchAgents / Persistence Watchdog</h2>
            <div id="sec-persist"></div>
          </div>
        </div>
      </section>

      <!-- 10. Privacy & TCC -->
      <section class="panel" id="panel-privacy">
        <div class="grid">
          <div class="card col-6">
            <h2>SSH, Stealth Mode, Sharing &amp; Symlinks</h2>
            <div id="priv-ssh-share"></div>
          </div>
          <div class="card col-6">
            <h2>Sensitive Dotfile Permissions &amp; TCC Boundaries</h2>
            <div id="priv-dotfiles-tcc"></div>
          </div>
        </div>
      </section>

      <!-- 11. Applications & Rosetta 2 -->
      <section class="panel" id="panel-applications">
        <div class="grid">
          <div class="card col-4">
            <h2>Apple Silicon &amp; Rosetta 2 Posture</h2>
            <div id="apps-summary"></div>
          </div>
          <div class="card col-8">
            <h2>Installed Applications (Info.plist + Mach-O)
              <span style="display:flex;gap:6px;flex-wrap:wrap;">
                <select class="search-box" id="apps-compat-filter" style="width:165px;">
                  <option value="all">All Classes</option>
                  <option value="apple_silicon_native">Apple Silicon Native</option>
                  <option value="universal">Universal</option>
                  <option value="rosetta_only">Rosetta Only</option>
                  <option value="legacy_unsupported">Legacy</option>
                </select>
                <input class="search-box" id="apps-filter" placeholder="Filter app or bundle ID...">
              </span>
            </h2>
            <div style="overflow-x:auto;max-height:460px;">
              <table>
                <thead><tr><th>App</th><th>Version</th><th>Archs</th><th>Class</th><th>Bundle ID</th></tr></thead>
                <tbody id="apps-body"></tbody>
              </table>
            </div>
          </div>
        </div>
      </section>

      <!-- 12. Developer, Docker & Postgres -->
      <section class="panel" id="panel-developer">
        <div class="grid">
          <div class="card col-4">
            <h2>Docker &amp; Colima VM (Zero Cold-Start)</h2>
            <div id="dev-docker"></div>
          </div>
          <div class="card col-4">
            <h2>Postgres 19 Cluster &amp; Logs</h2>
            <div id="dev-postgres"></div>
          </div>
          <div class="card col-4">
            <h2>LaunchAgent, PATH &amp; Git Repo Health</h2>
            <div id="srv-detail"></div>
          </div>
          <div class="card col-12">
            <h2>Developer Toolchain Audit <input class="search-box" id="dev-filter" placeholder="Filter tool..."></h2>
            <div style="overflow-x:auto;">
              <table>
                <thead><tr><th>Tool</th><th>Status</th><th>Version</th><th>Path</th></tr></thead>
                <tbody id="dev-tools-body"></tbody>
              </table>
            </div>
          </div>
        </div>
      </section>

      <!-- 13. Backups & Time Machine -->
      <section class="panel" id="panel-backups">
        <div class="grid">
          <div class="card col-6">
            <h2>SHA-256 Verified Config Snapshots</h2>
            <div id="bkp-configs"></div>
          </div>
          <div class="card col-6">
            <h2>Time Machine &amp; APFS Local Snapshots</h2>
            <div id="bkp-tm"></div>
          </div>
        </div>
      </section>

      <!-- 14. Incidents & Crashes -->
      <section class="panel" id="panel-incidents">
        <div class="grid">
          <div class="card col-6">
            <h2>Observed Evidence (DiagnosticReports &amp; Boots)</h2>
            <div id="inc-evidence"></div>
          </div>
          <div class="card col-6">
            <h2>Repeated Failures &amp; Diagnostic Hypotheses</h2>
            <div id="inc-hypotheses"></div>
          </div>
          <div class="card col-12">
            <h2>Parsed Diagnostic Reports (.ips / .diag / .crash / .shutdownStall)
              <input class="search-box" id="inc-filter" placeholder="Filter subject or kind...">
            </h2>
            <div style="overflow-x:auto;">
              <table>
                <thead><tr><th>Time</th><th>Scope</th><th>Kind</th><th>Subject</th><th>Summary</th></tr></thead>
                <tbody id="inc-body"></tbody>
              </table>
            </div>
          </div>
        </div>
      </section>

      <!-- 15. Unified Timeline -->
      <section class="panel" id="panel-timeline">
        <div class="grid">
          <div class="card col-12">
            <h2>Unified Cross-Domain Timeline
              <span style="display:flex;gap:6px;flex-wrap:wrap;">
                <select class="search-box" id="tl-domain-filter" style="width:150px;"><option value="all">All Domains</option></select>
                <input class="search-box" id="tl-text-filter" placeholder="Filter events...">
              </span>
            </h2>
            <div style="overflow-x:auto;max-height:520px;">
              <table>
                <thead><tr><th>Timestamp</th><th>Domain</th><th>Severity</th><th>Source</th><th>Summary</th></tr></thead>
                <tbody id="tl-body"></tbody>
              </table>
            </div>
          </div>
        </div>
      </section>

      <!-- 16. Forecast & Digital Twin -->
      <section class="panel" id="panel-forecast_twin">
        <div class="grid">
          <div class="card col-12">
            <h2>Multi-Resource OLS Forecast Horizons &amp; Time-Series</h2>
            <div id="pred-summary" style="margin-bottom:10px;"></div>
            <div class="grid">
              <div class="card col-6" style="background:var(--bg-elev);"><h2>Free RAM %</h2><svg class="chart-box" id="chart-ram"></svg></div>
              <div class="card col-6" style="background:var(--bg-elev);"><h2>CPU Busy %</h2><svg class="chart-box" id="chart-cpu"></svg></div>
              <div class="card col-6" style="background:var(--bg-elev);"><h2>Disk Free GiB</h2><svg class="chart-box" id="chart-disk"></svg></div>
              <div class="card col-6" style="background:var(--bg-elev);"><h2>Battery %</h2><svg class="chart-box" id="chart-batt"></svg></div>
            </div>
          </div>
          <div class="card col-6">
            <h2>Cross-Resource Correlation Engine <span class="pill warn">correlation != causation</span></h2>
            <div id="ft-correlations"></div>
          </div>
          <div class="card col-6">
            <h2>Digital Twin What-If Simulator (Zero Side Effects)</h2>
            <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:10px;">
              <select class="search-box" id="whatif-select" style="width:205px;">
                <option value="docker_up">docker_up</option>
                <option value="colima_4cpu_4gb">colima_4cpu_4gb</option>
                <option value="browser_tabs_plus_20">browser_tabs_plus_20</option>
                <option value="xcode_build">xcode_build</option>
                <option value="on_battery_eco">on_battery_eco</option>
                <option value="cleanup_deep">cleanup_deep</option>
                <option value="idle_all_dev">idle_all_dev</option>
              </select>
              <input class="search-box" id="whatif-custom" placeholder="or ram_delta_mb=1024,disk_delta_gb=2">
              <button class="btn" id="whatif-run-btn" type="button">Simulate</button>
            </div>
            <div id="whatif-output"></div>
          </div>
          <div class="card col-6">
            <h2>Digital Twin Learned Baselines (p50 / p90)</h2>
            <div id="twin-baselines"></div>
          </div>
          <div class="card col-6">
            <h2>Subsystem Dependency Graph</h2>
            <div id="twin-graph"></div>
          </div>
        </div>
      </section>

      <!-- 17. Governor & Self-Heal -->
      <section class="panel" id="panel-governor_autopilot">
        <div class="grid">
          <div class="card col-6">
            <h2>Governor Profiles (Copy-CLI to Switch)</h2>
            <div id="gov-profiles"></div>
          </div>
          <div class="card col-6">
            <h2>Self-Heal Effectiveness Log (Pre/Post Impact)</h2>
            <div id="gov-effectiveness"></div>
          </div>
          <div class="card col-12">
            <h2>Deterministic Recommendations (Class A / B)</h2>
            <div id="rec-list"></div>
          </div>
        </div>
      </section>

      <!-- 18. Alerts, Approvals, Plugins & Copilot -->
      <section class="panel" id="panel-alerts_approvals_plugins_copilot">
        <div class="grid">
          <div class="card col-6">
            <h2>Smart Alert Center <select class="search-box" id="alert-status-filter" style="width:125px;"><option value="all">All</option><option value="open">Open</option><option value="acked">Acked</option><option value="resolved">Resolved</option></select></h2>
            <div id="ops-alerts"></div>
          </div>
          <div class="card col-6">
            <h2>Class B Approval Queue (Copy-CLI to Approve/Reject)</h2>
            <div id="ops-approvals"></div>
          </div>
          <div class="card col-5">
            <h2>Sandboxed Plugins (READ_ONLY)</h2>
            <div id="ops-plugins"></div>
          </div>
          <div class="card col-7">
            <h2>Local-First Copilot (Deterministic Evidence Citations)</h2>
            <div style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:8px;">
              <button class="btn sm copilot-preset" data-q="Why is my Mac slow?">Why slow?</button>
              <button class="btn sm copilot-preset" data-q="What is consuming my RAM?">RAM usage?</button>
              <button class="btn sm copilot-preset" data-q="Why is Docker running?">Docker?</button>
              <button class="btn sm copilot-preset" data-q="How much disk space can safely be recovered?">Recover disk?</button>
              <button class="btn sm copilot-preset" data-q="Is my system healthy?">Health?</button>
              <button class="btn sm copilot-preset" data-q="Is my backup healthy?">Backups?</button>
            </div>
            <div style="display:flex;gap:8px;margin-bottom:10px;">
              <input class="search-box" id="copilot-input" style="flex:1;" placeholder="Ask about slowness, RAM, Docker, disk, crashes, backups...">
              <button class="btn" id="copilot-ask-btn" type="button">Ask Copilot</button>
            </div>
            <div id="copilot-output"></div>
          </div>
        </div>
      </section>
    </main>
  </div>
</div>

<script id="sysopt-data" type="application/json">__EMBEDDED_JSON__</script>
<script>
(function() {
  let DATA = JSON.parse(document.getElementById("sysopt-data").textContent);
  let procSort = { key: "phys_footprint_mb", dir: -1 };

  const esc = (v) => String(v ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
  const UNAVAIL = "unavailable";
  const showV = (v, suffix="") => (v === null || v === undefined || v === "") ? UNAVAIL : String(v) + suffix;
  const cpuPct = v => Number.isFinite(v) && v >= 0 ? v.toFixed(1) + "%" : UNAVAIL;
  const showBool = (v, on="ON", off="OFF") => (v === null || v === undefined) ? UNAVAIL : (v ? on : off);
  const fmtBytes = (b) => {
    if (b === null || b === undefined || Number.isNaN(Number(b))) return UNAVAIL;
    const num = Number(b);
    const kb = num / 1024;
    if (kb >= 1048576) return (kb / 1048576).toFixed(1) + " GiB";
    if (kb >= 1024) return (kb / 1024).toFixed(1) + " MiB";
    return Math.round(kb) + " KiB";
  };
  const kv = (k, v, cls="") => `<div class="row-kv"><span>${esc(k)}</span><span class="mono ${cls}">${esc(v)}</span></div>`;
  const scoreCol = (s) => s >= 90 ? "var(--good)" : (s >= 75 ? "var(--accent)" : (s >= 55 ? "var(--warn)" : "var(--bad)"));
  const cliAction = (cmd, label="Copy CLI") => `
    <div class="cli-bar">
      <span class="code-cmd">${esc(cmd)}</span>
      <button class="btn sm copy-cli-btn" type="button" data-cli="${esc(cmd)}">${esc(label)}</button>
    </div>`;

  async function copyText(text, btn) {
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
      } else {
        const ta = document.createElement("textarea");
        ta.value = text;
        ta.style.position = "fixed";
        ta.style.opacity = "0";
        document.body.appendChild(ta);
        ta.select();
        if (!document.execCommand("copy")) throw new Error("copy rejected");
        document.body.removeChild(ta);
      }
      if (btn) {
        const old = btn.textContent;
        btn.textContent = "Copied!";
        btn.classList.add("copied");
        setTimeout(() => { btn.textContent = old; btn.classList.remove("copied"); }, 1400);
      }
    } catch (_) {
      if (btn) { const old = btn.textContent; btn.textContent = "Copy failed";
        setTimeout(() => { btn.textContent = old; }, 1600); }
    }
  }

  function renderGauge(score) {
    const svg = document.getElementById("hs-gauge");
    const r = 44, c = 2 * Math.PI * r;
    if (score === null || score === undefined || Number.isNaN(Number(score))) {
      svg.innerHTML = `<circle cx="56" cy="56" r="${r}" fill="none" stroke="rgba(255,255,255,0.08)" stroke-width="10" />
        <text x="56" y="54" text-anchor="middle" fill="var(--muted)" font-size="15" font-weight="700">unavailable</text>
        <text x="56" y="72" text-anchor="middle" fill="var(--muted)" font-size="11">no health score</text>`;
      return;
    }
    const pct = Math.max(0, Math.min(100, Number(score)));
    const dash = (pct / 100) * c;
    const col = scoreCol(pct);
    svg.innerHTML = `
      <circle cx="56" cy="56" r="${r}" fill="none" stroke="rgba(255,255,255,0.08)" stroke-width="10" />
      <circle cx="56" cy="56" r="${r}" fill="none" stroke="${col}" stroke-width="10"
        stroke-dasharray="${dash} ${c}" stroke-linecap="round" transform="rotate(-90 56 56)" />
      <text x="56" y="54" text-anchor="middle" fill="var(--text)" font-size="24" font-weight="700">${pct}</text>
      <text x="56" y="72" text-anchor="middle" fill="var(--muted)" font-size="11">/ 100</text>
    `;
  }

  function renderSpark(svgId, points, color, unit) {
    const svg = document.getElementById(svgId);
    const w = 520, h = 138, pad = 16;
    svg.setAttribute("viewBox", `0 0 ${w} ${h}`);
    const vals = points.filter(v => v !== null && v !== undefined && !Number.isNaN(Number(v))).map(Number);
    if (vals.length < 2) {
      svg.innerHTML = `<text x="50%" y="52%" text-anchor="middle" fill="var(--muted)" font-size="12">Need >= 2 SQLite snapshots (run sysopt --collect)</text>`;
      return;
    }
    const minV = Math.min(...vals), maxV = Math.max(...vals);
    const span = (maxV - minV) || 1;
    const coords = vals.map((v, i) => {
      const x = pad + (i * (w - pad * 2)) / (vals.length - 1);
      const y = h - pad - ((v - minV) / span) * (h - pad * 2);
      return [x, y];
    });
    const poly = coords.map(p => p.join(",")).join(" ");
    const area = `${pad},${h - pad} ${poly} ${w - pad},${h - pad}`;
    svg.innerHTML = `
      <polygon points="${area}" fill="${color}" fill-opacity="0.14"></polygon>
      <polyline points="${poly}" fill="none" stroke="${color}" stroke-width="2.4" stroke-linejoin="round"></polyline>
      <text x="${pad}" y="13" fill="var(--muted)" font-size="11">min ${minV.toFixed(1)}${unit} &bull; max ${maxV.toFixed(1)}${unit} &bull; latest ${vals[vals.length-1].toFixed(1)}${unit}</text>
    `;
  }

  function kindPill(kind) {
    const cls = kind === "observed" ? "good" : (kind === "estimated" ? "warn" : "bad");
    return `<span class="pill ${cls}">${esc(kind || "unavailable")}</span>`;
  }
  function labelledKv(label, item, suffix="") {
    if (!item || item.value === null || item.value === undefined) {
      return kv(label, "unavailable" + (item && item.reason ? " — " + item.reason : ""));
    }
    return `<div class="row-kv"><span>${esc(label)}</span><span class="mono">${esc(item.value)}${esc(suffix)} ${kindPill(item.kind)}</span></div>`;
  }
  function renderAdaptive() {
    const el = document.getElementById("ov-adaptive");
    if (!el) return;
    const a = DATA.adaptive || {};
    const wl = a.workload || {};
    const preds = a.predictions || {};
    const mods = (a.modules || {}).modules || [];
    const predRows = Object.keys(preds).map(k => {
      const p = preds[k] || {};
      if (p.kind !== "estimated") return kv("Prediction: " + k, "unavailable — " + (p.reason || "insufficient history"));
      const eta = p.days_until_full != null ? ` • ~${p.days_until_full} days until full`
        : (p.eta_hours_to_20pct != null ? ` • ~${p.eta_hours_to_20pct}h to 20%` : "");
      return `<div class="row-kv"><span>Prediction: ${esc(k)}</span><span class="mono">slope ${esc(p.slope_per_hour)}${esc(p.unit)}/h${esc(eta)} • confidence ${esc(p.confidence)} (${esc(p.sample_count)} samples) ${kindPill("estimated")}</span></div>`;
    }).join("");
    const graphRows = Object.keys(a.graphs || {}).map(k => {
      const g = a.graphs[k] || {};
      return `<div class="row-kv"><span>History: ${esc(k)}</span><span class="mono">${g.sample_count ? esc(g.sample_count) + " samples • latest " + esc(g.latest) + esc(g.unit) : "unavailable — no samples"} ${kindPill(g.kind)}</span></div>`;
    }).join("");
    const moduleStateLabel = m => {
      if (m.key !== "dup_clean") return m.state;
      if (m.state === "eligible") return "evaluation allowed";
      if (m.state === "on") return (m.kind === "estimated" ? "default on" : "configured on") + "; effective policy unverified";
      return m.state;
    };
    const modRows = mods.map(m =>
      `<div class="row-kv"><span>${esc(m.label)}<div class="kpi-sub">${esc(m.disabled_reason || "Read-only in dashboard")}</div></span><span class="mono">${esc(moduleStateLabel(m))} ${kindPill(m.kind)} <button class="btn sm" type="button" disabled title="${esc(m.disabled_reason)}" aria-label="Toggle ${esc(m.label)} unavailable: ${esc(m.disabled_reason || "read-only")}">Toggle</button></span></div>`
    ).join("");
    const dup = a.duplicates || {};
    const undo = a.undo_center || {};
    const sec = a.security_alerts || {};
    const exact = a.duplicate_stage_evidence || {};
    const receipt = exact.receipt || {};
    const reasons = {
      no_exact_plan: "No exact copies entered the staging plan.",
      first_evaluation: "First evaluation only; nothing moved.",
      report_only: "Report only; nothing moved.",
      safety_gate: "Staging blocked by the safety gate.",
      journal_not_ready: "An existing staging journal or its safety could not be verified.",
      journal_prepare_failed: "Staging could not start: journal preparation failed.",
      entries_not_staged: "Planned entries did not clear staging. No files were staged.",
      postcheck_failed_recovery_pending: "Post-check failed; recovery confirmation is pending.",
      stage_move_unresolved: "A staging attempt is unresolved.",
      final_journal_unconfirmed: "Staging was observed, but the final journal is unconfirmed.",
      journal_verified: "The stage journal was verified at this evaluation."
    };
    const observed = receipt.scan_observations || [];
    let coverage = "Not recorded for this evaluation.";
    if (observed.includes("home_list_unavailable")) coverage = "Not scanned: the home directory could not be listed.";
    else if (observed.includes("walk_deadline")) coverage = "Partial: traversal stopped at its time limit.";
    else if (observed.includes("walk_returned")) coverage = observed.includes("read_error_seen")
      ? "Partial: some entries could not be read." : "Traversal returned; this is not proof of full coverage.";
    if (observed.includes("walk_deadline") && observed.includes("read_error_seen")) coverage += " Some entries also could not be read.";
    if (observed.includes("hash_unavailable")) coverage += " Some same-size files could not be checked for exact content.";
    const countBytes = (n, b) => n + (n === 1 ? " file" : " files") + " / " + Number(b).toLocaleString() + " bytes";
    const stagePanel = '<section id="exact-duplicate-stage" aria-label="Exact-duplicate cleanup evidence">' +
      kv("Exact-duplicate cleanup", exact.kind === "observed" ? reasons[receipt.reason] : "Last evaluation unavailable") +
      kv("Checks before staging", "Permission only lets Orbit evaluate a plan. It checks both copies, their identity and content, and signs of file use.") +
      kv("File-use limit", "A quiet check cannot establish that a file is unused. This panel records plans and staging evidence, not proof that a move was safe.") +
      (exact.kind === "observed" ?
        kv("Last evaluated", new Date(receipt.epoch * 1000).toLocaleString() + " (" + exact.age + " at snapshot)") +
        kv("Evidence source", exact.origin === "current_cycle" ? "Current cycle snapshot (status record not read back)" : "Retained local record") +
        kv("Scan scope", "Eligible, non-hidden home folders only. Direct files in the home folder, project trees and configured exclusions are outside this walk.") +
        kv("Scan coverage", coverage) +
        kv("Exact-copy plan", countBytes(receipt.planned_files, receipt.planned_bytes)) +
        kv("Journal-verified staging", receipt.committed_files == null ? "Unconfirmed" : countBytes(receipt.committed_files, receipt.committed_bytes)) +
        (receipt.observed_uncommitted_files ? kv("Observed before journal confirmation", countBytes(receipt.observed_uncommitted_files, receipt.observed_uncommitted_bytes)) : "") +
        (receipt.reported_skips ? kv("Reported skips", receipt.reported_skips) : "") +
        (receipt.undo_batch ? kv("Historical undo batch", receipt.undo_batch + " (current restore readiness not verified)") : "") +
        (receipt.marker_cleanup_pending ? kv("Journal marker cleanup", "Still unconfirmed at that evaluation") : "") : "") +
      kv("Disk space gained", "Not measured. Moving files to same-volume Trash is staging, not removal.") + "</section>";
    el.innerHTML =
      `<div class="row-kv"><span>Workload</span><span class="mono">${esc(wl.workload || "unknown")} • confidence ${esc(wl.confidence || "none")} ${kindPill(wl.kind)}</span></div>` +
      ((wl.evidence || []).length ? `<div class="kpi-sub">${esc((wl.evidence || []).join("; "))}</div>` : "") +
      predRows + graphRows +
      kv("Security alerts open", sec.open_count != null ? String(sec.open_count) : "unavailable") +
      (dup.groups != null ? kv("Duplicate groups", String(dup.groups)) : "") +
      (undo.total_items != null ? kv("Supplied undo inventory", `${undo.total_items} items • ${fmtBytes(undo.total_bytes || 0)}`) : "") +
      stagePanel +
      labelledKv("GPU utilisation", (a.health || {}).gpu_utilisation) +
      labelledKv("Per-app bandwidth", (a.health || {}).per_app_bandwidth) +
      `<div class="kpi-sub" style="margin-top:8px;">Modules (read-only here; change config to toggle)</div>` + modRows;
  }

  function renderAll() {
    const s = DATA.snapshot || {};
    const h = DATA.history || {};
    const tel = s.telemetry || {};
    const mem = tel.memory || {};
    const cpu = tel.cpu || {};
    const cpuUse = s.cpu_usage || {};
    const disk = tel.disk || {};
    const diskIo = tel.disk_io || {};
    const pwr = tel.power || {};
    const sysload = tel.sysload || {};
    const hs = s.health_score || { total: null, grade: "unavailable", categories: {} };
    const sto = s.storage || {};
    const pdet = s.battery_detail || {};
    const sec = s.security || {};
    const priv = s.privacy || {};
    const srv = s.services || {};
    const dev = s.developer || {};
    const dck = s.docker || {};
    const pgd = s.postgres || {};
    const procs = s.processes || {};
    const preds = s.predictions || {};
    const fcast = s.forecast || {};
    const disp = s.display || {};
    const periph = s.peripherals || {};
    const sw = s.sleep_wake || {};
    const boot = s.boot || {};
    const net = s.network || {};
    const apps = s.applications || {};
    const compat = s.compatibility || {};
    const bkp = s.backups || {};
    const inc = s.incidents || {};
    const tl = s.timeline || {};
    const twin = s.twin || {};
    const gov = s.governor || {};
    const eff = s.effectiveness || {};
    const alerts = s.alerts || [];
    const approvals = s.approvals || [];
    const plugins = s.plugins || {};

    const openAlerts = alerts.filter(a => a.status === "open").length;
    const pendApp = approvals.filter(a => a.status === "pending").length;
    const activeProf = gov.active_profile || null;

    const loadTxt = [cpu.load_1m, cpu.load_5m, cpu.load_15m].map(v => v == null ? UNAVAIL : Number(v).toFixed(2)).join("/");
    document.getElementById("hdr-meta").textContent = `sysopt ${s.version ? "v" + s.version : "version unavailable"} • ${tel.timestamp || s.timestamp || "timestamp unavailable"} • Load ${loadTxt}`;
    document.getElementById("profile-pill").textContent = "Profile: " + showV(activeProf);

    // Sidebar badges
    document.getElementById("bdg-overview").textContent = hs.total == null ? "—" : `${hs.total}/100`;
    document.getElementById("bdg-resources").textContent = `${mem.free_pct ?? "—"}%`;
    document.getElementById("bdg-processes").textContent = `${procs.total_coalitions ?? "—"}`;
    document.getElementById("bdg-storage").textContent = `${disk.avail_gib ?? "—"}G`;
    document.getElementById("bdg-battery").textContent = `${pwr.battery_pct ?? "—"}%`;
    document.getElementById("bdg-display").textContent = `${disp.display_count ?? "—"}d`;
    document.getElementById("bdg-sleep").textContent = `${(sw.stats || {}).dark_wake_count ?? "—"}dw`;
    document.getElementById("bdg-network").textContent = `${net.primary_interface || "—"}`;
    document.getElementById("bdg-security").textContent = `${(sec.integrity || {}).drift_count ?? "—"}d`;
    document.getElementById("bdg-privacy").textContent = `${(priv.dotfiles || {}).issue_count ?? "—"}i`;
    document.getElementById("bdg-apps").textContent = `${apps.total_apps ?? "—"}`;
    document.getElementById("bdg-dev").textContent = dck.running == null ? "VM:—" : (dck.running ? "VM:UP" : "VM:OFF");
    document.getElementById("bdg-backups").textContent = `${(bkp.config_backups || {}).count ?? "—"}`;
    document.getElementById("bdg-incidents").textContent = `${inc.total_reports ?? "—"}`;
    document.getElementById("bdg-timeline").textContent = `${(tl.events || []).length}`;
    document.getElementById("bdg-forecast").textContent = fcast.status === "ready" ? "OLS" : (fcast.status ? "WAIT" : "—");
    document.getElementById("bdg-gov").textContent = showV(activeProf);
    const opsBadge = document.getElementById("bdg-ops");
    opsBadge.textContent = `${openAlerts}/${pendApp}`;
    opsBadge.className = "badge" + (openAlerts > 0 ? " hot" : "");

    // 1. Overview
    renderGauge(hs.total);
    const gradePill = document.getElementById("hs-grade-pill");
    gradePill.textContent = hs.grade;
    gradePill.className = "pill " + (hs.total == null ? "warn" : (hs.total >= 75 ? "good" : (hs.total >= 55 ? "warn" : "bad")));
    const catNames = {resources:"Resources", storage:"Storage", battery_thermal:"Battery/Therm", security:"Security", services_dev:"Services/Dev"};
    document.getElementById("hs-cats").innerHTML = Object.entries(hs.categories || {}).map(([k, c]) => {
      const pct = Math.round((c.score / Math.max(1, c.max)) * 100);
      return `<div style="margin-bottom:5px;">
        <div style="display:flex;justify-content:space-between;font-size:11.5px;"><span>${esc(catNames[k] || k)}</span><span class="mono">${c.score}/${c.max}</span></div>
        <div class="bar-track" style="height:5px;margin:2px 0;"><div class="bar-fill" style="width:${pct}%;background:${scoreCol(pct)};"></div></div>
      </div>`;
    }).join("");

    document.getElementById("cpu-cores-lbl").textContent = cpu.hw_ncpu == null ? "cores unavailable" : `${cpu.hw_ncpu} cores (${showV(cpu.p_cores)}P+${showV(cpu.e_cores)}E)`;
    document.getElementById("ram-kpi").textContent = `${mem.free_pct ?? "—"}% free RAM`;
    const cpuBusy = cpuUse.busy_pct !== null && cpuUse.busy_pct !== undefined ? `${cpuUse.busy_pct}% CPU busy` : "CPU sampling";
    document.getElementById("ram-sub").textContent = `${showV(mem.total_gib, " GiB")} • Pressure: ${showV(mem.vm_pressure_label)} • Swap: ${showV(mem.swap_used)} • ${cpuBusy}`;
    document.getElementById("ram-bar").style.width = mem.free_pct == null ? "0%" : Math.max(0, 100 - mem.free_pct) + "%";
    const vmb = (mem.vm_stat || {}).bytes || {};
    document.getElementById("vm-breakdown").innerHTML =
      kv("Active / Wired", `${fmtBytes(vmb.active)} / ${fmtBytes(vmb.wired)}`) +
      kv("Compressed / Purgeable", `${fmtBytes(vmb.compressor_occupied)} / ${fmtBytes(vmb.purgeable)}`);

    document.getElementById("disk-mount-lbl").textContent = disk.mount || "mount unavailable";
    document.getElementById("disk-kpi").textContent = `${disk.avail_gib ?? "—"} GiB free`;
    document.getElementById("disk-sub").textContent = `${showV(disk.capacity_pct, "% used")} • Reclaimable: ${sto.total_reclaimable_human || UNAVAIL}`;
    document.getElementById("disk-bar").style.width = disk.capacity_pct == null ? "0%" : disk.capacity_pct + "%";
    document.getElementById("pwr-summary").innerHTML =
      kv("Battery", `${pwr.batt_log_tag || "—"} (${pwr.battery_state || "—"}) • Health ${pdet.effective_health_pct ?? "—"}%`) +
      kv("Thermal / Cycles", `${sysload.thermal || "—"} (${sysload.thermal_state_label || "—"}) • ${pdet.cycle_count ?? "—"} cycles`);

    document.getElementById("ov-procs-body").innerHTML = (procs.top_coalitions || []).slice(0, 8).map(p => `
      <tr><td>${esc(p.name)}</td><td><span class="pill">${esc(p.category)}</span></td><td class="mono">${p.procs}</td>
      <td class="mono">${Number(p.phys_footprint_mb || 0).toFixed(1)} MiB</td><td class="mono">${Number(p.rss_mb || 0).toFixed(1)} MiB</td><td class="mono">${cpuPct(p.cpu_pct)}</td></tr>
    `).join("");

    const guard = s.ram_guard_decisions || {};
    const guardTime = Number.isInteger(guard.epoch) ? new Date(guard.epoch*1000).toLocaleString() : UNAVAIL;
    const follow = guard.followup || {};
    const followLabel = {recorded_pids_absent:"Original tracked processes absent (not an entire-app or memory-gain measurement).",
      matching_process_seen:"Matching app process observed; original process continuity not established.", exit_unverified:"Exit could not be verified."};
    document.getElementById("ram-guard-decisions").innerHTML = kv("Last evaluated tick", guardTime) +
      kv("Evidence at snapshot creation", guard.status || "unavailable") + kv("Evidence source", guard.source || "unavailable") + kv("Configured guard", guard.configured_mode || UNAVAIL) + kv("Allowlist at the last tick",guard.allowlist || UNAVAIL) +
      (guard.current_pause ? kv("Action pause at snapshot creation",guard.current_pause) : "") +
      (guard.rows || []).map(r=>kv(r.app, r.explanation + ((r.details || []).length ? " ("+r.details.join(", ")+")" : ""))).join("") +
      (follow.app ? kv("Previous request: " + follow.app, followLabel[follow.state] || UNAVAIL) : "");
    const post = sec.posture || {};
    document.getElementById("ov-srv-sec").innerHTML =
      kv("LaunchAgent", (srv.launch_agent || {}).loaded == null ? UNAVAIL : (srv.launch_agent.loaded ? `loaded (runs=${showV(srv.launch_agent.runs)})` : "not loaded")) +
      kv("Colima VM", (srv.colima || {}).running == null ? UNAVAIL : (srv.colima.running ? `running (${showV(srv.colima.containers_running)} containers)` : "stopped")) +
      kv("Postgres 5432", (srv.postgres || {}).healthy == null ? UNAVAIL : (srv.postgres.healthy ? "listening" : "not listening")) +
      kv("SIP / GK / FW / FV", `${showBool(post.sip_enabled)} / ${showBool(post.gatekeeper_enabled)} / ${showBool(post.firewall_enabled)} / ${showBool(post.filevault_enabled)}`) +
      kv("Network / Flows", `${net.primary_interface || UNAVAIL} • ${showV((net.flows || {}).external_flow_count)} external`) +
      kv("M3 Governor", `${((s.governor_m3 || {}).state) || UNAVAIL} (mode=${((s.governor_m3 || {}).governor_mode) || UNAVAIL})`) +
      kv("M5 App Advisories", Array.isArray((s.app_policies || {}).advisories) ? `${s.app_policies.advisories.length} advisory-only alert(s)` : UNAVAIL) +
      kv("Alerts / Approvals", `${Array.isArray(s.alerts) ? openAlerts + " open" : UNAVAIL} / ${Array.isArray(s.approvals) ? pendApp + " pending" : UNAVAIL}`) +
      kv("Backups / Reports", `${showV((bkp.config_backups || {}).verified_count)} verified of ${showV((bkp.config_backups || {}).count)} / ${showV(inc.total_reports)} diag`);

    const corrPairs = ((fcast.correlations || {}).pairs) || [];
    document.getElementById("ov-corr").innerHTML = corrPairs.map(cp => `
      <div class="rec-card">
        <div style="display:flex;justify-content:space-between;gap:8px;">
          <strong>${esc(cp.title)}</strong>
          <span class="pill">${esc(cp.strength)}</span>
        </div>
        <div class="kpi-sub" style="margin-top:4px;">${esc(cp.finding)}</div>
      </div>
    `).join("") || "<div class='kpi-sub'>Run sysopt --collect to populate correlation history.</div>";
    renderAdaptive();

    // 2. Resources & Disk I/O
    const cpuBaseline = cpuUse.baseline_status === "not_earlier" ? "Unavailable — stored baseline not earlier than sample" :
      (cpuUse.baseline_status === "timestamp_unverified" ? "Unavailable — CPU timestamp unverified" :
      (cpuUse.source === "sqlite_baseline" && Number.isInteger(cpuUse.baseline_age_seconds) ?
        `Stored baseline (age ${cpuUse.baseline_age_seconds}s)` : showV(cpuUse.source)));
    document.getElementById("perf-cpu-meta").innerHTML =
      kv("User / Sys / Idle", `${cpuPct(cpuUse.user_pct)} / ${cpuPct(cpuUse.sys_pct)} / ${cpuPct(cpuUse.idle_pct)}`) +
      kv("Load Avg (1/5/15m)", loadTxt) +
      kv("Baseline Source", cpuBaseline);
    document.getElementById("perf-cores").innerHTML = (Array.isArray(cpuUse.cores) ? cpuUse.cores : []).filter(c => c && Number.isInteger(c.core)).map(c => {
      const bp = c.busy_pct;
      const known = Number.isFinite(bp) && bp >= 0 && bp <= 100;
      return `<div style="margin-bottom:5px;"><div style="display:flex;justify-content:space-between;font-size:11.5px;"><span>Core ${c.core}</span><span class="mono">${known ? bp.toFixed(1) + "%" : UNAVAIL}</span></div>
        ${known ? `<div class="bar-track" style="height:5px;margin:2px 0;"><div class="bar-fill" style="width:${bp}%;background:var(--accent-2);"></div></div>` : ""}</div>`;
    }).join("") || "<div class='kpi-sub'>Per-core CPU evidence unavailable</div>";
    const vmp = (mem.vm_stat || {}).pages || {};
    document.getElementById("res-vm-pages").innerHTML =
      kv("Page Size", (mem.vm_stat || {}).page_size ? `${mem.vm_stat.page_size} B (observed)` : "unavailable") +
      kv("Active / Inactive", `${fmtBytes(vmb.active)} / ${fmtBytes(vmb.inactive)}`) +
      kv("Wired / Anonymous", `${fmtBytes(vmb.wired)} / ${fmtBytes(vmb.anonymous)}`) +
      kv("Compressor Stored/Occ", `${fmtBytes(vmb.compressor_stored)} / ${fmtBytes(vmb.compressor_occupied)}`) +
      kv("Pageins / Pageouts", `${showV(vmp.pageins)} / ${showV(vmp.pageouts)}`) +
      kv("Swapins / Swapouts", `${showV(vmp.swapins)} / ${showV(vmp.swapouts)}`);
    const dioD = diskIo.delta || {};
    document.getElementById("res-disk-io").innerHTML = diskIo.available ? (
      kv("Drivers Tracked", String(diskIo.driver_count || 0)) +
      kv("Cumulative Read / Write", `${fmtBytes(diskIo.read_bytes)} / ${fmtBytes(diskIo.write_bytes)}`) +
      kv("Cumulative Ops (R/W)", `${diskIo.read_ops} / ${diskIo.write_ops}`) +
      kv("Avg Latency (R/W)", `${diskIo.avg_read_latency_ms} ms / ${diskIo.avg_write_latency_ms} ms`) +
      kv("Errors / Retries", `${diskIo.total_errors} / ${(diskIo.read_retries || 0) + (diskIo.write_retries || 0)}`) +
      kv("Delta Rate (R / W)", diskIo.delta_available ? `${fmtBytes(dioD.read_bytes_per_sec)}/s / ${fmtBytes(dioD.write_bytes_per_sec)}/s` : "Needs 2nd sample")
    ) : "<div class='kpi-sub'>IOBlockStorageDriver unavailable</div>";

    // 3. Processes
    renderProcTable();
    document.getElementById("proc-io-energy").innerHTML =
      `<div class="kpi-sub" style="margin-bottom:6px;">Top Logical Disk Writes (Mach rusage)</div>` +
      ((procs.top_io || []).slice(0, 6).map(x => kv(x.name, `${x.logical_writes_mb} MiB writes (${x.pageins} pageins)`)).join("") || "<div class='kpi-sub'>None recorded</div>") +
      `<div class="kpi-sub" style="margin:10px 0 6px;">Top Billed Energy Coalitions</div>` +
      ((procs.top_energy || []).slice(0, 6).map(x => kv(x.name, `energy=${x.billed_energy}, CPU=${cpuPct(x.cpu_pct)}`)).join("") || "<div class='kpi-sub'>None recorded</div>");
    const runCpu = procs.runaway_cpu || {};
    const cpuEvidence = DATA.runaway_cpu_evidence || {};
    const observedCpu = cpuEvidence.status === "observed";
    const orphans = observedCpu && Array.isArray(procs.orphan_candidates) ? procs.orphan_candidates : [];
    document.getElementById("proc-runaway-orphans").innerHTML =
      kv("CPU process census", observedCpu ? "Observed at snapshot" : (cpuEvidence.status === "partial" ? "Incomplete — totals unavailable" : UNAVAIL)) +
      kv("Runaway Processes (>=90% CPU)", showV(cpuEvidence.count)) +
      kv("Runaway Coalitions (>=200% CPU)", showV(cpuEvidence.coalition_count)) +
      (observedCpu && Array.isArray(runCpu.processes) ? runCpu.processes.slice(0, 5).map(p => kv(`PID ${p.pid} (${p.name})`, `${p.cpu_pct}% CPU, ${p.phys_footprint_mb} MiB${p.protected ? " [protected]" : ""}`)).join("") : "") +
      kv("Allowlisted Orphans (ppid=1)", observedCpu ? String(orphans.length) : UNAVAIL) +
      orphans.slice(0, 5).map(o => kv(`PID ${o.pid}`, o.command)).join("");

    // 4. Storage
    const ckb = sto.caches_kb || {};
    document.getElementById("sto-caches").innerHTML =
      kv("Total Safely Reclaimable", sto.total_reclaimable_human || UNAVAIL) +
      kv("npm _cacache", ckb.npm_cacache == null ? UNAVAIL : fmtBytes(ckb.npm_cacache * 1024)) +
      kv("~/.cache", ckb.dot_cache == null ? UNAVAIL : fmtBytes(ckb.dot_cache * 1024)) +
      kv("uv cache", ckb.uv_cache == null ? UNAVAIL : fmtBytes(ckb.uv_cache * 1024)) +
      kv("bun cache", ckb.bun_cache == null ? UNAVAIL : fmtBytes(ckb.bun_cache * 1024)) +
      kv("pnpm store", ckb.pnpm_store == null ? UNAVAIL : fmtBytes(ckb.pnpm_store * 1024)) +
      kv("~/Library/Caches (readable)", ckb.library_caches_readable == null ? UNAVAIL : fmtBytes(ckb.library_caches_readable * 1024)) +
      kv("~/Library/Logs (reclaimable / total)", `${fmtBytes(sto.library_logs_reclaimable_bytes)} / ${fmtBytes(sto.library_logs_bytes)}`) +
      kv("TCC Skipped Dirs", showV(sto.tcc_denied_count));
    const eco = sto.ecosystem_caches || {};
    const pb = sto.protected_bytes || {};
    document.getElementById("sto-protected").innerHTML =
      kv("ms-playwright [protected]", ckb.protected_ms_playwright == null ? UNAVAIL : fmtBytes(ckb.protected_ms_playwright * 1024)) +
      kv("colima cache [protected]", ckb.protected_colima_cache == null ? UNAVAIL : fmtBytes(ckb.protected_colima_cache * 1024)) +
      kv("~/.colima VM disk [protected]", fmtBytes(pb.colima_vm_disk)) +
      kv("~/.local/pgdata [protected]", fmtBytes(pb.pgdata)) +
      kv("Antigravity / Cursor logs [protected]", `${fmtBytes(pb.antigravity_logs)} / ${fmtBytes(pb.cursor_logs)}`) +
      kv("Xcode DerivedData", (eco.xcode_derived_data || {}).installed ? eco.xcode_derived_data.disk_human : "not installed") +
      kv("Yarn Cache", (eco.yarn || {}).installed ? eco.yarn.disk_human : "not installed") +
      kv("Homebrew Cache", (eco.homebrew || {}).installed ? eco.homebrew.disk_human : "not installed");
    const snapsInfo = sto.snapshots || {};
    document.getElementById("sto-top-snaps").innerHTML =
      kv("Time Machine / Root APFS Snapshots", `${snapsInfo.tm_count ?? "—"} / ${snapsInfo.root_apfs_snapshots_count ?? "—"}`) +
      (sto.top_library_caches || []).slice(0, 10).map(x => kv(x.name + (x.protected ? " [protected]" : ""), x.disk_human)).join("");

    // 5. Battery & Thermal
    const ioreg = pdet.ioreg || {};
    document.getElementById("bat-detail").innerHTML =
      kv("Charge / State", `${pwr.battery_pct ?? "—"}% (${pwr.battery_state || "—"})`) +
      kv("Calibrated Health", `${pdet.effective_health_pct ?? "—"}% (${pdet.health_status || "—"})`) +
      kv("Cycle Count", String(pdet.cycle_count ?? "—")) +
      kv("Design / Nominal / RawMax", `${ioreg.design_capacity_mah ?? "—"} / ${ioreg.nominal_capacity_mah ?? "—"} / ${ioreg.raw_max_capacity_mah ?? "—"} mAh`) +
      kv("Voltage / Amperage / Power", `${ioreg.voltage_mv ?? "—"} mV / ${ioreg.amperage_ma ?? "—"} mA / ${pdet.power_watts ?? "—"} W`);
    const asserts = (pdet.assertions || {}).preventing_sleep || [];
    document.getElementById("therm-detail").innerHTML =
      kv("sysload Thermal / Combined", `${sysload.thermal || "—"} / ${sysload.combined || "—"}`) +
      kv("NSProcessInfo thermalState", `${sysload.thermal_state_label || "—"} (${sysload.thermal_state ?? "—"})`) +
      kv("Low Power Mode", showV(pwr.low_power_mode)) +
      `<div class="kpi-sub" style="margin:8px 0 4px;">Active Sleep Assertions (${asserts.length})</div>` +
      (asserts.slice(0, 6).map(a => kv(`${a.process} (${a.pid})`, `${a.assertion} [${a.duration}]`)).join("") || "<div class='kpi-sub'>None</div>");

    // 6. Display & Peripherals
    document.getElementById("disp-detail").innerHTML =
      kv("Data Source", disp.source || "unavailable") +
      (disp.gpus || []).map(g => kv(`GPU: ${g.name}`, `${showV(g.cores)} cores (${g.metal_support || "Metal support unavailable"})`)).join("") +
      (disp.displays || []).map(d => kv(`Display: ${d.name}`, `${d.resolution || d.pixels || UNAVAIL} (${d.connection_type || "connection unavailable"}, online=${showV(d.online)})`)).join("");
    const ssd = periph.storage_smart || {};
    const nvme = ssd.nvme_smart || {};
    document.getElementById("ssd-detail").innerHTML = ssd.available ? (
      kv("Device / Model", `${showV(ssd.device)} (${ssd.model || "model unavailable"})`) +
      kv("SMART Status", ssd.smart_status || "Unknown") +
      kv("Total Size / Bus", `${fmtBytes(ssd.total_size_bytes)} (${ssd.bus_protocol || "bus unavailable"})`) +
      kv("NVMe % Used / Spare", `${nvme.percentage_used ?? "n/a"}% / ${nvme.available_spare ?? "n/a"}%`) +
      kv("Power-On Hours / Unsafe Shutdowns", `${nvme.power_on_hours ?? "n/a"}h / ${nvme.unsafe_shutdowns ?? "n/a"}`)
    ) : "<div class='kpi-sub'>SSD SMART unavailable</div>";
    const bt = periph.bluetooth || {};
    document.getElementById("periph-detail").innerHTML =
      kv("USB Devices", `${periph.usb_count ?? 0}` + ((periph.usb_devices || []).length ? ": " + periph.usb_devices.map(u => u.name).join(", ") : " (none)")) +
      kv("Bluetooth Connected", `${bt.connected_count ?? 0} of ${(bt.devices || []).length} paired`) +
      (bt.devices || []).slice(0, 6).map(d => kv(`BT: ${d.name}`, `${d.connected ? "connected" : "disconnected"}${d.battery_pct ? " (" + d.battery_pct + ")" : ""}`)).join("") +
      `<div class="kpi-sub" style="margin:8px 0 4px;">Audio Endpoints (${periph.audio_count ?? 0})</div>` +
      (periph.audio_devices || []).slice(0, 6).map(a => kv(a.name || "Audio", `in=${a.input_channels} out=${a.output_channels} ${a.sample_rate || ""}Hz${a.default_output ? " [default out]" : ""}${a.default_input ? " [default in]" : ""}`)).join("");

    // 7. Sleep/Wake & Boot
    const swStats = sw.stats || {};
    const swLog = sw.log_analysis || {};
    const sleepEvidence = DATA.sleep_wake_evidence || {};
    const logCounts = sleepEvidence.logged_counts;
    const endpoints = sleepEvidence.battery_endpoint_windows || [];
    const last = endpoints[endpoints.length - 1];
    const logCountNote = sleepEvidence.log_count_source === "legacy_log_counts_only" ? " (legacy count only)" : "";
    document.getElementById("sw-summary").innerHTML =
      kv("Logged Sleep / DarkWake / Wake", logCounts ? `${logCounts.sleeps} / ${logCounts.dark_wakes} / ${logCounts.user_wakes}${logCountNote}` : UNAVAIL) +
      kv("Comparable battery endpoint change", last ? `${last.change_pct_points > 0 ? "+" : ""}${last.change_pct_points} percentage points (${last.start_pct}% to ${last.end_pct}%; ${endpoints.length} retained logged battery pair${endpoints.length === 1 ? "" : "s"})` : UNAVAIL) +
      kv("DarkWake-attributed battery impact", "Unavailable — endpoints do not measure energy or establish cause") +
      kv("Separate pmset Sleep / DarkWake / Wake counters", `${showV(swStats.sleep_count)} / ${showV(swStats.dark_wake_count)} / ${showV(swStats.user_wake_count)}`) +
      Object.entries(swLog.dark_wake_reasons || {}).slice(0, 5).map(([k, v]) => kv("DarkWake reason", `${k} (${v}x)`)).join("");
    document.getElementById("boot-summary").innerHTML =
      kv("Current Boot Time", boot.boottime_iso || "—") +
      kv("Uptime", boot.uptime_human || "—") +
      kv("Reboots / Shutdowns (wtmp)", `${boot.reboot_count ?? 0} / ${boot.shutdown_count ?? 0}`) +
      kv("Unclean Reboots Suspected", String((boot.unclean_reboots_suspected || []).length)) +
      (boot.recent_events || []).slice(0, 6).map(b => kv(b.kind, b.timestamp_text)).join("");
    document.getElementById("sw-events").innerHTML =
      (swLog.events || []).slice(-12).reverse().map(e => kv(`${e.timestamp} [${e.kind}]`, `${e.power_source || "—"} ${e.charge_pct != null ? e.charge_pct + "%" : ""} — ${e.reason}`)).join("") || "<div class='kpi-sub'>No sleep/wake events parsed</div>";

    // 8. Network
    const dr = net.default_route || {};
    const wifi = net.wifi_summary || {};
    const dns = net.dns || {};
    const prx = net.proxy || {};
    document.getElementById("net-summary").innerHTML =
      (wifi.redacted_fields && wifi.redacted_fields.length ? `<div class="note-warn">TCC Note: ${esc(wifi.tcc_note || "SSID/BSSID redacted by macOS Location Services")}</div>` : "") +
      kv("Primary Interface / Gateway", `${net.primary_interface || "—"} / ${dr.gateway || "—"}`) +
      kv("SSID / Security", `${wifi.ssid || "—"} / ${wifi.security || "—"}`) +
      kv("DNS Nameservers", (dns.primary_nameservers || []).join(", ") || "—") +
      kv("Proxy Active", String(prx.proxy_active ?? false)) +
      kv("External Flows / Capture", `${showV((net.flows || {}).external_flow_count)} / ${net.packet_capture || "disabled"}`);
    document.getElementById("net-ifaces-body").innerHTML = (net.interfaces || []).map(i => `
      <tr>
        <td class="mono">${esc(i.iface)}</td>
        <td><span class="pill ${i.status === "active" ? "good" : ""}">${esc(i.status)}</span></td>
        <td class="mono">${esc(i.mtu)}</td>
        <td>${i.private_mac_active ? "<span class='pill info'>Private</span>" : "HW"}</td>
        <td class="mono">${esc(i.rx_human)}</td>
        <td class="mono">${esc(i.tx_human)}</td>
        <td class="mono">${i.rx_errors == null || i.tx_errors == null ? UNAVAIL : i.rx_errors + i.tx_errors}</td>
      </tr>
    `).join("");
    renderNetFlows();

    // 9. Security
    document.getElementById("sec-posture").innerHTML =
      kv("SIP / Gatekeeper", `${showBool(post.sip_enabled, "Enabled", "Disabled")} / ${showBool(post.gatekeeper_enabled, "Enabled", "Disabled")}`) +
      kv("Firewall / FileVault", `${showBool(post.firewall_enabled, "Enabled", "Disabled")} / ${showBool(post.filevault_enabled, "On", "Off (advisory)")}`) +
      kv("Permission Issues", showV((sec.permissions || {}).issue_count)) +
      kv("Baseline Status", sec.baseline_initialized == null ? UNAVAIL : (sec.baseline_initialized ? `Active (${showV((sec.integrity || {}).monitored_count)} files)` : "Uninitialized")) +
      kv("Integrity Drift", showV((sec.integrity || {}).drift_count)) +
      cliAction("sysopt --security --accept-baseline", "Copy Accept-Baseline CLI");
    renderSecNet();
    const pItems = (sec.persistence || {}).plist_items || [];
    document.getElementById("sec-persist").innerHTML =
      kv("User LaunchAgents / System Items", `${(sec.persistence || {}).user_agents_count ?? 0} / ${(sec.persistence || {}).system_items_count ?? 0}`) +
      pItems.slice(0, 12).map(p => kv(p.subject || p.label || p.path, `${p.scope || "user"}`)).join("");

    // 10. Privacy
    const ssh = priv.ssh || {};
    const fwSt = priv.firewall_stealth || {};
    const shr = priv.sharing || {};
    const syms = priv.symlinks || {};
    document.getElementById("priv-ssh-share").innerHTML =
      kv("~/.ssh Mode / Keys", `${ssh.dir_mode || "missing"} / ${ssh.private_keys_checked ?? 0} keys (issues=${(ssh.issues || []).length})`) +
      kv("ssh-add Agent", `${ssh.agent_status || "—"} (${ssh.agent_identities_count ?? 0} identities)`) +
      kv("Firewall Stealth Mode", fwSt.enabled ? "Enabled" : `Off (${fwSt.detail || ""})`) +
      kv("AirDrop Discoverable", String(shr.airdrop_discoverable_mode || "—")) +
      kv("sysopt / orbit Symlinks", `${(syms.sysopt || {}).status || "—"} / ${(syms.orbit || {}).status || "—"}`) +
      kv("External Outbound Flows", `${(priv.outbound_flows || {}).external_flows_count ?? 0} (${(priv.outbound_flows || {}).unique_remote_hosts_count ?? 0} unique hosts)`);
    const dotf = priv.dotfiles || {};
    const tccb = priv.tcc_boundaries || {};
    document.getElementById("priv-dotfiles-tcc").innerHTML =
      `<div class="note-banner">${esc(tccb.tcc_db_note || "TCC.db intentionally untouched")}</div>` +
      kv("Dotfiles Checked / Issues", `${dotf.checked_count ?? 0} / ${dotf.issue_count ?? 0}`) +
      (dotf.items || []).slice(0, 10).map(d => kv(d.path, `${d.mode || "symlink"} (${d.secure ? "ok" : d.issue})`)).join("");

    // 11. Applications & Rosetta
    const ros = compat.rosetta || apps.rosetta || {};
    const ccnt = compat.compat_counts || apps.compat_counts || {};
    document.getElementById("apps-summary").innerHTML =
      kv("Total .app Bundles", String(apps.total_apps ?? 0)) +
      kv("Apple Silicon Ready", `${compat.apple_silicon_ready_pct ?? "—"}%`) +
      kv("Native / Universal", `${ccnt.apple_silicon_native ?? 0} / ${ccnt.universal ?? 0}`) +
      kv("Rosetta-Only / Legacy", `${ccnt.rosetta_only ?? 0} / ${ccnt.legacy_unsupported ?? 0}`) +
      kv("oahd Running / Translated", `${ros.oahd_running ?? false} / ${ros.current_proc_translated ?? 0}`) +
      kv("Rosetta Binaries Present", String(ros.rosetta_binaries_present ?? false));
    renderAppsTable();

    // 12. Developer, Docker & Postgres
    const dCfg = dck.colima_config || {};
    document.getElementById("dev-docker").innerHTML =
      kv("Colima VM State", dck.running == null ? UNAVAIL : (dck.running ? `RUNNING (${showV(dck.containers_running)} containers)` : "STOPPED")) +
      kv("Idle Guard / Limit", `${showV(dck.idle_seconds, "s")} / ${showV(dck.idle_limit, "s")} (${dck.idle_limit_source || "source unavailable"})`) +
      kv("Active Docker Cmds", String(dck.active_docker_cmds ?? 0)) +
      kv("Colima Spec", dCfg.present ? `${showV(dCfg.cpu)} vCPU, ${showV(dCfg.memory)} GiB, ${dCfg.vmType || UNAVAIL}/${dCfg.arch || UNAVAIL}` : "missing") +
      kv("Images / Volumes", dck.running ? `${dck.images_count} / ${dck.volumes_count}` : "n/a while stopped");
    const pgCl = pgd.cluster || {};
    document.getElementById("dev-postgres").innerHTML =
      kv("Postgres 5432", pgd.healthy == null ? UNAVAIL : (pgd.healthy ? "HEALTHY (listening)" : "DOWN")) +
      kv("Cluster Version", showV(pgCl.version)) +
      kv("pg_isready", pgd.pg_isready || "—") +
      kv("pgdata Disk / pglogs >10M", `${fmtBytes(pgCl.pgdata_disk_bytes)} / ${showV(pgCl.oversized_logs_count)}`) +
      kv("psql Query", `${pgd.psql_query_ok ? "OK" : (pgd.psql_note || "stopped")} (conns=${pgd.total_connections ?? 0})`) +
      (pgd.databases || []).slice(0, 5).map(db => kv(`DB: ${db.name}`, fmtBytes(db.size_bytes))).join("");
    const repo = dev.repo_health || {};
    document.getElementById("srv-detail").innerHTML =
      kv("LaunchAgent", `${(srv.launch_agent || {}).state || "—"} (${(srv.launch_agent || {}).spawn_type || "—"})`) +
      kv("Runs / Last Exit", `${(srv.launch_agent || {}).runs ?? 0} / ${(srv.launch_agent || {}).last_exit_code ?? "—"}`) +
      kv("Clean env -i PATH", dev.clean_env_zsh_ok ? "OK" : "Failed") +
      kv("Tracked Git Repo Status", repo.exists ? (repo.clean ? "Clean" : `${repo.dirty_count} dirty`) : "N/A") +
      kv("Git fsmonitor", repo.fsmonitor_daemon || "unknown");
    renderDevTools();

    // 13. Backups
    const cfgB = bkp.config_backups || {};
    const tm = bkp.time_machine || {};
    document.getElementById("bkp-configs").innerHTML =
      kv("Snapshots / Verified", `${cfgB.count ?? 0} / ${cfgB.verified_count ?? 0}`) +
      kv("Recoverable", String(bkp.recoverable ?? false)) +
      (cfgB.snapshots || []).slice(0, 6).map(sn => `
        <div class="rec-card">
          <div style="display:flex;justify-content:space-between;">
            <strong class="mono">${esc(sn.backup_id)}</strong>
            <span class="pill ${sn.verified ? "good" : "bad"}">${sn.verified ? "SHA-256 OK" : "FAILED"}</span>
          </div>
          <div class="kpi-sub">${esc(sn.created_at)} • ${sn.item_count} items • reason=${esc(sn.reason)}</div>
          ${cliAction(`sysopt --rollback ${sn.backup_id} --dry-run`, "Copy Dry-Run Rollback")}
        </div>
      `).join("") +
      cliAction("sysopt --backup --reason manual", "Copy New Backup CLI");
    document.getElementById("bkp-tm").innerHTML =
      kv("TM Destinations Configured", String(tm.destinations_configured ?? false)) +
      kv("TM Running", String(tm.running ?? false)) +
      kv("TM Latest Backup", tm.latest_backup || `${tm.latest_backup_status || "unavailable"} (${tm.latest_backup_note || "none"})`) +
      kv("Local APFS Snapshots", String(tm.local_snapshot_count ?? 0));

    // 14. Incidents
    document.getElementById("inc-evidence").innerHTML =
      (inc.observed_evidence || []).slice(0, 10).map(e => kv(`[${e.kind}] ${e.timestamp}`, e.fact)).join("") || "<div class='kpi-sub'>No crash or anomaly evidence observed</div>";
    document.getElementById("inc-hypotheses").innerHTML =
      (inc.repeated_failures || []).map(rf => kv(`Repeated: ${rf.subject}`, `${rf.count}x ${rf.kind}`)).join("") +
      (inc.hypotheses || []).map(hy => `
        <div class="rec-card">
          <div><strong>${esc(hy.subject)}</strong> <span class="pill">${esc(hy.confidence)}</span></div>
          <div class="kpi-sub">Basis: ${esc(hy.basis)}</div>
          <div style="font-size:12px;margin-top:4px;">${esc(hy.hypothesis)}</div>
        </div>
      `).join("") || "<div class='kpi-sub'>No repeated failures or diagnostic hypotheses.</div>";
    renderIncidentsTable();

    // 15. Timeline
    const domSel = document.getElementById("tl-domain-filter");
    const curDom = domSel.value;
    const doms = Array.from(new Set((tl.events || []).map(e => e.domain))).sort();
    domSel.innerHTML = `<option value="all">All Domains</option>` + doms.map(d => `<option value="${esc(d)}">${esc(d)}</option>`).join("");
    if (doms.includes(curDom)) domSel.value = curDom;
    renderTimelineTable();

    // 16. Forecast & Twin
    const hor = fcast.horizons || {};
    document.getElementById("pred-summary").innerHTML =
      kv("Forecast Gate Status", `${fcast.status || preds.status || "insufficient_data"} (${fcast.sample_count ?? preds.sample_count ?? 0}/${fcast.min_samples ?? 6} samples, ${Math.round((fcast.span_seconds || 0)/60)}m span)`) +
      kv("Disk Horizon", `${(hor.disk || {}).status || UNAVAIL} (${showV((hor.disk || {}).mib_per_day, " MiB/d")}, 7d=${showV((hor.disk || {}).projected_7d_avail_gib, " GiB")})`) +
      kv("Cache / Swap Horizon", `cache ${showV((hor.cache || {}).mib_per_day, " MiB/d")} | swap ${showV((hor.swap || {}).mb_per_hour, " MiB/h")}`) +
      kv("RAM / Battery Horizon", `RAM ${showV((hor.ram || {}).pct_per_hour, "%/h")} | Batt ${(hor.battery || {}).status || UNAVAIL}`) +
      kv("Sustained RSS Leaks", `${(fcast.rss_leaks || preds.rss_leaks || []).length} flagged`);
    const histTel = h.telemetry || [];
    renderSpark("chart-ram", histTel.map(r => r.free_pct), "#34d399", "%");
    renderSpark("chart-cpu", histTel.map(r => (r.cpu_user_pct !== null && r.cpu_sys_pct !== null) ? (r.cpu_user_pct + r.cpu_sys_pct) : null), "#38bdf8", "%");
    renderSpark("chart-disk", histTel.map(r => r.disk_avail_bytes ? r.disk_avail_bytes / 1073741824 : null), "#818cf8", "G");
    renderSpark("chart-batt", histTel.map(r => r.battery_pct), "#fbbf24", "%");

    document.getElementById("ft-correlations").innerHTML =
      `<div class="note-banner">${esc(fcast.correlation_disclaimer || "Observed statistical/telemetry associations only; correlation != causation.")}</div>` +
      corrPairs.map(cp => `
        <div class="rec-card">
          <div style="display:flex;justify-content:space-between;"><strong>${esc(cp.title)}</strong><span class="pill">${esc(cp.strength)}</span></div>
          <div style="font-size:12px;margin-top:4px;">${esc(cp.finding)}</div>
          <div class="kpi-sub">${esc(cp.causation_note)}</div>
        </div>
      `).join("");

    const blines = Object.values(twin.baselines || {});
    document.getElementById("twin-baselines").innerHTML =
      kv("Twin Ready / Samples", `${showV(twin.ready)} / ${showV(twin.sample_count)} (${twin.baseline_source || UNAVAIL})`) +
      blines.slice(0, 8).map(b => kv(b.metric_key, `p50=${b.p50} p90=${b.p90} [${b.min_val}..${b.max_val}]`)).join("");
    const dg = twin.dependency_graph || {};
    document.getElementById("twin-graph").innerHTML =
      (dg.nodes || []).map(n => kv(`${n.label} [${n.state}]`, n.metric)).join("") +
      `<div class="kpi-sub" style="margin-top:8px;">Coupling Edges (${(dg.edges || []).length})</div>` +
      (dg.edges || []).slice(0, 5).map(e => kv(`${e.from} -> ${e.to}`, e.effect)).join("");

    // 17. Governor & Self-Heal
    const allProfs = gov.available_profiles || [];
    const gm3 = s.governor_m3 || {};
    const m3Tr = (gm3.transitions || []).slice(0, 5).map(t => `<div class="kpi-sub mono">${esc(t.from_mode)} -> ${esc(t.to_mode)} (${esc(t.reason)})</div>`).join("");
    document.getElementById("gov-profiles").innerHTML =
      kv("M3 Governor State", `${gm3.state || UNAVAIL} (smoothness_first=${showV(gm3.smoothness_first)}, deferred=${Array.isArray(gm3.deferred_tasks) ? gm3.deferred_tasks.length : UNAVAIL})`) +
      m3Tr +
      kv("Active Profile / Mode", `${showV(activeProf)} (${gov.mode || UNAVAIL}, idle=${showV(gov.idle_seconds, "s")})`) +
      kv("Runtime / Database", showV(gov.consistency)) +
      kv("Live Recommendation", `${((gov.recommended || {}).profile) || UNAVAIL} — ${((gov.recommended || {}).reason) || UNAVAIL}`) +
      allProfs.map(pr => `
        <div class="rec-card">
          <div style="display:flex;justify-content:space-between;">
            <strong>${esc(pr.name)} ${pr.name === activeProf ? "(Active)" : ""}</strong>
            <span class="mono">idle=${pr.idle_seconds}s</span>
          </div>
          <div class="kpi-sub">${esc(pr.description)}</div>
          ${cliAction(`sysopt --profile ${pr.name}`, "Copy Set-Profile CLI")}
        </div>
      `).join("");
    document.getElementById("gov-effectiveness").innerHTML =
      kv("Logged Executions", String(eff.total_entries ?? 0)) +
      kv("Total Reclaimed / Avg Time", `${eff.total_bytes_reclaimed_human || UNAVAIL} / ${showV(eff.avg_elapsed_ms, " ms")}`) +
      (eff.entries || []).slice(0, 8).map(e => `
        <div class="rec-card">
          <div style="display:flex;justify-content:space-between;"><strong>${esc(e.rule_id)}</strong><span class="mono">${esc(e.ts_iso)}</span></div>
          <div class="kpi-sub">${esc(e.delta_summary)}</div>
        </div>
      `).join("") || "<div class='kpi-sub'>No effectiveness entries recorded yet (run sysopt --self-heal or --clean).</div>";

    document.getElementById("rec-list").innerHTML = (s.recommendations || []).map(r => `
      <div class="rec-card">
        <div style="display:flex;justify-content:space-between;align-items:center;">
          <strong>${esc(r.title)}</strong>
          <span class="pill ${r.priority === "high" ? "bad" : (r.priority === "medium" ? "warn" : "good")}">${esc(r.priority)} • risk:${esc(r.risk)}</span>
        </div>
        <div class="kpi-sub" style="margin-top:4px;">${esc(r.detail)} &bull; Potential effect (not measured): ${esc(r.estimated_savings)}</div>
        ${cliAction(r.command, "Copy Command")}
      </div>
    `).join("") || "<div class='kpi-sub'>No recommendations for this snapshot.</div>";

    // 18. Alerts, Approvals, Plugins & Copilot
    renderAlerts();
    document.getElementById("ops-approvals").innerHTML = approvals.map(a => `
      <div class="rec-card">
        <div style="display:flex;justify-content:space-between;">
          <strong>#${a.id} [Class ${esc(a.risk_class)}] ${esc(a.title)}</strong>
          <span class="pill ${a.status === "pending" ? "warn" : (a.status === "executed" || a.status === "approved" ? "good" : "bad")}">${esc(a.status)}</span>
        </div>
        <div class="kpi-sub">${esc(a.reason)}</div>
        ${a.status === "pending" ? cliAction(`sysopt --approvals --approve ${a.id}`, "Copy Approve CLI") + cliAction(`sysopt --approvals --reject ${a.id}`, "Copy Reject CLI") : `<div class="kpi-sub">Note: ${esc(a.decision_note || "—")}</div>`}
      </div>
    `).join("") || "<div class='kpi-sub'>No Class B proposals queued in SQLite approvals.</div>";

    document.getElementById("ops-plugins").innerHTML =
      kv("Plugins Dir / Safe", `${plugins.plugins_dir || UNAVAIL} (exists=${showV(plugins.exists)}, safe=${showV(plugins.dir_safe)})`) +
      kv("Valid / Rejected", `${showV(plugins.valid_count)} / ${showV(plugins.rejected_count)}`) +
      (plugins.plugins || []).map(p => kv(p.id, `${p.valid ? "VALID READ_ONLY" : "REJECTED: " + (p.errors || []).join("; ")}`)).join("") +
      "<div class='kpi-sub' style='margin-top:6px;'>Only READ_ONLY plugins owned by current UID without 0o022 write bits are permitted.</div>";
  }

  function renderProcTable() {
    const q = (document.getElementById("proc-filter").value || "").toLowerCase();
    const list = ((DATA.snapshot.processes || {}).top_coalitions || []).filter(p =>
      !q || String(p.name).toLowerCase().includes(q) || String(p.category).toLowerCase().includes(q)
    );
    list.sort((a, b) => {
      const av = a[procSort.key], bv = b[procSort.key];
      if (typeof av === "string") return av.localeCompare(String(bv)) * procSort.dir;
      return ((Number(av) || 0) - (Number(bv) || 0)) * procSort.dir;
    });
    document.getElementById("all-procs-body").innerHTML = list.length ? list.map(p => `
      <tr>
        <td>${esc(p.name)}</td><td><span class="pill">${esc(p.category)}</span></td>
        <td class="mono">${p.procs}</td><td class="mono">${Number(p.phys_footprint_mb || 0).toFixed(1)}</td>
        <td class="mono">${Number(p.rss_mb || 0).toFixed(1)}</td><td class="mono">${Number(p.logical_writes_mb || 0).toFixed(1)}</td>
        <td class="mono">${p.billed_energy ?? 0}</td><td class="mono">${cpuPct(p.cpu_pct)}</td>
      </tr>
    `).join("") : "<tr><td colspan='8' class='kpi-sub'>No process coalitions in snapshot / matching filter</td></tr>";
  }

  function renderNetFlows() {
    const q = (document.getElementById("net-flow-filter").value || "").toLowerCase();
    const flows = (((DATA.snapshot.network || {}).flows || {}).top_flows || []).filter(f =>
      !q || [f.process, f.state, f.local_addr, f.foreign_addr, f.proto].some(v => String(v || "").toLowerCase().includes(q))
    );
    document.getElementById("net-flows-body").innerHTML = flows.map(f => `
      <tr>
        <td class="mono">${esc(f.proto)}</td><td class="mono">${esc(f.local_addr)}</td>
        <td class="mono">${esc(f.foreign_addr)}</td><td><span class="pill ${f.external ? "info" : ""}">${esc(f.state)}</span></td>
        <td>${esc(f.process)} (${showV(f.pid)})</td><td class="mono">${fmtBytes(f.rx_bytes)}</td><td class="mono">${fmtBytes(f.tx_bytes)}</td>
      </tr>
    `).join("") || "<tr><td colspan='7' class='kpi-sub'>No matching flows</td></tr>";
  }

  function renderSecNet() {
    const q = (document.getElementById("sec-net-filter").value || "").toLowerCase();
    const listeners = (((DATA.snapshot.security || {}).network || {}).listeners || []).filter(n =>
      !q || [n.process, n.local_addr, n.proto, n.pid].some(v => String(v || "").toLowerCase().includes(q))
    );
    document.getElementById("sec-net-body").innerHTML = listeners.length ? listeners.slice(0, 40).map(n => `
      <tr><td class="mono">${esc(n.proto)}</td><td class="mono">${esc(n.local_addr)}</td><td>${esc(n.process)}</td><td class="mono">${n.pid}</td>
      <td><span class="pill ${n.wildcard ? "warn" : "good"}">${n.wildcard ? "wildcard" : (n.loopback ? "loopback" : "bound")}</span></td></tr>
    `).join("") : "<tr><td colspan='5' class='kpi-sub'>No listening sockets in snapshot / matching filter</td></tr>";
  }

  function renderAppsTable() {
    const q = (document.getElementById("apps-filter").value || "").toLowerCase();
    const cls = document.getElementById("apps-compat-filter").value;
    const apps = ((DATA.snapshot.applications || {}).apps || []).filter(a => {
      if (cls !== "all" && a.compat_class !== cls) return false;
      return !q || [a.name, a.bundle_id, a.path].some(v => String(v || "").toLowerCase().includes(q));
    });
    document.getElementById("apps-body").innerHTML = apps.length ? apps.map(a => `
      <tr>
        <td>${esc(a.name)}</td><td class="mono">${esc(a.version || "—")}</td>
        <td class="mono">${esc((a.archs || []).join(",") || "—")}</td>
        <td><span class="pill ${a.rosetta_only ? "warn" : "good"}">${esc(a.compat_class)}</span></td>
        <td class="mono">${esc(a.bundle_id || "—")}</td>
      </tr>
    `).join("") : "<tr><td colspan='5' class='kpi-sub'>No applications in snapshot / matching filter</td></tr>";
  }

  function renderDevTools() {
    const q = (document.getElementById("dev-filter").value || "").toLowerCase();
    const tools = ((DATA.snapshot.developer || {}).tools || []).filter(t =>
      !q || String(t.name).toLowerCase().includes(q) || String(t.path).toLowerCase().includes(q)
    );
    document.getElementById("dev-tools-body").innerHTML = tools.length ? tools.map(t => `
      <tr><td class="mono">${esc(t.name)}</td><td><span class="pill ${t.present ? "good" : ""}">${t.present ? "present" : "missing"}</span></td>
      <td class="mono">${esc(t.version || "—")}</td><td class="mono">${esc(t.path || "—")}</td></tr>
    `).join("") : "<tr><td colspan='4' class='kpi-sub'>No toolchain rows in snapshot / matching filter</td></tr>";
  }

  function renderIncidentsTable() {
    const q = (document.getElementById("inc-filter").value || "").toLowerCase();
    const reps = ((DATA.snapshot.incidents || {}).reports || []).filter(r =>
      !q || [r.subject, r.kind, r.summary, r.scope].some(v => String(v || "").toLowerCase().includes(q))
    );
    document.getElementById("inc-body").innerHTML = reps.map(r => `
      <tr><td class="mono">${esc(r.ts_iso)}</td><td>${esc(r.scope)}</td><td><span class="pill">${esc(r.kind)}</span></td>
      <td>${esc(r.subject)}</td><td>${esc(r.summary)}</td></tr>
    `).join("") || "<tr><td colspan='5' class='kpi-sub'>No matching diagnostic reports</td></tr>";
  }

  function renderTimelineTable() {
    const dom = document.getElementById("tl-domain-filter").value;
    const q = (document.getElementById("tl-text-filter").value || "").toLowerCase();
    const evs = ((DATA.snapshot.timeline || {}).events || []).filter(e => {
      if (dom !== "all" && e.domain !== dom) return false;
      return !q || [e.domain, e.kind, e.summary, e.source_table].some(v => String(v || "").toLowerCase().includes(q));
    });
    document.getElementById("tl-body").innerHTML = evs.map(e => `
      <tr><td class="mono">${esc(e.ts_iso)}</td><td><span class="pill">${esc(e.domain)}</span></td>
      <td>${esc(e.severity)}</td><td class="mono">${esc(e.source_table)}</td><td>${esc(e.summary)}</td></tr>
    `).join("") || "<tr><td colspan='5' class='kpi-sub'>No matching timeline events</td></tr>";
  }

  function renderAlerts() {
    const st = document.getElementById("alert-status-filter").value;
    const list = (DATA.snapshot.alerts || []).filter(a => st === "all" || a.status === st);
    document.getElementById("ops-alerts").innerHTML = list.map(a => `
      <div class="rec-card">
        <div style="display:flex;justify-content:space-between;">
          <strong>#${a.id} [${esc(a.domain)}] ${esc(a.title)}</strong>
          <span class="pill ${a.status === "open" ? "bad" : (a.status === "acked" ? "warn" : "good")}">${esc(a.severity)} • ${esc(a.status)}</span>
        </div>
        <div class="kpi-sub">${esc(a.ts_iso)} • rule=${esc(a.rule_id)}</div>
        ${a.status !== "resolved" ? cliAction(`sysopt --alerts --ack ${a.id}`, "Copy Ack CLI") + cliAction(`sysopt --alerts --resolve ${a.id}`, "Copy Resolve CLI") : ""}
      </div>
    `).join("") || "<div class='kpi-sub'>No alerts matching filter.</div>";
  }

  function offlineSimulate(sc) {
    const s = DATA.snapshot || {};
    const tel = s.telemetry || {};
    const mem = tel.memory || {};
    const disk = tel.disk || {};
    const cpu = tel.cpu || {};
    const pdet = s.battery_detail || {};
    const KNOWN = ["docker_up","colima_4cpu_4gb","browser_tabs_plus_20","xcode_build","on_battery_eco","cleanup_deep","idle_all_dev"];
    if (!KNOWN.includes(sc)) return { ok: false, error: "Unknown/custom scenario unavailable offline — open via sysopt --serve for the server simulator" };
    if (mem.free_pct == null || mem.total_gib == null || disk.avail_gib == null || cpu.load_1m == null)
      return { ok: false, error: "Projection unavailable — snapshot is missing RAM/disk/load baseline" };
    const freePct = Number(mem.free_pct);
    const totalMb = Number(mem.total_gib) * 1024;
    let dRam = 0, dDisk = 0, dLoad = 0, dWatt = 0, note = "Estimated offline projection using fixed assumed deltas (not measured)";
    if (sc === "docker_up") { dRam = (s.colima || {}).running ? 0 : 1536; dDisk = 0.25; dLoad = 0.45; dWatt = 3.5; }
    else if (sc === "colima_4cpu_4gb") { dRam = (s.colima || {}).running ? 2048 : 4096; dDisk = 0.5; dLoad = 1.2; dWatt = 5.5; }
    else if (sc === "browser_tabs_plus_20") { dRam = 1800; dLoad = 0.65; dWatt = 1.8; }
    else if (sc === "xcode_build") { dRam = 3072; dDisk = 2.5; dLoad = 4.5; dWatt = 12.0; }
    else if (sc === "on_battery_eco") { dRam = (s.colima || {}).running ? -1024 : 0; dWatt = -2.5; }
    else if (sc === "cleanup_deep") { dDisk = -Number(((s.storage || {}).total_reclaimable_bytes || 0) / 1073741824); }
    else if (sc === "idle_all_dev") { dRam = (s.colima || {}).running ? -1536 : -128; dWatt = -3.0; }
    const projFree = Math.max(0, Math.min(100, (((freePct / 100) * totalMb - dRam) * 100) / totalMb)).toFixed(1);
    const projDisk = Math.max(0, Number(disk.avail_gib || 0) - dDisk).toFixed(2);
    const projLoad = Math.max(0, Number(cpu.load_1m || 0) + dLoad).toFixed(2);
    const projWatt = pdet.power_watts == null ? UNAVAIL : Math.max(0, Math.abs(Number(pdet.power_watts)) + dWatt).toFixed(2);
    return { ok: true, scenario: sc, side_effects: "none (offline JS estimate)", projected: { free_pct: projFree, disk_avail_gib: projDisk, load_1m: projLoad, power_watts: projWatt }, notes: [note, `Assumed deltas: RAM ${dRam} MiB, disk ${dDisk} GiB, load ${dLoad}, power ${dWatt} W`] };
  }

  async function runWhatIf() {
    const custom = (document.getElementById("whatif-custom").value || "").trim();
    const sc = custom || document.getElementById("whatif-select").value;
    let res = null;
    if (window.location.protocol.startsWith("http")) {
      try {
        const r = await fetch("/api/what-if?scenario=" + encodeURIComponent(sc));
        res = await r.json();
        if (!r.ok && !(res && res.error)) res = { ok: false, error: "What-if request failed: HTTP " + r.status };
      } catch (err) {
        res = offlineSimulate(sc);
        if (res.ok) res.notes = ["Server unreachable — offline estimate shown"].concat(res.notes || []);
      }
    }
    if (!res) res = offlineSimulate(sc);
    const el = document.getElementById("whatif-output");
    if (!res.ok) {
      el.innerHTML = `<div class="note-warn">${esc(res.error || "Unknown scenario")}</div>`;
      return;
    }
    const p = res.projected || {};
    el.innerHTML =
      kv("Scenario", `${res.scenario} (${res.side_effects})`) +
      kv("Projected Free RAM", `${p.free_pct}%`) +
      kv("Projected APFS Free", `${p.disk_avail_gib} GiB`) +
      kv("Projected Load / Power", `${p.load_1m} / ${p.power_watts} W`) +
      (p.health_score !== undefined ? kv("Projected Health Score", `${p.health_score}/100`) : "") +
      (res.risk_assessment || res.notes || []).map(n => `<div class="kpi-sub">&bull; ${esc(n)}</div>`).join("");
  }

  function offlineCopilot(q) {
    const s = DATA.snapshot || {};
    const low = (q || "").toLowerCase();
    const hs = s.health_score || {};
    const mem = (s.telemetry || {}).memory || {};
    const sto = s.storage || {};
    const top = ((s.processes || {}).top_coalitions || [])[0] || {};
    let ans = `System Health is ${showV(hs.total, "/100")} (${showV(hs.grade)}). Free RAM ${showV(mem.free_pct, "%")} (${showV(mem.vm_pressure_label)}), reclaimable ${sto.total_reclaimable_human || UNAVAIL}.`;
    let cmds = ["sysopt --health", `sysopt --copilot --ask ${JSON.stringify(q)}`];
    if (low.includes("ram") || low.includes("memory")) {
      ans = `RAM is ${showV(mem.free_pct, "%")} free (${showV(mem.vm_pressure_label)}, swap ${showV(mem.swap_used)}). Top coalition: ${top.name || UNAVAIL} (${showV(top.phys_footprint_mb, " MiB")}).`;
      cmds = ["sysopt --performance", "sysopt --twin --what-if idle_all_dev"];
    } else if (low.includes("docker") || low.includes("colima")) {
      const col = s.colima || {};
      ans = col.running == null ? "Colima/Docker state unavailable in snapshot."
        : (col.running ? `Colima/Docker is running (${showV(col.containers_running)} containers, active_cmds=${showV(col.active_docker_cmds)}).` : "Colima/Docker VM is stopped.");
      cmds = ["sysopt --docker", "sysopt --services"];
    } else if (low.includes("disk") || low.includes("recover") || low.includes("space")) {
      ans = `Safely reclaimable caches/logs: ${sto.total_reclaimable_human || UNAVAIL}.`;
      cmds = ["sysopt --storage", "sysopt --clean --dry-run"];
    } else if (low.includes("backup")) {
      const b = s.backups || {};
      ans = `SHA-256 config backups: ${showV((b.config_backups || {}).count)} (recoverable=${showV(b.recoverable)}); Time Machine configured=${showV((b.time_machine || {}).destinations_configured)}.`;
      cmds = ["sysopt --backups"];
    } else if (low.includes("crash") || low.includes("incident")) {
      const inc = s.incidents || {};
      ans = `DiagnosticReports scanned: ${showV(inc.total_reports)}.`;
      cmds = ["sysopt --incidents"];
    }
    return { question: q, mode: "offline_snapshot_js", confidence: null, safety_tier: "READ_ONLY", answer: ans, evidence: [{ source: "embedded_snapshot", timestamp: s.timestamp, value: ans }], commands: cmds };
  }

  async function askCopilot(qText) {
    const q = (qText || document.getElementById("copilot-input").value || "").trim() || "Is my system healthy?";
    document.getElementById("copilot-input").value = q;
    let res = null;
    if (window.location.protocol.startsWith("http")) {
      try {
        const r = await fetch("/api/copilot?q=" + encodeURIComponent(q));
        if (r.ok) res = await r.json();
      } catch (_) {}
    }
    if (!res) res = offlineCopilot(q);
    document.getElementById("copilot-output").innerHTML = `
      <div class="rec-card">
        <div style="display:flex;justify-content:space-between;gap:8px;">
          <strong>${esc(res.question)}</strong>
          <span class="pill ${res.confidence == null ? "warn" : "good"}">${esc(res.mode)} • conf=${res.confidence == null ? "unavailable (offline snapshot answer)" : esc(res.confidence)} • ${esc(res.safety_tier || UNAVAIL)}</span>
        </div>
        <div style="margin:6px 0;font-size:13px;">${esc(res.answer)}</div>
        <div class="kpi-sub">Evidence:</div>
        ${(res.evidence || []).map(ev => `<div class="mono" style="font-size:11.5px;">&bull; [${esc(ev.source)}] ${esc(ev.value)} (${esc(ev.timestamp)})</div>`).join("")}
        ${(res.commands || []).slice(0, 3).map(c => cliAction(c, "Copy CLI")).join("")}
      </div>
    `;
  }

  function buildMarkdownReport() {
    const s = DATA.snapshot || {};
    const tel = s.telemetry || {};
    const hs = s.health_score || {};
    const mem = tel.memory || {};
    const disk = tel.disk || {};
    const sec = (s.security || {}).posture || {};
    const lines = [
      `# ORBIT System Report (sysopt ${s.version ? "v" + s.version : "version unavailable"})`,
      `- Timestamp: ${s.timestamp || "—"}`,
      `- Health Score: **${showV(hs.total, "/100")} (${showV(hs.grade)})**`,
      `- Memory: ${mem.free_pct ?? "—"}% free of ${mem.total_gib ?? "—"} GiB (Pressure: ${mem.vm_pressure_label || "—"}, Swap: ${mem.swap_used || "—"})`,
      `- APFS Disk: ${showV(disk.avail_gib, " GiB free")} (${showV(disk.capacity_pct, "% used")}), Reclaimable: ${(s.storage || {}).total_reclaimable_human || UNAVAIL}`,
      `- Security: SIP=${showV(sec.sip_enabled)}, Gatekeeper=${showV(sec.gatekeeper_enabled)}, Firewall=${showV(sec.firewall_enabled)}, FileVault=${showV(sec.filevault_enabled)}`,
      `- Applications: ${showV((s.applications || {}).total_apps)} total (${showV((s.compatibility || {}).rosetta_only_count)} Rosetta-only)`,
      `- Incidents: ${showV((s.incidents || {}).total_reports)} diagnostic reports`,
      `- Alerts: ${(s.alerts || []).filter(a => a.status === "open").length} open | Pending Approvals: ${(s.approvals || []).filter(a => a.status === "pending").length}`,
      ``,
      `## Top Recommendations`,
      ...(s.recommendations || []).map(r => `- **[${r.priority}]** ${r.title} (${r.detail}) — \\`${r.command}\\``),
    ];
    return lines.join("\\n") + "\\n";
  }

  function downloadFile(filename, mime, content) {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url; a.download = filename; a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  document.getElementById("tabs").addEventListener("click", (ev) => {
    const btn = ev.target.closest(".tab");
    if (!btn) return;
    document.querySelectorAll(".tab").forEach(t => t.classList.remove("active"));
    document.querySelectorAll(".panel").forEach(p => p.classList.remove("active"));
    btn.classList.add("active");
    document.querySelectorAll(".tab").forEach(x => x.setAttribute("aria-pressed", x === btn ? "true" : "false"));
    const panel = document.getElementById("panel-" + btn.dataset.tab);
    if (panel) panel.classList.add("active");
  });

  document.getElementById("nav-filter").addEventListener("input", (ev) => {
    const q = (ev.target.value || "").toLowerCase();
    document.querySelectorAll("#tabs .tab").forEach(btn => {
      btn.style.display = (!q || btn.textContent.toLowerCase().includes(q)) ? "flex" : "none";
    });
    document.querySelectorAll("#tabs .nav-grp").forEach(g => { g.style.display = q ? "none" : ""; });
  });

  document.addEventListener("click", (ev) => {
    const cp = ev.target.closest(".copy-cli-btn");
    if (cp) { copyText(cp.dataset.cli || "", cp); return; }
    const pre = ev.target.closest(".copilot-preset");
    if (pre) { askCopilot(pre.dataset.q || ""); }
  });

  document.getElementById("proc-filter").addEventListener("input", renderProcTable);
  document.getElementById("net-flow-filter").addEventListener("input", renderNetFlows);
  document.getElementById("sec-net-filter").addEventListener("input", renderSecNet);
  document.getElementById("apps-filter").addEventListener("input", renderAppsTable);
  document.getElementById("apps-compat-filter").addEventListener("change", renderAppsTable);
  document.getElementById("dev-filter").addEventListener("input", renderDevTools);
  document.getElementById("inc-filter").addEventListener("input", renderIncidentsTable);
  document.getElementById("tl-domain-filter").addEventListener("change", renderTimelineTable);
  document.getElementById("tl-text-filter").addEventListener("input", renderTimelineTable);
  document.getElementById("alert-status-filter").addEventListener("change", renderAlerts);
  document.getElementById("whatif-run-btn").addEventListener("click", runWhatIf);
  document.getElementById("copilot-ask-btn").addEventListener("click", () => askCopilot());
  document.getElementById("copilot-input").addEventListener("keydown", (ev) => { if (ev.key === "Enter") askCopilot(); });

  const procSortHeaders = document.querySelectorAll("#panel-processes th[data-sort]");
  procSortHeaders.forEach(th => {
    // Native button activation bubbles here; clicks on header padding still work.
    th.addEventListener("click", () => {
      const k = th.dataset.sort;
      procSort.dir = procSort.key === k ? -procSort.dir : -1;
      procSort.key = k;
      procSortHeaders.forEach(header => {
        if (header === th) header.setAttribute("aria-sort", procSort.dir === 1 ? "ascending" : "descending");
        else header.removeAttribute("aria-sort");
      });
      renderProcTable();
    });
  });

  document.getElementById("theme-btn").addEventListener("click", () => {
    const cur = document.documentElement.getAttribute("data-theme");
    const nxt = cur === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", nxt);
    try { localStorage.setItem("orbit-dashboard-theme", nxt); } catch (_) {}
  });
  try {
    const savedTheme = localStorage.getItem("orbit-dashboard-theme");
    if (savedTheme === "light" || savedTheme === "dark") {
      document.documentElement.setAttribute("data-theme", savedTheme);
    }
  } catch (_) {}

  document.getElementById("export-json-btn").addEventListener("click", () => {
    downloadFile("sysopt-orbit-snapshot.json", "application/json", JSON.stringify(DATA.snapshot, null, 2));
  });
  document.getElementById("export-md-btn").addEventListener("click", () => {
    downloadFile("sysopt-orbit-report.md", "text/markdown;charset=utf-8", buildMarkdownReport());
  });

  renderAll();
  runWhatIf();
  if (!window.location.protocol.startsWith("http")) {
    // Freshness is computed from the embedded generation/snapshot
    // epoch, never assumed: an old dashboard.html must say so.
    const lp0 = document.getElementById("live-pill");
    const meta = DATA.dashboard_meta || {};
    const dataEpoch = meta.snapshot_epoch != null ? meta.snapshot_epoch
      : meta.generated_epoch;
    const ts0 = (DATA.snapshot.telemetry || {}).timestamp || DATA.snapshot.timestamp;
    const pausedTxt = meta.paused_reason
      ? " • PAUSED (" + meta.paused_reason + ")" : "";
    const partialTxt = meta.partial_reason
      ? " • partial sections (" + meta.partial_reason + ")" : "";
    if (dataEpoch == null || !isFinite(Number(dataEpoch))) {
      lp0.textContent = "Offline snapshot • timestamp unavailable — freshness unknown" + pausedTxt + partialTxt;
      lp0.className = "pill bad";
    } else {
      const ageSec = Math.floor(Date.now() / 1000) - Number(dataEpoch);
      const ageTxt = ageSec < 0 ? "clock skew: timestamp in future"
        : ageSec < 90 ? "just now"
        : ageSec < 5400 ? Math.round(ageSec / 60) + " min old"
        : ageSec < 172800 ? (ageSec / 3600).toFixed(1) + " h old"
        : (ageSec / 86400).toFixed(1) + " days old";
      const staleAfter = Number(meta.stale_after_sec) || 1800;
      const isStale = ageSec > staleAfter;
      lp0.textContent = (isStale ? "Stale snapshot" : "Offline snapshot")
        + " • " + ageTxt + (ts0 ? " • " + ts0 : "")
        + (isStale ? " — regeneration may be paused or off" : "")
        + pausedTxt + partialTxt;
      lp0.className = "pill " + (isStale || meta.paused_reason ? "bad" : "warn");
    }
    lp0.title = "Generated: " + (meta.generated_at || "unavailable")
      + " • Source: " + (meta.source || "unavailable")
      + " • Refresh interval: "
      + (meta.refresh_interval_sec != null
         ? meta.refresh_interval_sec + "s" : "unavailable");
  }

  // Only poll relative endpoints when running over HTTP via `sysopt --serve` (never file://)
  if (window.location.protocol.startsWith("http")) {
    const lp = document.getElementById("live-pill");
    lp.textContent = "Live (polling 1s)";
    lp.className = "pill good";
    let tick = 0;
    setInterval(async () => {
      if (document.visibilityState !== "visible") return;
      tick += 1;
      try {
        const sr = await fetch("/api/snapshot");
        if (!sr.ok) throw new Error("HTTP " + sr.status);
        DATA.snapshot = await sr.json();
        if (tick % 5 === 0) {
          const hr = await fetch("/api/history");
          if (hr.ok) DATA.history = await hr.json();
          const ar = await fetch("/api/section/adaptive");
          if (ar.ok) DATA.adaptive = await ar.json();
        }
        lp.textContent = "Live (polling 1s)";
        lp.className = "pill good";
        renderAll();
      } catch (err) {
        lp.textContent = "Stale — live update failed (" + err.message + ")";
        lp.className = "pill bad";
      }
    }, 1000);
  }
})();
</script>
</body>
</html>
"""


# ------------------------------------------------- dashboard regeneration
# dashboard.html used to be written only by an explicit --gui run, so
# the normal 5-minute cycle left it stale indefinitely (observed:
# 10 Dec file on the Mac). The cycle now regenerates it on a bounded
# throttle. This is a non-destructive reporting write (atomic replace
# of Orbit's own dashboard.html only): emergency stop still pauses it
# like every automatic action, while safe mode keeps it running --
# labelled PAUSED in the page -- so the user can see why actions are
# paused instead of staring at a stale file. Any failure is fail-safe:
# the previous dashboard.html is left untouched and the cycle goes on.
DASHBOARD_REFRESH_INTERVAL_SEC = 900  # 15 min: every 3rd 5-min cycle
DASHBOARD_REFRESH_MIN_SEC = 60
DASHBOARD_REFRESH_MAX_SEC = 86400
DASHBOARD_MAX_BYTES = 5 * 1024 * 1024
_DASHBOARD_MIN_PLAUSIBLE_BYTES = 1024


def _dashboard_interval_sec(cfg: Optional[Dict[str, Any]]) -> int:
    """Bounded refresh interval; invalid config falls back to default."""
    raw = (cfg or {}).get("ORBIT_DASHBOARD_REFRESH_INTERVAL_SEC")
    try:
        val = int(raw)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return DASHBOARD_REFRESH_INTERVAL_SEC
    return max(DASHBOARD_REFRESH_MIN_SEC,
               min(DASHBOARD_REFRESH_MAX_SEC, val))


def _dashboard_enabled(cfg: Optional[Dict[str, Any]]) -> Optional[bool]:
    """True/False, or None for an unrecognised value (fail closed)."""
    raw = (cfg or {}).get("ORBIT_DASHBOARD_REFRESH_ENABLED", 1)
    if isinstance(raw, bool):
        return raw
    if isinstance(raw, (int, float)):
        return raw != 0
    text = str(raw).strip().lower()
    if text in ("1", "true", "yes", "on"):
        return True
    if text in ("0", "false", "no", "off", ""):
        return False
    return None


def _paused_reason(paused: Any) -> Optional[str]:
    if isinstance(paused, dict) and paused.get("paused"):
        return str(paused.get("reason") or "paused")
    if paused is True:
        return "paused"
    return None


def _is_emergency_paused(paused: Any) -> bool:
    if isinstance(paused, dict):
        return bool(paused.get("emergency_stop")) or str(
            paused.get("reason") or "").startswith("emergency")
    return False


def dashboard_refresh_due(
    cfg: Optional[Dict[str, Any]] = None,
    path: Optional[str] = None,
    now_epoch: Optional[float] = None,
    paused: Any = None,
    force: bool = False,
) -> Dict[str, Any]:
    """Decide whether dashboard.html regeneration is due (no writes).

    Due when the file is missing, implausibly small (truncated /
    placeholder), future-dated beyond clock-skew tolerance, or older
    than the bounded interval. Emergency stop and an unrecognised
    enable flag are never due; safe mode stays due (reporting only).
    """
    target = path or DASHBOARD_HTML
    now = float(now_epoch if now_epoch is not None else time.time())
    interval = _dashboard_interval_sec(cfg)
    base: Dict[str, Any] = {"due": False, "path": target,
                            "interval_sec": interval, "age_sec": None,
                            "paused_reason": _paused_reason(paused)}
    enabled = _dashboard_enabled(cfg)
    if enabled is None:
        return {**base, "reason": "safety_unverified:bad_refresh_flag"}
    if not enabled:
        return {**base, "reason": "disabled_by_config"}
    if _is_emergency_paused(paused):
        return {**base, "reason": "emergency_stop"}
    if force:
        return {**base, "due": True, "reason": "forced"}
    try:
        st = os.stat(target)
    except FileNotFoundError:
        return {**base, "due": True, "reason": "missing"}
    except OSError as exc:
        return {**base, "reason": "stat_failed:{}".format(
            type(exc).__name__)}
    age = now - float(st.st_mtime)
    base["age_sec"] = round(age, 1)
    if st.st_size < _DASHBOARD_MIN_PLAUSIBLE_BYTES:
        return {**base, "due": True, "reason": "truncated_or_placeholder"}
    if age < -300:
        return {**base, "due": True, "reason": "future_dated"}
    if age >= interval:
        return {**base, "due": True, "reason": "stale"}
    return {**base, "reason": "throttled"}


def _dashboard_meta(snapshot: Dict[str, Any],
                    generated_epoch: Optional[float],
                    interval_sec: int,
                    source: str,
                    paused_reason: Optional[str],
                    partial_reason: Optional[str]) -> Dict[str, Any]:
    gen = float(generated_epoch if generated_epoch is not None
                else time.time())
    snap_epoch = snapshot.get("epoch")
    if snap_epoch is None:
        snap_epoch = (snapshot.get("telemetry") or {}).get("epoch")
    try:
        snap_epoch = float(snap_epoch) if snap_epoch is not None else None
    except (TypeError, ValueError):
        snap_epoch = None
    return {
        "generated_epoch": gen,
        "generated_at": time.strftime(
            "%Y-%m-%dT%H:%M:%SZ", time.gmtime(gen)),
        "snapshot_epoch": snap_epoch,
        "refresh_interval_sec": interval_sec,
        # Two missed refreshes => the page itself must call itself
        # stale even if nobody regenerates it again.
        "stale_after_sec": max(2 * interval_sec, 1800),
        "source": source,
        "paused_reason": paused_reason,
        "partial_reason": partial_reason,
        "kind": "observed",
    }


def generate_dashboard_html(
    snapshot: Dict[str, Any],
    history_data: Optional[Dict[str, Any]] = None,
    generated_epoch: Optional[float] = None,
    refresh_interval_sec: Optional[int] = None,
    source: str = "manual_or_serve",
    paused_reason: Optional[str] = None,
    partial_reason: Optional[str] = None,
) -> str:
    """Build self-contained offline 18-section dark-mode HTML dashboard (zero CDNs, zero file:// fetch)."""
    from sys_optimizer.hardware_env import sleep_wake_evidence
    from sys_optimizer.resources import summarize_runaway_cpu

    snapshot = _dashboard_cpu_view(snapshot)
    hist = _json_cpu_view(history_data or {"telemetry": [], "cleanup_events": []})
    interval = refresh_interval_sec or DASHBOARD_REFRESH_INTERVAL_SEC
    sw = snapshot.get("sleep_wake")
    payload = {
        "sleep_wake_evidence": sleep_wake_evidence(sw.get("log_analysis") if isinstance(sw, dict) else None),
        "runaway_cpu_evidence": summarize_runaway_cpu(snapshot.get("processes")),
        "snapshot": snapshot,
        "history": hist,
        "dashboard_meta": _dashboard_meta(
            snapshot, generated_epoch, interval, source,
            paused_reason, partial_reason),
        # Adaptive sections from real snapshot/history/state only;
        # anything without backing data is labelled unavailable.
        "adaptive": build_adaptive_ui_data(
            snapshot, hist,
            state=snapshot.get("intelligence_state") or
            snapshot.get("perf_plus_state"),
            cfg=snapshot.get("config")),
    }
    if "duplicate_stage_evidence" in snapshot:
        # The raw snapshot and the rendered panel must share the same path-free projection.
        payload["snapshot"] = dict(snapshot, duplicate_stage_evidence=payload["adaptive"]["duplicate_stage_evidence"])
    embedded_json = _safe_json_for_script(payload)
    ver = html.escape(str(snapshot.get("version") or VERSION))
    return (
        _HTML_TEMPLATE.replace("__VERSION__", ver).replace("__EMBEDDED_JSON__", embedded_json)
    )


def write_gui_dashboard(
    snapshot: Dict[str, Any],
    history_data: Dict[str, Any],
    dry_run: bool = False,
    open_browser: bool = True,
    path: Optional[str] = None,
    generated_epoch: Optional[float] = None,
    refresh_interval_sec: Optional[int] = None,
    source: str = "manual_gui",
    paused_reason: Optional[str] = None,
    partial_reason: Optional[str] = None,
) -> Dict[str, Any]:
    """Atomically write offline dashboard.html and optionally open it via macOS `open`."""
    target = path or DASHBOARD_HTML
    if dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "path": target,
            "opened": False,
            "message": f"[dry-run] Would generate {target}"
            + (" and open in browser" if open_browser else ""),
        }
    content = generate_dashboard_html(
        snapshot, history_data, generated_epoch=generated_epoch,
        refresh_interval_sec=refresh_interval_sec, source=source,
        paused_reason=paused_reason, partial_reason=partial_reason)
    atomic_write_text(target, content, mode=0o644)
    opened = False
    if open_browser:
        try:
            subprocess.Popen(
                ["open", target],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            opened = True
        except OSError:
            opened = False
    return {
        "ok": True,
        "dry_run": False,
        "path": target,
        "bytes": len(content.encode("utf-8")),
        "opened": opened,
    }


def refresh_dashboard_if_due(
    snapshot: Optional[Dict[str, Any]],
    history_data: Optional[Dict[str, Any]] = None,
    cfg: Optional[Dict[str, Any]] = None,
    now_epoch: Optional[float] = None,
    path: Optional[str] = None,
    paused: Any = None,
    force: bool = False,
    history_fn: Optional[Callable[[], Dict[str, Any]]] = None,
    source: str = "auto_cycle",
    partial_reason: Optional[str] = None,
) -> Dict[str, Any]:
    """Throttled, atomic, fail-safe dashboard.html regeneration.

    Never raises and never opens a browser. A missing/empty snapshot
    never overwrites a good dashboard with unavailable-everything, an
    oversized render is refused, and history is fetched (via
    history_fn) only when a write is actually due.
    """
    now = float(now_epoch if now_epoch is not None else time.time())
    try:
        decision = dashboard_refresh_due(
            cfg=cfg, path=path, now_epoch=now, paused=paused,
            force=force)
        result: Dict[str, Any] = {
            # Stat failures / unverified safety config are errors the
            # cycle should log, not silent skips like throttling.
            "ok": not str(decision["reason"]).startswith(
                ("stat_failed", "safety_unverified")),
            "written": False, "skipped": not decision["due"],
            "reason": decision["reason"], "path": decision["path"],
            "interval_sec": decision["interval_sec"],
            "age_sec": decision["age_sec"],
            "paused_reason": decision["paused_reason"],
            "generated_epoch": None, "bytes": None,
        }
        if not decision["due"]:
            return result
        if not isinstance(snapshot, dict) or not snapshot.get("telemetry"):
            return {**result, "ok": False, "skipped": True,
                    "reason": "snapshot_unavailable"}
        hist = history_data
        if hist is None and history_fn is not None:
            try:
                hist = history_fn()
            except Exception:
                hist = None
        if not isinstance(hist, dict):
            hist = {"telemetry": [], "cleanup_events": [],
                    "db_present": False}
        content = generate_dashboard_html(
            snapshot, hist, generated_epoch=now,
            refresh_interval_sec=decision["interval_sec"],
            source=source, paused_reason=decision["paused_reason"],
            partial_reason=partial_reason)
        size = len(content.encode("utf-8"))
        if size > DASHBOARD_MAX_BYTES:
            return {**result, "ok": False, "skipped": True,
                    "reason": "oversized_render", "bytes": size}
        atomic_write_text(decision["path"], content, mode=0o644)
        return {**result, "written": True, "skipped": False,
                "generated_epoch": now, "bytes": size}
    except Exception as exc:  # fail-safe: keep the previous file
        return {"ok": False, "written": False, "skipped": True,
                "reason": "refresh_failed:{}".format(type(exc).__name__),
                "path": path or DASHBOARD_HTML,
                "interval_sec": _dashboard_interval_sec(cfg),
                "age_sec": None,
                "paused_reason": _paused_reason(paused),
                "generated_epoch": None, "bytes": None}

_ALLOWED_SECTION_SLUGS = frozenset(
    {
        "overview",
        "resources",
        "processes",
        "storage",
        "battery_thermal",
        "display_peripherals",
        "sleep_wake",
        "network",
        "security",
        "privacy",
        "applications",
        "developer",
        "docker",
        "postgres",
        "backups",
        "incidents",
        "timeline",
        "forecast_twin",
        "governor_autopilot",
        "alerts_approvals_plugins_copilot",
        "health",
        "performance",
        "battery",
        "thermal",
        "services",
        "compatibility",
        "predictions",
        "forecast",
        "twin",
        "governor",
        "alerts",
        "approvals",
        "effectiveness",
        "plugins",
        "recommendations",
        "history",
        "adaptive",
    }
)


def _build_section_mapping(snap: Dict[str, Any], history_fn: Callable[[], Dict[str, Any]]) -> Dict[str, Any]:
    """Return mapping covering all 18 Command Center sections + docker/postgres + legacy v2 aliases."""
    tel = snap.get("telemetry") or {}
    return {
        # Canonical 18 Command Center sections
        "overview": {
            "health_score": snap.get("health_score"),
            "memory": snap.get("memory"),
            "disk": snap.get("disk"),
            "power": snap.get("power"),
            "sysload": snap.get("sysload"),
            "colima": snap.get("colima"),
            "top_apps": snap.get("top_apps"),
            "alerts_open": sum(1 for a in (snap.get("alerts") or []) if a.get("status") == "open"),
            "approvals_pending": sum(1 for a in (snap.get("approvals") or []) if a.get("status") == "pending"),
            "correlations": (snap.get("forecast") or {}).get("correlations"),
        },
        "resources": {
            "cpu_usage": snap.get("cpu_usage"),
            "cpu": tel.get("cpu"),
            "memory": tel.get("memory"),
            "disk_io": tel.get("disk_io"),
        },
        "processes": snap.get("processes"),
        "storage": snap.get("storage"),
        "battery_thermal": {
            "power": tel.get("power"),
            "sysload": tel.get("sysload"),
            "battery_detail": snap.get("battery_detail"),
        },
        "display_peripherals": {
            "display": snap.get("display"),
            "peripherals": snap.get("peripherals"),
        },
        "sleep_wake": {
            "sleep_wake": snap.get("sleep_wake"),
            "boot": snap.get("boot"),
        },
        "network": snap.get("network"),
        "security": snap.get("security"),
        "privacy": snap.get("privacy"),
        "applications": {
            "applications": snap.get("applications"),
            "compatibility": snap.get("compatibility"),
        },
        "developer": {
            "developer": snap.get("developer"),
            "services": snap.get("services"),
            "docker": snap.get("docker"),
            "postgres": snap.get("postgres"),
        },
        "docker": snap.get("docker"),
        "postgres": snap.get("postgres"),
        "backups": snap.get("backups"),
        "incidents": snap.get("incidents"),
        "timeline": snap.get("timeline"),
        "forecast_twin": {
            "predictions": snap.get("predictions"),
            "forecast": snap.get("forecast"),
            "twin": snap.get("twin"),
            "history": history_fn(),
        },
        "governor_autopilot": {
            "governor": snap.get("governor"),
            "effectiveness": snap.get("effectiveness"),
            "recommendations": snap.get("recommendations"),
        },
        "alerts_approvals_plugins_copilot": {
            "alerts": snap.get("alerts"),
            "approvals": snap.get("approvals"),
            "plugins": snap.get("plugins"),
            "copilot": {"mode": "local_deterministic", "endpoint": "/api/copilot?q=..."},
        },
        # Legacy v2 & individual domain aliases
        "health": snap.get("health_score"),
        "performance": {
            "cpu_usage": snap.get("cpu_usage"),
            "cpu": tel.get("cpu"),
            "memory": tel.get("memory"),
            "disk_io": tel.get("disk_io"),
            "processes": snap.get("processes"),
        },
        "battery": snap.get("battery_detail"),
        "thermal": {
            "sysload": tel.get("sysload"),
            "adaptive_profile": (snap.get("battery_detail") or {}).get("adaptive_profile"),
        },
        "services": snap.get("services"),
        "compatibility": snap.get("compatibility"),
        "predictions": snap.get("predictions"),
        "forecast": snap.get("forecast"),
        "twin": snap.get("twin"),
        "governor": snap.get("governor"),
        "alerts": snap.get("alerts"),
        "approvals": snap.get("approvals"),
        "effectiveness": snap.get("effectiveness"),
        "plugins": snap.get("plugins"),
        "recommendations": snap.get("recommendations"),
        "history": history_fn(),
        "adaptive": build_adaptive_ui_data(
            snap, history_fn(),
            state=snap.get("intelligence_state") or
            snap.get("perf_plus_state"),
            cfg=snap.get("config")),
    }


def serve_dashboard(
    cfg: Dict[str, int],
    snapshot_fn: Callable[[], Dict[str, Any]],
    history_fn: Callable[[], Dict[str, Any]],
    open_browser: bool = True,
    copilot_fn: Optional[Callable[[str, Dict[str, Any]], Dict[str, Any]]] = None,
    what_if_fn: Optional[Callable[[str, Dict[str, Any]], Dict[str, Any]]] = None,
) -> int:
    """Start read-only 127.0.0.1:0 HTTP dashboard server (refuses LaunchAgent)."""
    if is_launched_by_launchd():
        sys.stderr.write("sys-auto-optimize: --serve is interactive-only and cannot run inside LaunchAgent.\n")
        return 1

    idle_timeout = int(cfg.get("SERVE_IDLE_TIMEOUT", 600))
    state = {"last_activity": time.monotonic()}
    snap_cache: Dict[str, Any] = {"ts": 0.0, "data": None}
    snap_lock = threading.Lock()
    stop_event = threading.Event()

    def _get_snap() -> Dict[str, Any]:
        with snap_lock:
            now_m = time.monotonic()
            if snap_cache["data"] is not None and (now_m - snap_cache["ts"]) < 1.0:
                return snap_cache["data"]
            fresh = snapshot_fn()
            snap_cache["data"] = fresh
            snap_cache["ts"] = time.monotonic()
            return fresh

    class _Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = 5.0

        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def _valid_host(self) -> bool:
            host = (self.headers.get("Host") or "").strip().lower()
            port = self.server.server_port
            return host in (f"127.0.0.1:{port}", f"localhost:{port}")

        def _send_bytes(self, code: int, ctype: str, data: bytes) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            if ctype.startswith("text/html"):
                self.send_header(
                    "Content-Security-Policy",
                    "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'",
                )
                self.send_header("X-Frame-Options", "DENY")
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:
            if not self._valid_host():
                self._send_bytes(403, "text/plain; charset=utf-8", b"Forbidden Host\n")
                return
            state["last_activity"] = time.monotonic()
            parsed = urlparse(self.path)
            path = parsed.path
            qs = parse_qs(parsed.query)

            if path == "/" or path == "/index.html":
                snap = _get_snap()
                hist = history_fn()
                body = generate_dashboard_html(snap, hist).encode("utf-8")
                self._send_bytes(200, "text/html; charset=utf-8", body)
            elif path == "/api/snapshot":
                snap = _get_snap()
                self._send_bytes(200, "application/json; charset=utf-8", json.dumps(snap).encode("utf-8"))
            elif path == "/api/history":
                hist = history_fn()
                self._send_bytes(200, "application/json; charset=utf-8", json.dumps(hist).encode("utf-8"))
            elif path == "/api/copilot":
                q = (qs.get("q") or [""])[0].strip()
                if not q or len(q) > 512:
                    err = (
                        "Missing required query parameter 'q'"
                        if not q
                        else "Query parameter 'q' exceeds 512 characters"
                    )
                    self._send_bytes(
                        400,
                        "application/json; charset=utf-8",
                        json.dumps({"ok": False, "error": err}).encode("utf-8"),
                    )
                    return
                snap = _get_snap()
                if copilot_fn is not None:
                    res = copilot_fn(q, snap)
                else:
                    from sys_optimizer.copilot import answer_question

                    res = answer_question(q, snapshot=snap)
                self._send_bytes(200, "application/json; charset=utf-8", json.dumps(res).encode("utf-8"))
            elif path == "/api/what-if":
                scenario = (qs.get("scenario") or [""])[0].strip()
                if not scenario or len(scenario) > 512:
                    err = (
                        "Missing required query parameter 'scenario'"
                        if not scenario
                        else "Query parameter 'scenario' exceeds 512 characters"
                    )
                    self._send_bytes(
                        400,
                        "application/json; charset=utf-8",
                        json.dumps({"ok": False, "error": err}).encode("utf-8"),
                    )
                    return
                snap = _get_snap()
                if what_if_fn is not None:
                    res = what_if_fn(scenario, snap)
                else:
                    from sys_optimizer.twin import simulate_what_if

                    res = simulate_what_if(scenario, snapshot=snap)
                code = 200 if res.get("ok") else 400
                self._send_bytes(code, "application/json; charset=utf-8", json.dumps(res).encode("utf-8"))
            elif path.startswith("/api/section/"):
                sec_name = path[len("/api/section/") :].strip("/")
                if sec_name not in _ALLOWED_SECTION_SLUGS:
                    self._send_bytes(404, "application/json; charset=utf-8", b'{"error":"unknown_section"}')
                    return
                snap = _get_snap()
                mapping = _build_section_mapping(snap, history_fn)
                if sec_name not in mapping:
                    self._send_bytes(404, "application/json; charset=utf-8", b'{"error":"unknown_section"}')
                    return
                self._send_bytes(200, "application/json; charset=utf-8", json.dumps(mapping[sec_name]).encode("utf-8"))
            else:
                self._send_bytes(404, "text/plain; charset=utf-8", b"Not Found\n")

        def _reject(self) -> None:
            if not self._valid_host():
                self._send_bytes(403, "text/plain; charset=utf-8", b"Forbidden Host\n")
                return
            self._send_bytes(405, "text/plain; charset=utf-8", b"Method Not Allowed (read-only)\n")

        do_POST = _reject
        do_PUT = _reject
        do_DELETE = _reject
        do_PATCH = _reject

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    server.daemon_threads = True
    port = server.server_port
    url = f"http://127.0.0.1:{port}/"

    def _shutdown_monitor() -> None:
        while not stop_event.wait(2.0):
            if time.monotonic() - state["last_activity"] >= idle_timeout:
                stop_event.set()
                server.shutdown()
                break

    def _sig_handler(signum, frame) -> None:
        stop_event.set()
        threading.Thread(target=server.shutdown, daemon=True).start()

    old_int = signal.signal(signal.SIGINT, _sig_handler)
    old_term = signal.signal(signal.SIGTERM, _sig_handler)

    mon = threading.Thread(target=_shutdown_monitor, daemon=True)
    mon.start()

    sys.stdout.write(f"Listening on {url} (read-only 127.0.0.1, idle auto-shutdown={idle_timeout}s)\n")
    sys.stdout.flush()

    if open_browser:
        try:
            subprocess.Popen(["open", url], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except OSError:
            pass

    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        stop_event.set()
        server.server_close()
        signal.signal(signal.SIGINT, old_int)
        signal.signal(signal.SIGTERM, old_term)
    return 0
