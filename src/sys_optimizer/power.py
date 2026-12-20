"""Battery health, wattage, thermal state, sleep assertions, and adaptive power profiles."""

import json
import math
import plistlib
import re
import time
from typing import Any, Dict, List, Optional

from sys_optimizer.core import get_cached, run_cmd


def _battery_measurement(value: Any, *, positive: bool = False) -> Optional[float]:
    # I/O Registry properties can be numeric strings, but malformed values,
    # booleans, or non-finite numbers aren't measurements.
    if type(value) not in (int, float, str):
        return None
    try:
        numeric = float(value)
    except (ValueError, OverflowError):
        return None
    if not math.isfinite(numeric) or (positive and numeric <= 0):
        return None
    if type(value) is str and numeric == 0.0:
        # A tiny nonzero decimal can round to zero in binary float. Only
        # report zero when the source text actually says zero.
        from decimal import Decimal, InvalidOperation

        try:
            if not Decimal(value).is_zero():
                return None
        except InvalidOperation:
            return None
    return value if type(value) is int else numeric


def _rounded_battery_measurement(value: float, digits: int) -> Optional[float]:
    return round(value, digits) if math.isfinite(value) else None


def collect_ioreg_battery() -> Dict[str, Any]:
    """Read AppleSmartBattery telemetry via ioreg -r -a -n AppleSmartBattery."""
    rc, out, _ = run_cmd(
        ["ioreg", "-r", "-a", "-n", "AppleSmartBattery"], timeout=3.0, text=False
    )
    if rc != 0 or not out:
        return {"present": False}
    try:
        items = plistlib.loads(out)
    except Exception:
        return {"present": False}
    if not isinstance(items, list) or not items or not isinstance(items[0], dict):
        return {"present": False}

    d = items[0]
    bdata = d.get("BatteryData") or {}
    ptel = d.get("PowerTelemetryData") or {}
    adapter = d.get("AdapterDetails") or {}
    if not all(isinstance(fields, dict) for fields in (bdata, ptel, adapter)):
        return {"present": False}

    design_mah = _battery_measurement(bdata.get("DesignCapacity") or d.get("DesignCapacity"), positive=True)
    nominal_mah = _battery_measurement(bdata.get("NominalChargeCapacity") or d.get("NominalChargeCapacity"), positive=True)
    raw_max_mah = _battery_measurement(bdata.get("AppleRawMaxCapacity") or d.get("AppleRawMaxCapacity"), positive=True)
    raw_cur_mah = bdata.get("AppleRawCurrentCapacity") or d.get("AppleRawCurrentCapacity")

    raw_power_mw = ptel.get("BatteryPower")
    batt_power_mw = _battery_measurement(raw_power_mw)
    sys_load_mw = ptel.get("SystemLoad")
    voltage_mv = _battery_measurement(d.get("Voltage"))
    # Pack voltage is nonnegative; current carries the direction of flow.
    if voltage_mv is not None and voltage_mv < 0:
        voltage_mv = None
    amperage_ma = _battery_measurement(d.get("Amperage"))

    raw_health_pct: Optional[float] = None
    if design_mah is not None and raw_max_mah is not None:
        raw_health_pct = _rounded_battery_measurement((float(raw_max_mah) * 100.0) / design_mah, 1)
    nominal_health_pct: Optional[float] = None
    if design_mah is not None and nominal_mah is not None:
        nominal_health_pct = _rounded_battery_measurement((float(nominal_mah) * 100.0) / design_mah, 1)

    power_watts: Optional[float] = None
    if batt_power_mw is not None:
        power_watts = round(batt_power_mw / 1000.0, 2)
    elif raw_power_mw is None and voltage_mv is not None and amperage_ma is not None:
        # Keep the existing fallback only when the preferred source is absent.
        power_watts = _rounded_battery_measurement((float(voltage_mv) * float(amperage_ma)) / 1000000.0, 2)

    return {
        "present": True,
        "cycle_count": d.get("CycleCount"),
        "current_capacity_pct": d.get("CurrentCapacity"),
        "external_connected": bool(d.get("ExternalConnected", False)),
        "is_charging": bool(d.get("IsCharging", False)),
        "fully_charged": bool(d.get("FullyCharged", False)),
        "time_remaining_min": d.get("TimeRemaining"),
        "voltage_mv": voltage_mv,
        "amperage_ma": amperage_ma,
        "battery_power_mw": batt_power_mw,
        "battery_power_watts": power_watts,
        "system_load_mw": sys_load_mw,
        "design_capacity_mah": design_mah,
        "nominal_capacity_mah": nominal_mah,
        "raw_max_capacity_mah": raw_max_mah,
        "raw_current_capacity_mah": raw_cur_mah,
        "raw_health_pct": raw_health_pct,
        "nominal_health_pct": nominal_health_pct,
        "adapter_watts": adapter.get("Watts"),
    }


def collect_sppower(ro_conn=None, force_live: bool = False) -> Dict[str, Any]:
    """Read calibrated macOS battery health % and AC adapter watts from SPPowerDataType."""
    now = int(time.time())
    if not force_live and ro_conn is not None:
        cached = get_cached(ro_conn, "sppower_v2", now=now)
        if isinstance(cached, dict):
            return cached

    rc, out, _ = run_cmd(["system_profiler", "SPPowerDataType", "-json"], timeout=5.0)
    res: Dict[str, Any] = {
        "available": False,
        "updated_epoch": now,
        "health_status": "Unknown",
        "calibrated_max_capacity_pct": None,
        "cycle_count": None,
        "charger_connected": False,
        "charger_watts": None,
    }
    if rc != 0 or not out:
        return res
    try:
        data = json.loads(out)
    except ValueError:
        return res

    items = data.get("SPPowerDataType") if isinstance(data, dict) else None
    if not isinstance(items, list):
        return res
    for item in items:
        if not isinstance(item, dict):
            continue
        name = item.get("_name", "")
        if name == "spbattery_information":
            hi = item.get("sppower_battery_health_info") or {}
            if not isinstance(hi, dict):
                continue
            res["available"] = True
            res["health_status"] = hi.get("sppower_battery_health", "Unknown")
            cap_str = str(hi.get("sppower_battery_health_maximum_capacity", "")).rstrip("%")
            if cap_str.isdigit():
                res["calibrated_max_capacity_pct"] = int(cap_str)
            cc = hi.get("sppower_battery_cycle_count")
            if isinstance(cc, int):
                res["cycle_count"] = cc
        elif name == "sppower_ac_charger_information":
            conn_flag = str(item.get("sppower_battery_charger_connected", "FALSE")).upper() == "TRUE"
            res["charger_connected"] = conn_flag
            watts = item.get("sppower_ac_charger_watts")
            if watts is not None:
                try:
                    res["charger_watts"] = int(str(watts).strip())
                except ValueError:
                    pass
    return res


def collect_pmset_assertions() -> Dict[str, Any]:
    """Parse active pmset sleep assertions and owning processes."""
    rc, out, _ = run_cmd(["pmset", "-g", "assertions"], timeout=3.0)
    flags: Dict[str, int] = {}
    owners: List[Dict[str, Any]] = []
    if rc != 0 or not out:
        return {"flags": flags, "preventing_sleep": []}

    in_system = False
    for ln in out.splitlines():
        s = ln.strip()
        if s.startswith("Assertion status system-wide:"):
            in_system = True
            continue
        if s.startswith("Listed by owning process:"):
            in_system = False
            continue
        if in_system:
            m = re.match(r"^([A-Za-z0-9_]+)\s+(\d+)$", s)
            if m:
                flags[m.group(1)] = int(m.group(2))
        else:
            m_own = re.match(
                r'^pid\s+(\d+)\(([^)]+)\):\s+\[[^\]]+\]\s+([0-9:]+)\s+([A-Za-z0-9_]+)\s+named:\s+"([^"]+)"',
                s,
            )
            if m_own:
                owners.append(
                    {
                        "pid": int(m_own.group(1)),
                        "process": m_own.group(2),
                        "duration": m_own.group(3),
                        "assertion": m_own.group(4),
                        "reason": m_own.group(5),
                    }
                )
    return {"flags": flags, "preventing_sleep": owners[:12]}


def determine_adaptive_profile(
    telemetry: Dict[str, Any],
    cfg: Dict[str, int],
    ro_conn=None,
) -> Dict[str, Any]:
    """Select adaptive optimization schedule & Colima timeout, syncing with Governor if present."""
    power = telemetry["power"]
    sysload = telemetry["sysload"]
    mem = telemetry["memory"]
    disk = telemetry["disk"]

    on_batt = bool(power["on_battery"])
    batt_pct = power.get("battery_pct")
    lpm = int(power.get("low_power_mode", 0))
    therm_healthy = bool(sysload["thermal_healthy"])
    vm_p = int(mem["vm_pressure_level"])

    colima_idle = cfg["IDLE_SECONDS"]
    if on_batt and batt_pct is not None and batt_pct <= 30:
        colima_idle = cfg["LOW_BATT_IDLE_SECONDS"]

    if disk["critical"]:
        profile = "Urgent-Disk"
        heavy_policy = "Run heavy disk cleanup immediately regardless of battery/thermal state"
    elif not therm_healthy:
        profile = "Thermal-Throttle"
        heavy_policy = f"Defer non-critical disk/hash scans while thermal={sysload['thermal']}"
    elif vm_p >= 2:
        profile = "Memory-Pressure"
        heavy_policy = "Defer heavy disk scans; prioritize memory alert & orphan sweep"
    elif lpm == 1 or (on_batt and batt_pct is not None and batt_pct <= 30):
        profile = "Battery-Saver"
        heavy_policy = f"Defer heavy pass on low battery/LPM; shorten Colima idle to {colima_idle}s"
    elif on_batt:
        profile = "Balanced-Battery"
        heavy_policy = "Normal 6h heavy interval when thermal healthy & battery > 20%"
    else:
        profile = "AC-Performance"
        heavy_policy = f"Full 6h heavy cleanup & {colima_idle}s Colima idle grace on AC power"

    result: Dict[str, Any] = {
        "profile": profile,
        "colima_idle_limit_seconds": colima_idle,
        "heavy_cleanup_policy": heavy_policy,
        "governor_synced": False,
    }

    try:
        from sys_optimizer.governor import get_active_profile  # type: ignore

        gov = get_active_profile(ro_conn=ro_conn, live={"telemetry": telemetry, "cfg": cfg})
        if isinstance(gov, dict) and gov.get("profile"):
            gov_profile = str(gov.get("profile"))
            gov_mode = str(gov.get("mode", "auto"))
            gov_idle = gov.get("idle_seconds")
            result["governor_synced"] = gov.get("consistency") == "matched"
            result["governor_consistency"] = gov.get("consistency")
            result["governor_profile"] = gov_profile
            result["governor_mode"] = gov_mode
            if gov.get("reason"):
                result["governor_reason"] = gov["reason"]
            if isinstance(gov_idle, int) and gov_idle > 0:
                result["colima_idle_limit_seconds"] = gov_idle
            if gov_mode == "manual" and not disk["critical"] and therm_healthy and vm_p < 2:
                result["profile"] = gov_profile
                if gov.get("description"):
                    result["heavy_cleanup_policy"] = str(gov["description"])
    except ImportError:
        pass
    except Exception:
        pass

    return result


def collect_power_detail(
    telemetry: Dict[str, Any],
    processes: Optional[Dict[str, Any]] = None,
    ro_conn=None,
    force_live: bool = False,
    cfg: Optional[Dict[str, int]] = None,
    battery_samples=None,
    last_seen_epoch: Optional[float] = None,
    include_assertions: bool = True,
) -> Dict[str, Any]:
    """Assemble full battery health, wattage, thermal state, assertions, and drain attribution.

    include_assertions=False skips the `pmset -g assertions` subprocess:
    the unattended 5-min run cycle neither persists nor displays
    assertions (dashboard/--battery still collect them live)."""
    ioreg = collect_ioreg_battery()
    sppower = collect_sppower(ro_conn=ro_conn, force_live=force_live)
    assertions = (collect_pmset_assertions() if include_assertions
                  else {"flags": {}, "preventing_sleep": [],
                        "kind": "skipped_run_cycle"})
    adaptive = determine_adaptive_profile(
        telemetry,
        cfg or {"IDLE_SECONDS": 90, "LOW_BATT_IDLE_SECONDS": 30},
        ro_conn=ro_conn,
    )

    calibrated_pct = sppower.get("calibrated_max_capacity_pct")
    raw_pct = ioreg.get("raw_health_pct")
    effective_health = calibrated_pct if calibrated_pct is not None else raw_pct

    top_drain: List[Dict[str, Any]] = []
    if processes:
        for c in processes.get("top_cpu", [])[:5]:
            if c["cpu_pct"] > 0:
                top_drain.append(c)

    battery_health = battery_health_summary(ioreg, sppower)
    return {
        "ioreg": ioreg,
        "sppower": sppower,
        "calibrated_health_pct": calibrated_pct,
        "effective_health_pct": effective_health,
        "health_status": sppower.get("health_status", "Unknown"),
        "cycle_count": battery_health["cycle_count"],
        "power_watts": ioreg.get("battery_power_watts"),
        "adapter_watts": sppower.get("charger_watts") or ioreg.get("adapter_watts"),
        "assertions": assertions,
        "top_cpu_drain": top_drain,
        "adaptive_profile": adaptive,
        "battery_health": battery_health,
        "charging_recommendation": recommend_charging_profile(
            on_battery=telemetry.get("power", {}).get("on_battery"),
            is_charging=ioreg.get("is_charging"),
            external_connected=ioreg.get("external_connected"),
            battery_pct=telemetry.get("power", {}).get("battery_pct"),
            low_power_mode=bool(telemetry.get("power", {}).get("low_power_mode")),
            thermal_healthy=bool(telemetry.get("sysload", {}).get("thermal_healthy", True)),
            fully_charged=bool(ioreg.get("fully_charged")),
        ),
        "sleep_wake": sleep_wake_status(last_seen_epoch),
        "drain_anomaly": drain_anomaly_status(battery_samples),
    }


# ------------------------------------------------- v2.5: charging / sleep / health
# All parsers take injectable text/dict input (fixtures in tests, live
# command output in production). Everything here is recommendation /
# report only: nothing changes macOS power settings.

def parse_pmset_battery(output: Optional[str]) -> Dict[str, Any]:
    """Parse ``pmset -g batt`` output.

    Example:
        Now drawing from 'Battery Power'
         -InternalBattery-0 (id=1234567)  87%; discharging; 5:12 remaining present: true
    """
    res: Dict[str, Any] = {
        "available": False, "kind": "unavailable", "source": None,
        "on_battery": None, "battery_pct": None, "state": None,
        "is_charging": False, "fully_charged": False,
        "time_remaining_min": None, "present": None,
    }
    if not output:
        return res
    m = re.search(r"Now drawing from '([^']+)'", output)
    if m:
        res["source"] = m.group(1)
        res["on_battery"] = "battery" in m.group(1).lower()
    m = re.search(r"-InternalBattery-\d+\s*(?:\(id=\d+\))?\s*(\d+)%;\s*([^;]+);"
                  r"\s*([^;]*?)\s*present:\s*(true|false)", output)
    if not m:
        # Desktop / no battery, or unrecognised format: label honestly.
        if res["source"] is not None:
            res["available"] = True
            res["kind"] = "observed"
            res["present"] = False
        return res
    res.update(available=True, kind="observed", present=(m.group(4) == "true"),
               battery_pct=int(m.group(1)))
    state = m.group(2).strip().lower()
    res["state"] = state
    res["is_charging"] = state == "charging"
    res["fully_charged"] = state in ("charged", "finishing charge")
    t = re.match(r"(\d+):(\d{2})\s+remaining", m.group(3).strip())
    if t:
        res["time_remaining_min"] = int(t.group(1)) * 60 + int(t.group(2))
    # "(no estimate)" / "0:00 remaining" while charged -> stays None/0 as parsed
    if res["on_battery"] is None:
        res["on_battery"] = state in ("discharging",)
    return res


def collect_pmset_battery(runner=None) -> Dict[str, Any]:
    """Live pmset battery state; ``runner`` injectable for tests.

    runner(cmd) -> (rc, out, err) like core.run_cmd, or a plain string.
    """
    if runner is not None:
        out = runner(["pmset", "-g", "batt"])
        if isinstance(out, tuple):
            if out[0] != 0:
                return parse_pmset_battery(None)
            out = out[1]
        return parse_pmset_battery(out)
    rc, out, _ = run_cmd(["pmset", "-g", "batt"], timeout=3.0)
    return parse_pmset_battery(out if rc == 0 else None)


def parse_system_profiler_power(data: Any) -> Dict[str, Any]:
    """Parse SPPowerDataType as dict (``-json``), JSON text, or plain text.

    Plain-text form (``system_profiler SPPowerDataType``) health block:
        Health Information:
          Cycle Count: 123
          Condition: Normal
          Maximum Capacity: 91%
        AC Charger Information:
          Connected: Yes
          Wattage (W): 70
          Charging: Yes
    """
    res: Dict[str, Any] = {
        "available": False, "kind": "unavailable",
        "health_status": "Unknown", "condition": None,
        "max_capacity_pct": None, "cycle_count": None,
        "charger_connected": False, "charger_watts": None,
        "charging": None,
    }
    if data is None:
        return res
    if isinstance(data, str):
        text = data.strip()
        if text.startswith("{"):
            try:
                data = json.loads(text)
            except ValueError:
                return res
        else:
            def _grab(pattern, cast=str):
                m = re.search(pattern, text, re.IGNORECASE)
                return cast(m.group(1)) if m else None
            cap = _grab(r"Maximum Capacity:\s*(\d+)\s*%", int)
            cyc = _grab(r"Cycle Count:\s*(\d+)", int)
            cond = _grab(r"Condition:\s*([A-Za-z ]+)")
            conn = _grab(r"AC Charger Information:.*?Connected:\s*(Yes|No)")
            if conn is None:
                conn = _grab(r"Connected:\s*(Yes|No)")
            watts = _grab(r"Wattage \(W\):\s*(\d+)", int)
            chg = _grab(r"Charging:\s*(Yes|No)")
            if cap is None and cyc is None and cond is None and conn is None:
                return res
            res.update(available=True, kind="observed",
                       max_capacity_pct=cap, cycle_count=cyc,
                       condition=cond.strip() if cond else None,
                       health_status=cond.strip() if cond else "Unknown",
                       charger_connected=(conn or "").lower() == "yes",
                       charger_watts=watts,
                       charging=None if chg is None else chg.lower() == "yes")
            return res
    if isinstance(data, dict):
        for item in data.get("SPPowerDataType", []) or []:
            name = item.get("_name", "")
            if name == "spbattery_information":
                hi = item.get("sppower_battery_health_info") or {}
                res["available"] = True
                res["kind"] = "observed"
                res["health_status"] = hi.get("sppower_battery_health", "Unknown")
                res["condition"] = res["health_status"]
                cap = str(hi.get("sppower_battery_health_maximum_capacity", "")).rstrip("%")
                if cap.isdigit():
                    res["max_capacity_pct"] = int(cap)
                cc = hi.get("sppower_battery_cycle_count")
                if isinstance(cc, int):
                    res["cycle_count"] = cc
            elif name == "sppower_ac_charger_information":
                res["charger_connected"] = (
                    str(item.get("sppower_battery_charger_connected", "FALSE")).upper() == "TRUE")
                watts = item.get("sppower_ac_charger_watts",
                                 item.get("sppower_battery_charger_watts"))
                if watts is not None:
                    try:
                        res["charger_watts"] = int(str(watts).strip())
                    except ValueError:
                        pass
                chg = item.get("sppower_battery_charger_charging")
                if chg is not None:
                    res["charging"] = str(chg).upper() in ("TRUE", "YES")
    return res


def battery_health_summary(ioreg: Optional[Dict[str, Any]] = None,
                           sppower: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Effective health with honest source labelling.

    Prefers calibrated system_profiler capacity, falls back to raw
    ioreg health, else unavailable (never fabricates a percentage).
    Accepts either collect_sppower() keys or parse_system_profiler_power().
    """
    ioreg = ioreg or {}
    sppower = sppower or {}
    calibrated = sppower.get("calibrated_max_capacity_pct",
                             sppower.get("max_capacity_pct"))
    raw = ioreg.get("raw_health_pct")
    if calibrated is not None:
        effective, source = calibrated, "system_profiler_calibrated"
    elif raw is not None:
        effective, source = raw, "ioreg_raw"
    else:
        effective, source = None, None
    # A new battery can legitimately have zero cycles. Prefer the hardware
    # count even in that case, and never treat bools or invalid counts as data.
    cycle_count = cycle_count_source = None
    for provider, sample, observed in (
        ("ioreg", ioreg, "present"), ("system_profiler", sppower, "available"),
    ):
        # An explicit unavailable or invalid marker cannot lend old numbers
        # authority. Older inputs lacked the marker and remain compatible.
        if observed in sample and sample[observed] is not True:
            continue
        value = sample.get("cycle_count")
        if type(value) is int and value >= 0:
            cycle_count, cycle_count_source = value, provider
            break

    condition = sppower.get("health_status") or sppower.get("condition")
    return {
        "available": effective is not None,
        "kind": "observed" if effective is not None else "unavailable",
        "effective_health_pct": effective,
        "source": source,
        "calibrated_health_pct": calibrated,
        "raw_health_pct": raw,
        "condition": condition if condition and condition != "Unknown" else None,
        "cycle_count": cycle_count,
        "cycle_count_source": cycle_count_source,
        # Apple service threshold is commonly <80% maximum capacity.
        "degraded": (effective is not None and effective < 80),
        "reason": None if effective is not None else
                  "no battery health data from system_profiler or ioreg",
    }


def recommend_charging_profile(on_battery: Optional[bool] = None,
                               is_charging: Optional[bool] = None,
                               external_connected: Optional[bool] = None,
                               battery_pct: Optional[float] = None,
                               low_power_mode: bool = False,
                               thermal_healthy: bool = True,
                               fully_charged: bool = False) -> Dict[str, Any]:
    """Charging-state-aware profile recommendation (never applies settings)."""
    base = {"action": "recommendation_only", "kind": "observed"}
    if not thermal_healthy:
        return {**base, "profile": "Thermal-Throttle", "heavy_scans": "defer",
                "reason": "thermal state unhealthy; defer heavy scans"}
    if on_battery is None and external_connected is None and is_charging is None:
        return {**base, "kind": "unavailable", "profile": "Unknown-Conservative",
                "heavy_scans": "defer",
                "reason": "charging state unavailable; defer heavy scans"}
    on_ac = bool(external_connected) or on_battery is False
    if low_power_mode or (on_battery and battery_pct is not None and battery_pct <= 30):
        return {**base, "profile": "Battery-Saver", "heavy_scans": "defer",
                "reason": "low battery or Low Power Mode"}
    if on_ac and is_charging and not fully_charged:
        if battery_pct is not None and battery_pct < 80:
            return {**base, "profile": "AC-Charging", "heavy_scans": "defer",
                    "reason": "charging below 80%; avoid adding heat/load, "
                              "run heavy scans once charged"}
        return {**base, "profile": "AC-Charging", "heavy_scans": "allow",
                "reason": "on AC and nearly charged"}
    if on_ac:
        return {**base, "profile": "AC-Performance", "heavy_scans": "allow",
                "reason": "on AC power" + (" and fully charged" if fully_charged else "")}
    return {**base, "profile": "Balanced-Battery", "heavy_scans": "allow",
            "reason": "on battery above saver threshold"}


def sleep_wake_status(last_seen_epoch: Optional[float],
                      now: Optional[float] = None,
                      expected_interval_sec: float = 300,
                      wake_defer_sec: float = 600,
                      wake_detected_epoch: Optional[float] = None) -> Dict[str, Any]:
    """Detect a sleep/wake gap from the agent's own run cadence.

    The LaunchAgent runs every ~300s; a gap far beyond that means the
    Mac slept (or the agent was stopped). Heavy scans are deferred for
    ``wake_defer_sec`` after wake so Orbit does not pile onto post-wake
    indexing/Spotlight load. First run / clock skew are labelled, not
    treated as wake events.
    """
    now = float(time.time() if now is None else now)
    if last_seen_epoch is None:
        return {"kind": "unavailable", "woke": False, "gap_sec": None,
                "defer_heavy_scans": False, "defer_until_epoch": None,
                "reason": "no previous run timestamp (first run)"}
    gap = now - float(last_seen_epoch)
    if gap < 0:
        return {"kind": "anomaly", "woke": False, "gap_sec": gap,
                "defer_heavy_scans": False, "defer_until_epoch": None,
                "reason": "clock moved backwards; not treated as wake"}
    threshold = max(2.0 * expected_interval_sec, expected_interval_sec + 120)
    woke = gap > threshold
    if not woke:
        return {"kind": "observed", "woke": False, "gap_sec": gap,
                "missed_intervals": 0, "defer_heavy_scans": False,
                "defer_until_epoch": None, "reason": "normal run cadence"}
    detected = float(wake_detected_epoch) if wake_detected_epoch else now
    defer_until = detected + wake_defer_sec
    defer = now < defer_until
    return {"kind": "observed", "woke": True, "gap_sec": gap,
            "missed_intervals": max(0, int(gap // expected_interval_sec) - 1),
            "defer_heavy_scans": defer,
            "defer_until_epoch": defer_until if defer else None,
            "seconds_remaining": max(0.0, defer_until - now) if defer else 0.0,
            "reason": "run gap %.0fs exceeds %.0fs threshold; likely sleep/wake"
                      % (gap, threshold)}


def parse_pmset_sleep_wake_log(output: Optional[str]) -> Dict[str, Any]:
    """Extract last Sleep/Wake epochs from ``pmset -g log`` text (injectable).

    Lines look like: ``2026-12-18 01:02:03 +0530 Sleep  Entering Sleep state...``
    """
    import datetime as _dt  # lazy, only for log parsing

    events = []
    for ln in (output or "").splitlines():
        m = re.match(r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} [+-]\d{4})\s+"
                     r"(Sleep|Wake|DarkWake|WakeTime)\b", ln.strip())
        if not m:
            continue
        try:
            epoch = _dt.datetime.strptime(
                m.group(1), "%Y-%m-%d %H:%M:%S %z").timestamp()
        except ValueError:
            continue
        events.append({"type": m.group(2), "epoch": epoch})
    if not events:
        return {"available": False, "kind": "unavailable", "events": [],
                "last_sleep_epoch": None, "last_wake_epoch": None,
                "reason": "no Sleep/Wake lines in pmset log output"}
    sleeps = [e["epoch"] for e in events if e["type"] == "Sleep"]
    wakes = [e["epoch"] for e in events if e["type"] in ("Wake", "DarkWake")]
    return {"available": True, "kind": "observed", "events": events[-20:],
            "event_count": len(events),
            "last_sleep_epoch": max(sleeps) if sleeps else None,
            "last_wake_epoch": max(wakes) if wakes else None}


def drain_anomaly_status(samples=None,
                         baseline_pct_per_hour: float = 8.0) -> Dict[str, Any]:
    """Battery drain anomaly, delegating to intelligence.battery_drain_anomaly.

    Without timestamped battery samples this is honestly ``unavailable``
    here; the detector itself lives in intelligence.py.
    """
    if not samples:
        return {"status": "unavailable", "kind": "unavailable",
                "drain_pct_per_hour": None,
                "source": "intelligence.battery_drain_anomaly",
                "reason": "no battery samples supplied"}
    from sys_optimizer.intelligence import battery_drain_anomaly  # lazy

    out = dict(battery_drain_anomaly(samples, baseline_pct_per_hour))
    out["kind"] = "estimated"
    out["source"] = "intelligence.battery_drain_anomaly"
    return out
