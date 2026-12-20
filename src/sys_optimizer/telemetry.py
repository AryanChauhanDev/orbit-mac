"""Fast native macOS telemetry via Mach ctypes, sysctl, vm_stat, df, and pmset."""

import ctypes
import os
import json
import plistlib
import re
import time
from typing import Any, Dict, List, Optional, Tuple

from sys_optimizer.core import HEAVY_STAMP, HOME, get_cached, read_epoch, ro_query, run_cmd

_LIBSYSTEM: Optional[ctypes.CDLL] = None
_TIMEBASE: Optional[Tuple[int, int]] = None

HOST_CPU_LOAD_INFO = 3
PROCESSOR_CPU_LOAD_INFO = 2
CPU_STATE_MAX = 4
RUSAGE_INFO_V4 = 4


class _MachTimebaseInfo(ctypes.Structure):
    _fields_ = [("numer", ctypes.c_uint32), ("denom", ctypes.c_uint32)]


class _RusageInfoV4(ctypes.Structure):
    _fields_ = [
        ("ri_uuid", ctypes.c_uint8 * 16),
        ("ri_user_time", ctypes.c_uint64),
        ("ri_system_time", ctypes.c_uint64),
        ("ri_pkg_idle_wkups", ctypes.c_uint64),
        ("ri_interrupt_wkups", ctypes.c_uint64),
        ("ri_pageins", ctypes.c_uint64),
        ("ri_wired_size", ctypes.c_uint64),
        ("ri_resident_size", ctypes.c_uint64),
        ("ri_phys_footprint", ctypes.c_uint64),
        ("ri_proc_start_abstime", ctypes.c_uint64),
        ("ri_proc_exit_abstime", ctypes.c_uint64),
        ("ri_child_user_time", ctypes.c_uint64),
        ("ri_child_system_time", ctypes.c_uint64),
        ("ri_child_pkg_idle_wkups", ctypes.c_uint64),
        ("ri_child_interrupt_wkups", ctypes.c_uint64),
        ("ri_child_pageins", ctypes.c_uint64),
        ("ri_child_elapsed_abstime", ctypes.c_uint64),
        ("ri_diskio_bytesread", ctypes.c_uint64),
        ("ri_diskio_byteswritten", ctypes.c_uint64),
        ("ri_cpu_time_qos_default", ctypes.c_uint64),
        ("ri_cpu_time_qos_maintenance", ctypes.c_uint64),
        ("ri_cpu_time_qos_background", ctypes.c_uint64),
        ("ri_cpu_time_qos_utility", ctypes.c_uint64),
        ("ri_cpu_time_qos_legacy", ctypes.c_uint64),
        ("ri_cpu_time_qos_user_initiated", ctypes.c_uint64),
        ("ri_cpu_time_qos_user_interactive", ctypes.c_uint64),
        ("ri_billed_system_time", ctypes.c_uint64),
        ("ri_serviced_system_time", ctypes.c_uint64),
        ("ri_logical_writes", ctypes.c_uint64),
        ("ri_lifetime_max_phys_footprint", ctypes.c_uint64),
        ("ri_instructions", ctypes.c_uint64),
        ("ri_cycles", ctypes.c_uint64),
        ("ri_billed_energy", ctypes.c_uint64),
        ("ri_serviced_energy", ctypes.c_uint64),
        ("ri_interval_max_phys_footprint", ctypes.c_uint64),
        ("ri_runnable_time", ctypes.c_uint64),
    ]


def _get_libsystem() -> Optional[ctypes.CDLL]:
    """Lazily load libSystem.B.dylib with explicit 64-bit argtypes/restypes."""
    global _LIBSYSTEM
    if _LIBSYSTEM is not None:
        return _LIBSYSTEM
    try:
        lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
        lib.mach_timebase_info.argtypes = [ctypes.c_void_p]
        lib.mach_timebase_info.restype = ctypes.c_int32
        lib.mach_host_self.argtypes = []
        lib.mach_host_self.restype = ctypes.c_uint32
        lib.mach_task_self.argtypes = []
        lib.mach_task_self.restype = ctypes.c_uint32
        lib.host_statistics.argtypes = [
            ctypes.c_uint32,
            ctypes.c_int32,
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_uint32),
        ]
        lib.host_statistics.restype = ctypes.c_int32
        lib.host_processor_info.argtypes = [
            ctypes.c_uint32,
            ctypes.c_int32,
            ctypes.POINTER(ctypes.c_uint32),
            ctypes.POINTER(ctypes.POINTER(ctypes.c_int32)),
            ctypes.POINTER(ctypes.c_uint32),
        ]
        lib.host_processor_info.restype = ctypes.c_int32
        lib.vm_deallocate.argtypes = [ctypes.c_uint32, ctypes.c_uint64, ctypes.c_uint64]
        lib.vm_deallocate.restype = ctypes.c_int32
        lib.proc_pid_rusage.argtypes = [ctypes.c_int32, ctypes.c_int32, ctypes.c_void_p]
        lib.proc_pid_rusage.restype = ctypes.c_int32
        _LIBSYSTEM = lib
        return lib
    except OSError:
        return None


def get_mach_timebase() -> Tuple[int, int]:
    """Return (numer, denom) to scale Mach absolute ticks into nanoseconds."""
    global _TIMEBASE
    if _TIMEBASE is not None:
        return _TIMEBASE
    lib = _get_libsystem()
    if lib is None:
        _TIMEBASE = (125, 3)
        return _TIMEBASE
    tb = _MachTimebaseInfo()
    try:
        if lib.mach_timebase_info(ctypes.byref(tb)) == 0 and tb.denom > 0:
            _TIMEBASE = (int(tb.numer), int(tb.denom))
            return _TIMEBASE
    except Exception:
        pass
    _TIMEBASE = (125, 3)
    return _TIMEBASE


def get_host_cpu_ticks() -> Optional[Dict[str, int]]:
    """Return cumulative Mach host CPU ticks via host_statistics."""
    lib = _get_libsystem()
    if lib is None:
        return None
    buf = (ctypes.c_uint32 * CPU_STATE_MAX)()
    count = ctypes.c_uint32(CPU_STATE_MAX)
    try:
        rc = lib.host_statistics(
            lib.mach_host_self(), HOST_CPU_LOAD_INFO, buf, ctypes.byref(count)
        )
        if rc != 0:
            return None
        return {
            "user": int(buf[0]),
            "sys": int(buf[1]),
            "idle": int(buf[2]),
            "nice": int(buf[3]),
        }
    except Exception:
        return None


def get_per_core_cpu_ticks() -> List[Dict[str, int]]:
    """Return per-core cumulative Mach ticks via host_processor_info."""
    lib = _get_libsystem()
    if lib is None:
        return []
    num_cpus = ctypes.c_uint32(0)
    info_ptr = ctypes.POINTER(ctypes.c_int32)()
    info_cnt = ctypes.c_uint32(0)
    cores: List[Dict[str, int]] = []
    try:
        rc = lib.host_processor_info(
            lib.mach_host_self(),
            PROCESSOR_CPU_LOAD_INFO,
            ctypes.byref(num_cpus),
            ctypes.byref(info_ptr),
            ctypes.byref(info_cnt),
        )
        if rc != 0 or num_cpus.value == 0:
            return []
        for idx in range(num_cpus.value):
            base = idx * CPU_STATE_MAX
            cores.append(
                {
                    "core": idx,
                    "user": int(info_ptr[base]),
                    "sys": int(info_ptr[base + 1]),
                    "idle": int(info_ptr[base + 2]),
                    "nice": int(info_ptr[base + 3]),
                }
            )
    except Exception:
        return []
    finally:
        addr = ctypes.cast(info_ptr, ctypes.c_void_p).value
        if addr:
            try:
                lib.vm_deallocate(
                    lib.mach_task_self(),
                    addr,
                    int(info_cnt.value) * ctypes.sizeof(ctypes.c_int32),
                )
            except Exception:
                pass
    return cores


def get_proc_rusage(pid: int) -> Optional[Dict[str, int]]:
    """Return Activity-Monitor-equivalent phys_footprint & scaled CPU ns for owned PIDs."""
    lib = _get_libsystem()
    if lib is None or pid <= 0:
        return None
    ru = _RusageInfoV4()
    try:
        rc = lib.proc_pid_rusage(int(pid), RUSAGE_INFO_V4, ctypes.byref(ru))
        if rc != 0:
            return None
        numer, denom = get_mach_timebase()
        return {
            "phys_footprint": int(ru.ri_phys_footprint),
            "proc_start_abstime": int(ru.ri_proc_start_abstime),
            "resident_size": int(ru.ri_resident_size),
            "wired_size": int(ru.ri_wired_size),
            "user_ns": int((ru.ri_user_time * numer) // denom),
            "system_ns": int((ru.ri_system_time * numer) // denom),
            "disk_read_bytes": int(ru.ri_diskio_bytesread),
            "disk_write_bytes": int(ru.ri_diskio_byteswritten),
            "ri_pageins": int(ru.ri_pageins),
            "ri_logical_writes": int(ru.ri_logical_writes),
            "ri_billed_energy": int(ru.ri_billed_energy),
            "ri_instructions": int(ru.ri_instructions),
            "ri_cycles": int(ru.ri_cycles),
        }
    except Exception:
        return None


def get_nsprocessinfo_state() -> Optional[Dict[str, Any]]:
    """Query NSProcessInfo.processInfo thermalState and isLowPowerModeEnabled via arm64-safe ctypes."""
    try:
        objc = ctypes.CDLL("/usr/lib/libobjc.A.dylib")
        ctypes.CDLL("/System/Library/Frameworks/Foundation.framework/Foundation")
        objc.objc_getClass.restype = ctypes.c_void_p
        objc.objc_getClass.argtypes = [ctypes.c_char_p]
        objc.sel_registerName.restype = ctypes.c_void_p
        objc.sel_registerName.argtypes = [ctypes.c_char_p]

        msg_ptr = ctypes.cast(
            objc.objc_msgSend,
            ctypes.CFUNCTYPE(ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p),
        )
        msg_long = ctypes.cast(
            objc.objc_msgSend,
            ctypes.CFUNCTYPE(ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p),
        )
        msg_bool = ctypes.cast(
            objc.objc_msgSend,
            ctypes.CFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p),
        )
        cls = objc.objc_getClass(b"NSProcessInfo")
        if not cls:
            return None
        pi = msg_ptr(cls, objc.sel_registerName(b"processInfo"))
        if not pi:
            return None
        therm = int(msg_long(pi, objc.sel_registerName(b"thermalState")))
        lpm = bool(msg_bool(pi, objc.sel_registerName(b"isLowPowerModeEnabled")))
        labels = {0: "Nominal", 1: "Fair", 2: "Serious", 3: "Critical"}
        return {
            "thermal_state": therm,
            "thermal_state_label": labels.get(therm, "Unknown"),
            "low_power_mode": 1 if lpm else 0,
        }
    except Exception:
        return None


def _parse_size_to_bytes(token: str) -> int:
    """Convert vm.swapusage tokens like '256.00M' or '1.50G' to integer bytes."""
    m = re.match(r"^\s*([0-9]+(?:\.[0-9]+)?)\s*([KMGT]?)\s*$", token or "", re.I)
    if not m:
        return 0
    val = float(m.group(1))
    unit = m.group(2).upper()
    mult = {"": 1, "K": 1024, "M": 1024**2, "G": 1024**3, "T": 1024**4}.get(unit, 1)
    return int(round(val * mult))


def _collect_sysctl() -> Dict[str, Any]:
    """Read core system metrics in a single sysctl invocation."""
    keys = [
        "kern.boottime",
        "vm.swapusage",
        "hw.memsize",
        "hw.ncpu",
        "hw.perflevel0.physicalcpu",
        "hw.perflevel1.physicalcpu",
        "vm.loadavg",
        "kern.memorystatus_level",
        "kern.memorystatus_vm_pressure_level",
    ]
    rc, out, err = run_cmd(["sysctl", "-n"] + keys, timeout=3.0)
    lines = out.splitlines() if rc == 0 else []

    def line(idx: int) -> str:
        return lines[idx].strip() if idx < len(lines) else ""

    boottime_epoch = 0
    m_boot = re.search(r"sec\s*=\s*(\d+)", line(0))
    if m_boot:
        boottime_epoch = int(m_boot.group(1))

    swap_line = line(1)
    swap_total = "0.00M"
    swap_used = "0.00M"
    m_st = re.search(r"total\s*=\s*([^\s]+)", swap_line)
    m_su = re.search(r"used\s*=\s*([^\s]+)", swap_line)
    if m_st:
        swap_total = m_st.group(1)
    if m_su:
        swap_used = m_su.group(1)

    def parse_int(idx: int, default: int = 0) -> int:
        s = line(idx)
        return int(s) if s.isdigit() else default

    mem_bytes = parse_int(2, 0)
    hw_ncpu = parse_int(3, 8)
    p_cores = parse_int(4, 0)
    e_cores = parse_int(5, 0)

    load_line = line(6)
    load_vals = re.findall(r"[0-9]+(?:\.[0-9]+)?", load_line)
    load_1m = float(load_vals[0]) if len(load_vals) >= 1 else 0.0
    load_5m = float(load_vals[1]) if len(load_vals) >= 2 else 0.0
    load_15m = float(load_vals[2]) if len(load_vals) >= 3 else 0.0

    free_pct = parse_int(7, -1)
    if free_pct < 0:
        mp_rc, mp_out, _ = run_cmd(["memory_pressure", "-Q"], timeout=3.0)
        if mp_rc == 0:
            m_mp = re.search(r"System-wide memory free percentage:\s*(\d+)%", mp_out)
            if m_mp:
                free_pct = int(m_mp.group(1))

    vm_pressure = parse_int(8, -1)
    pressure_map = {1: "normal", 2: "warn", 4: "critical"}

    # Keep the legacy numeric defaults and Governor admission independent
    # from whether reports can label this particular load tuple as measured.
    clean = rc == 0 and not (err or "").strip() and len(lines) == len(keys)
    load_shape = re.fullmatch(r"(?:\{\s*)?\d+(?:\.\d+)?(?:\s+\d+(?:\.\d+)?){2}(?:\s*\})?", load_line)
    complete_load_line = bool(load_shape and load_line.startswith("{") == load_line.endswith("}"))
    cpu_known = bool(clean and line(3).isdigit() and hw_ncpu > 0 and complete_load_line)
    # The legacy extractor above reads ASCII digits only. A Unicode-matched
    # shape cannot establish that its numeric values were actually read.
    load_avg_acquired = clean and complete_load_line and load_line.isascii()
    return {
        "governor_cpu_observed": cpu_known,
        "governor_pressure_observed": clean and vm_pressure in (1,2,4),
        "boottime_epoch": boottime_epoch,
        "swap_total": swap_total,
        "swap_used": swap_used,
        "swap_total_bytes": _parse_size_to_bytes(swap_total),
        "swap_used_bytes": _parse_size_to_bytes(swap_used),
        "mem_bytes": mem_bytes,
        "mem_gib": round(mem_bytes / (1024**3), 1) if mem_bytes else 0.0,
        "hw_ncpu": hw_ncpu,
        "p_cores": p_cores,
        "e_cores": e_cores,
        "load_1m": load_1m,
        "load_5m": load_5m,
        "load_15m": load_15m,
        "load_avg_acquired": load_avg_acquired,
        "free_pct": free_pct,
        "vm_pressure": vm_pressure,
        "vm_pressure_label": pressure_map.get(vm_pressure, "unknown"),
    }


def _collect_vm_stat() -> Dict[str, Any]:
    """Parse Mach VM page breakdown from vm_stat."""
    rc, out, _ = run_cmd(["vm_stat"], timeout=3.0)
    page_size = 16384
    pages: Dict[str, int] = {}
    if rc != 0 or not out:
        return {"page_size": page_size, "pages": {}, "bytes": {}}

    m_ps = re.search(r"page size of (\d+) bytes", out)
    if m_ps:
        page_size = int(m_ps.group(1))

    key_map = {
        "Pages free": "free",
        "Pages active": "active",
        "Pages inactive": "inactive",
        "Pages speculative": "speculative",
        "Pages throttled": "throttled",
        "Pages wired down": "wired",
        "Pages purgeable": "purgeable",
        "File-backed pages": "file_backed",
        "Anonymous pages": "anonymous",
        "Pages stored in compressor": "compressor_stored",
        "Pages occupied by compressor": "compressor_occupied",
        "Decompressions": "decompressions",
        "Compressions": "compressions",
        "Pageins": "pageins",
        "Pageouts": "pageouts",
        "Swapins": "swapins",
        "Swapouts": "swapouts",
    }
    for ln in out.splitlines():
        if ":" not in ln:
            continue
        k, v = ln.split(":", 1)
        k_clean = k.strip().strip('"')
        norm = key_map.get(k_clean)
        if norm:
            digits = re.sub(r"[^\d]", "", v)
            if digits:
                pages[norm] = int(digits)

    byte_keys = (
        "free",
        "active",
        "inactive",
        "speculative",
        "wired",
        "purgeable",
        "file_backed",
        "anonymous",
        "compressor_stored",
        "compressor_occupied",
    )
    byte_map = {k: pages.get(k, 0) * page_size for k in byte_keys}
    return {"page_size": page_size, "pages": pages, "bytes": byte_map}


def _collect_disk() -> Dict[str, Any]:
    """Measure APFS Data volume space via df -P -k $HOME."""
    rc, out, err = run_cmd(["df", "-P", "-k", HOME], timeout=3.0)
    total_kb = used_kb = avail_kb = cap_pct = 0
    mount = "/System/Volumes/Data"
    disk_observed = False
    if rc == 0 and out:
        lines = out.strip().splitlines()
        if len(lines) >= 2:
            parts = lines[1].split()
            if len(parts) >= 6:
                total_kb = int(parts[1]) if parts[1].isdigit() else 0
                used_kb = int(parts[2]) if parts[2].isdigit() else 0
                avail_kb = int(parts[3]) if parts[3].isdigit() else 0
                cap_str = parts[4].rstrip("%")
                cap_pct = int(cap_str) if cap_str.isdigit() else 0
                mount = parts[5]
                disk_observed = bool(not (err or "").strip() and len(lines) == 2 and
                                     len(parts) >= 6 and all(v.isdigit() for v in parts[1:4])
                                     and re.fullmatch(r"\d{1,3}%", parts[4]) and 0 <= cap_pct <= 100
                                     and total_kb > 0 and used_kb <= total_kb and avail_kb <= total_kb)
    avail_gib = round(avail_kb / 1048576.0, 1)
    critical = (avail_kb > 0 and avail_kb < 15728640) or cap_pct > 90
    return {
        "governor_disk_observed": disk_observed,
        "mount": mount,
        "total_kb": total_kb,
        "used_kb": used_kb,
        "avail_kb": avail_kb,
        "total_bytes": total_kb * 1024,
        "used_bytes": used_kb * 1024,
        "avail_bytes": avail_kb * 1024,
        "avail_gib": avail_gib,
        "capacity_pct": cap_pct,
        "critical": bool(critical),
    }


def _collect_pmset_fast() -> Dict[str, Any]:
    """Collect sysload, battery summary, and lowpowermode without streaming logs."""
    rc_sys, out_sys, err_sys = run_cmd(["pmset", "-g", "sysload"], timeout=3.0)
    combined = user_lvl = batt_lvl = thermal = "Unknown"
    thermal_values = []
    if rc_sys == 0 and out_sys:
        for ln in out_sys.splitlines():
            if "=" not in ln:
                continue
            lhs, rhs = ln.split("=", 1)
            val = rhs.strip()
            lhs_l = lhs.lower()
            if "combined level" in lhs_l:
                combined = val
            elif "user level" in lhs_l:
                user_lvl = val
            elif "battery level" in lhs_l:
                batt_lvl = val
            elif "thermal level" in lhs_l:
                thermal = val
                if lhs_l.strip() == "thermal level":
                    thermal_values.append(val.lower())

    thermal_healthy = thermal.lower() in ("great", "ok")

    rc_b, out_b, err_b = run_cmd(["pmset", "-g", "batt"], timeout=3.0)
    source = "Unknown"
    on_battery = False
    battery_pct: Optional[int] = None
    battery_state = "unknown"
    time_remaining = ""
    if rc_b == 0 and out_b:
        lines = out_b.splitlines()
        if lines:
            m_src = re.search(r"'([^']+)'", lines[0])
            if m_src:
                source = m_src.group(1)
            on_battery = "Battery Power" in lines[0]
        for ln in lines[1:]:
            if "InternalBattery" not in ln:
                continue
            m_pct = re.search(r"(\d+)%", ln)
            if m_pct:
                battery_pct = int(m_pct.group(1))
            parts = [p.strip() for p in ln.split(";")]
            if len(parts) >= 2:
                battery_state = parts[1]
            if len(parts) >= 3:
                m_rem = re.search(r"(\d+:\d+)\s+remaining", parts[2])
                if m_rem:
                    time_remaining = m_rem.group(1)
            break

    ns_info = get_nsprocessinfo_state()
    lpm: Optional[int] = None
    lpm_observed = False
    if ns_info is not None:
        lpm = ns_info["low_power_mode"]
        lpm_observed = type(lpm) is int and lpm in (0,1)
    else:
        rc_pm, out_pm, err_pm = run_cmd(["pmset", "-g"], timeout=3.0)
        if rc_pm == 0 and out_pm:
            m_lpm = re.search(r"lowpowermode\s+(\d+)", out_pm)
            if m_lpm:
                lpm = int(m_lpm.group(1))
                exact = re.findall(r"^\s*lowpowermode\s+([01])\s*$", out_pm, re.MULTILINE)
                lpm_observed = not (err_pm or "").strip() and len(exact) == 1 and int(exact[0]) == lpm
    if lpm is None:
        lpm = 0

    battery_healthy = not (on_battery and battery_pct is not None and battery_pct <= 20)
    if on_battery:
        batt_tag = f"{battery_pct if battery_pct is not None else '?'}%(batt)"
    elif battery_pct is not None:
        batt_tag = f"AC({battery_pct}%)"
    else:
        batt_tag = "AC"

    therm_state = ns_info["thermal_state"] if ns_info else (0 if thermal_healthy else 2)
    therm_state_label = (
        ns_info["thermal_state_label"]
        if ns_info
        else ("Nominal" if thermal_healthy else "Elevated")
    )

    return {
        "sysload": {
            "combined": combined,
            "user": user_lvl,
            "battery": batt_lvl,
            "thermal": thermal,
            "governor_thermal_observed": bool(rc_sys == 0 and not (err_sys or "").strip()
                and thermal_values == [thermal.strip().lower()] and thermal_values[0] in ("great","ok","fair","poor","serious","critical")
                and (not ns_info or (type(therm_state) is int and therm_state in (0,1,2,3)
                                     and not (thermal_healthy and therm_state >= 2)))),
            "thermal_healthy": thermal_healthy,
            "thermal_state": therm_state,
            "thermal_state_label": therm_state_label,
        },
        "power": {
            "governor_power_source_observed": bool(rc_b == 0 and not (err_b or "").strip()
                and source in ("AC Power","Battery Power")
                and re.fullmatch(r"Now drawing from '(?:AC Power|Battery Power)'", out_b.splitlines()[0].strip())),
            "governor_lpm_observed": lpm_observed,
            "source": source,
            "on_battery": on_battery,
            "battery_pct": battery_pct,
            "battery_state": battery_state,
            "time_remaining": time_remaining,
            "low_power_mode": lpm,
            "battery_healthy": battery_healthy,
            "batt_log_tag": batt_tag,
        },
    }


def collect_disk_io(
    ro_conn=None,
    prev_sample: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Collect non-blocking disk I/O counters & deltas via ioreg IOBlockStorageDriver."""
    now = int(time.time())
    mono = time.monotonic()
    rc, out, _ = run_cmd(
        ["ioreg", "-r", "-c", "IOBlockStorageDriver", "-a"], timeout=3.0, text=False
    )
    empty: Dict[str, Any] = {
        "available": False,
        "epoch": now,
        "monotonic": mono,
        "driver_count": 0,
        "read_bytes": 0,
        "write_bytes": 0,
        "read_ops": 0,
        "write_ops": 0,
        "read_errors": 0,
        "write_errors": 0,
        "total_errors": 0,
        "read_retries": 0,
        "write_retries": 0,
        "read_time_ns": 0,
        "write_time_ns": 0,
        "avg_read_latency_ms": 0.0,
        "avg_write_latency_ms": 0.0,
        "delta_available": False,
        "delta": {},
        "drivers": [],
    }
    if rc != 0 or not out:
        return empty
    try:
        items = plistlib.loads(out)
    except Exception:
        return empty
    if not isinstance(items, list) or not items:
        return empty

    read_bytes = write_bytes = 0
    read_ops = write_ops = 0
    read_errs = write_errs = 0
    read_retries = write_retries = 0
    read_time_ns = write_time_ns = 0
    drivers: List[Dict[str, Any]] = []

    for idx, drv in enumerate(items):
        if not isinstance(drv, dict):
            continue
        stats = drv.get("Statistics")
        if not isinstance(stats, dict):
            continue
        rb = int(stats.get("Bytes (Read)", 0) or 0)
        wb = int(stats.get("Bytes (Write)", 0) or 0)
        ro = int(stats.get("Operations (Read)", 0) or 0)
        wo = int(stats.get("Operations (Write)", 0) or 0)
        re_cnt = int(stats.get("Errors (Read)", 0) or 0)
        we_cnt = int(stats.get("Errors (Write)", 0) or 0)
        rr = int(stats.get("Retries (Read)", 0) or 0)
        wr = int(stats.get("Retries (Write)", 0) or 0)
        rt = int(stats.get("Total Time (Read)", 0) or 0)
        wt = int(stats.get("Total Time (Write)", 0) or 0)

        read_bytes += rb
        write_bytes += wb
        read_ops += ro
        write_ops += wo
        read_errs += re_cnt
        write_errs += we_cnt
        read_retries += rr
        write_retries += wr
        read_time_ns += rt
        write_time_ns += wt
        drivers.append(
            {
                "index": idx,
                "name": str(drv.get("IORegistryEntryName") or f"driver_{idx}"),
                "read_bytes": rb,
                "write_bytes": wb,
                "read_ops": ro,
                "write_ops": wo,
                "errors": re_cnt + we_cnt,
            }
        )

    if not drivers:
        return empty

    prev = prev_sample
    if prev is None and ro_conn is not None:
        cached_prev = get_cached(
            ro_conn, "disk_io_baseline_v3", now=now, max_age_override=3600
        )
        if isinstance(cached_prev, dict) and cached_prev.get("available"):
            prev = cached_prev
        else:
            rows = ro_query(
                ro_conn,
                "SELECT epoch, payload_json FROM telemetry_samples ORDER BY epoch DESC LIMIT 1",
            )
            if rows:
                try:
                    pjson = json.loads(rows[0]["payload_json"] or "{}")
                    if isinstance(pjson, dict) and isinstance(pjson.get("disk_io"), dict):
                        prev = pjson["disk_io"]
                except (ValueError, TypeError):
                    prev = None

    delta_available = False
    delta: Dict[str, Any] = {}
    if isinstance(prev, dict) and prev.get("available"):
        prev_mono = prev.get("monotonic")
        prev_epoch = int(prev.get("epoch", 0) or 0)
        if (
            isinstance(prev_mono, (int, float))
            and mono > float(prev_mono)
            and abs(now - prev_epoch) < 2
        ):
            dt = float(mono - float(prev_mono))
        else:
            dt = float(now - prev_epoch) if prev_epoch > 0 else 0.0

        d_rb = read_bytes - int(prev.get("read_bytes", 0) or 0)
        d_wb = write_bytes - int(prev.get("write_bytes", 0) or 0)
        d_ro = read_ops - int(prev.get("read_ops", 0) or 0)
        d_wo = write_ops - int(prev.get("write_ops", 0) or 0)
        d_err = (read_errs + write_errs) - int(prev.get("total_errors", 0) or 0)
        d_rt = read_time_ns - int(prev.get("read_time_ns", 0) or 0)
        d_wt = write_time_ns - int(prev.get("write_time_ns", 0) or 0)

        if dt > 0.0 and min(d_rb, d_wb, d_ro, d_wo, d_rt, d_wt) >= 0:
            delta_available = True
            delta = {
                "dt_seconds": round(dt, 3),
                "read_bytes_delta": d_rb,
                "write_bytes_delta": d_wb,
                "read_ops_delta": d_ro,
                "write_ops_delta": d_wo,
                "errors_delta": max(0, d_err),
                "read_time_ns_delta": d_rt,
                "write_time_ns_delta": d_wt,
                "read_bytes_per_sec": round(d_rb / dt, 1),
                "write_bytes_per_sec": round(d_wb / dt, 1),
                "read_iops": round(d_ro / dt, 2),
                "write_iops": round(d_wo / dt, 2),
                "avg_read_latency_ms": round((d_rt / d_ro) / 1e6, 3) if d_ro > 0 else 0.0,
                "avg_write_latency_ms": round((d_wt / d_wo) / 1e6, 3) if d_wo > 0 else 0.0,
            }

    return {
        "available": True,
        "epoch": now,
        "monotonic": mono,
        "driver_count": len(drivers),
        "read_bytes": read_bytes,
        "write_bytes": write_bytes,
        "read_ops": read_ops,
        "write_ops": write_ops,
        "read_errors": read_errs,
        "write_errors": write_errs,
        "total_errors": read_errs + write_errs,
        "read_retries": read_retries,
        "write_retries": write_retries,
        "read_time_ns": read_time_ns,
        "write_time_ns": write_time_ns,
        "avg_read_latency_ms": round((read_time_ns / read_ops) / 1e6, 3) if read_ops > 0 else 0.0,
        "avg_write_latency_ms": round((write_time_ns / write_ops) / 1e6, 3) if write_ops > 0 else 0.0,
        "delta_available": delta_available,
        "delta": delta,
        "drivers": drivers,
    }


def collect_fast_telemetry(cfg: Dict[str, int], ro_conn=None) -> Dict[str, Any]:
    """Collect complete hot-path hardware, VM, disk, disk I/O, power, and heavy-gate telemetry."""
    now = int(time.time())
    ts_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now))

    sys_m = _collect_sysctl()
    vm_m = _collect_vm_stat()
    disk_m = _collect_disk()
    disk_io_m = collect_disk_io(ro_conn=ro_conn)
    pm_m = _collect_pmset_fast()
    host_ticks = get_host_cpu_ticks()
    core_ticks = get_per_core_cpu_ticks()

    heavy_last = read_epoch(HEAVY_STAMP)
    heavy_age = (now - heavy_last) if heavy_last > 0 else None
    heavy_interval = cfg["HEAVY_INTERVAL"]
    heavy_due = heavy_last == 0 or (heavy_age is not None and heavy_age >= heavy_interval)

    vm_pressure = sys_m["vm_pressure"]
    thermal_healthy = pm_m["sysload"]["thermal_healthy"]
    thermal_lvl = pm_m["sysload"]["thermal"]
    batt_healthy = pm_m["power"]["battery_healthy"]
    batt_pct = pm_m["power"]["battery_pct"]
    lpm = pm_m["power"]["low_power_mode"]

    heavy_eligible = False
    if disk_m["critical"]:
        heavy_eligible = True
        gate_reason = "critical_disk_override"
    elif not heavy_due:
        rem = max(0, heavy_interval - (heavy_age or 0))
        gate_reason = f"cooldown_remaining_{rem}s"
    elif vm_pressure >= 2:
        gate_reason = f"vm_pressure_{sys_m['vm_pressure_label']}"
    elif not thermal_healthy:
        gate_reason = f"thermal_{thermal_lvl}"
    elif not batt_healthy:
        gate_reason = f"low_battery_{batt_pct}%"
    elif lpm == 1:
        gate_reason = "low_power_mode"
    else:
        heavy_eligible = True
        gate_reason = "eligible"

    uptime_sec = max(0, now - sys_m["boottime_epoch"]) if sys_m["boottime_epoch"] else 0

    return {
        "timestamp": ts_iso,
        "epoch": now,
        "governor_inputs": {
            "cpu": sys_m.get("governor_cpu_observed") is True,
            "pressure": sys_m.get("governor_pressure_observed") is True,
            "disk": disk_m.get("governor_disk_observed") is True,
            "thermal": pm_m["sysload"].get("governor_thermal_observed") is True,
            "power_source": pm_m["power"].get("governor_power_source_observed") is True,
            "lpm": pm_m["power"].get("governor_lpm_observed") is True,
        },
        "uptime_seconds": uptime_sec,
        "memory": {
            "total_gib": sys_m["mem_gib"],
            "total_bytes": sys_m["mem_bytes"],
            "free_pct": sys_m["free_pct"],
            "vm_pressure_level": sys_m["vm_pressure"],
            "vm_pressure_label": sys_m["vm_pressure_label"],
            "swap_used": sys_m["swap_used"],
            "swap_total": sys_m["swap_total"],
            "swap_used_bytes": sys_m["swap_used_bytes"],
            "swap_total_bytes": sys_m["swap_total_bytes"],
            "vm_stat": vm_m,
        },
        "cpu": {
            "hw_ncpu": sys_m["hw_ncpu"],
            "p_cores": sys_m["p_cores"],
            "e_cores": sys_m["e_cores"],
            "load_1m": sys_m["load_1m"],
            "load_5m": sys_m["load_5m"],
            "load_15m": sys_m["load_15m"],
            "load_avg_acquired": sys_m.get("load_avg_acquired") is True,
            "host_ticks": host_ticks,
            "per_core_ticks": core_ticks,
        },
        "disk": disk_m,
        "disk_io": disk_io_m,
        "power": pm_m["power"],
        "sysload": pm_m["sysload"],
        "heavy_pass": {
            "last_run_epoch": heavy_last,
            "age_seconds": heavy_age,
            "interval_seconds": heavy_interval,
            "eligible_now": heavy_eligible,
            "gate_reason": gate_reason,
        },
    }
