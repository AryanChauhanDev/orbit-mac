"""Darwin host and process counters shared by the CLI and the live worker."""
import ctypes
from functools import lru_cache
from typing import Any, Dict, List, Optional, Tuple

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


@lru_cache(maxsize=1)
def host_port():
    # One send right is enough for the lifetime of the process.
    return _get_libsystem().mach_host_self()


def get_host_cpu_ticks() -> Optional[Dict[str, int]]:
    """Return cumulative Mach host CPU ticks via host_statistics."""
    lib = _get_libsystem()
    if lib is None:
        return None
    buf = (ctypes.c_uint32 * CPU_STATE_MAX)()
    count = ctypes.c_uint32(CPU_STATE_MAX)
    try:
        rc = lib.host_statistics(
            host_port(), HOST_CPU_LOAD_INFO, buf, ctypes.byref(count)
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
            host_port(),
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
