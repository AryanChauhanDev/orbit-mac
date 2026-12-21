"""Local Mac sampler. No app control, network listener or per-tick file writes."""
import ctypes as C
import fcntl
import json
import os
import selectors
import socket
import stat
import sys
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import live_devices, mach

ROOT = Path.home() / ".orbit-live"
SOCKET = ROOT / "metrics.sock"


def rate(new, old, seconds):
    if new is None or old is None or not 0 < seconds <= 3 or new < old:
        return None
    return (new - old) / seconds


class Interface(C.Structure):
    pass


Interface._fields_ = [
    ("next", C.POINTER(Interface)), ("name", C.c_char_p), ("flags", C.c_uint),
    ("addr", C.POINTER(C.c_ubyte)), ("mask", C.c_void_p), ("dst", C.c_void_p),
    ("data", C.POINTER(C.c_uint32)),
]


def network(lib):
    head = C.POINTER(Interface)()
    if lib.getifaddrs(C.byref(head)):
        return {}
    interfaces = {}
    try:
        node = head
        while node:
            row = node.contents
            if row.addr and row.addr[1] == 18 and row.data and row.name.startswith(b"en"):
                # Darwin AF_LINK, struct if_data, physical en* only.
                interfaces[row.name] = (row.data[10], row.data[11])
            node = row.next
    finally:
        lib.freeifaddrs(head)
    return interfaces


def sysctl(lib, name, words=1):
    buf = (C.c_uint64 * words)()
    size = C.c_size_t(C.sizeof(buf))
    if lib.sysctlbyname(name, buf, C.byref(size), None, 0):
        return None
    return buf


def memory(lib):
    vm = (C.c_uint32 * 64)()
    count = C.c_uint32(len(vm))
    swap = sysctl(lib, b"vm.swapusage", 4)
    pressure = sysctl(lib, b"kern.memorystatus_vm_pressure_level")
    total = sysctl(lib, b"hw.memsize")
    result = dict(swap=swap[2] if swap else None,
                  pressure={1:"normal", 2:"warning", 4:"critical"}.get(pressure[0]) if pressure else None)
    if not lib.host_statistics64(mach.host_port(), 4, vm, C.byref(count)) and count.value >= 33:
        page = os.sysconf("SC_PAGE_SIZE")
        result.update(compressed=vm[32]*page, nonfree=total[0]-vm[0]*page if total else None)
    return result


def expensive():
    """Read native sensor counters without starting helper processes."""
    start = time.thread_time()
    try:
        result = live_devices.sample()
    except (OSError, AttributeError, ValueError, C.ArgumentError):
        result = {}
    result.update(mach.get_nsprocessinfo_state() or {})
    result["at"] = time.time()
    result["cost"] = time.thread_time() - start
    return result


class Sampler:
    def __init__(self):
        self.lib = C.CDLL(None)
        self.proc = C.CDLL("/usr/lib/libproc.dylib")
        self.scale = mach.get_mach_timebase()
        self.last = None
        self.ticks = {}
        self.processes = {}
        self.net = {}
        self.energy = None
        self.denied_until = {}
        self.ids = (C.c_int * 8192)()
        self.usage = (C.c_uint64 * 128)()
        self.usage_ptr = C.byref(self.usage)

    def sample(self, now):
        gap = now - self.last if self.last else 0
        self.last = now
        ticks = mach.get_host_cpu_ticks() or {}
        delta = [ticks[k]-self.ticks[k] for k in ticks if k in self.ticks]
        cpu = None
        if 0 < gap <= 3 and len(delta) == 4 and min(delta) >= 0 and sum(delta):
            cpu = 100 * (1 - (ticks["idle"]-self.ticks["idle"])/sum(delta))
        self.ticks = ticks
        net = network(self.lib)
        out = dict(at=now, cpu=cpu, gap=not 0 < gap <= 3, **memory(self.lib))
        for i, label in enumerate(("rx","tx")):
            if net and net.keys() == self.net.keys():
                values = [rate(net[k][i], self.net[k][i], gap) for k in net]
                if None not in values:
                    out[label] = sum(values)
        self.net = net
        volume = os.statvfs("/")
        out["free"] = volume.f_bavail * volume.f_frsize
        ids = self.ids
        count = self.proc.proc_listallpids(ids, C.sizeof(ids))
        buf = self.usage
        current, busy = {}, []
        own = os.getpid()
        if out["gap"] or len(self.denied_until) > 8192:
            self.denied_until.clear()
        usage = self.proc.proc_pid_rusage
        ptr = self.usage_ptr
        factor = self.scale[0] / self.scale[1] / (1e7 * gap) if not out["gap"] else None
        for pid in ids[:max(count, 0)]:
            if pid <= 0 or self.denied_until.get(pid, 0) > now:
                continue
            # The smaller v0 contains CPU and start ticks. Only the worker
            # needs the additional energy fields from v6.
            if usage(pid, 6 if pid == own else 0, ptr):
                self.denied_until[pid] = now + 15
                continue
            # rusage_info_v6 start time disambiguates reused PIDs.
            ident = (pid, buf[10])
            ticks_used = buf[2] + buf[3]
            current[ident] = ticks_used
            start = self.processes.get(ident)
            pct = None
            if factor and start is not None and ticks_used >= start:
                pct = (ticks_used - start) * factor
                if pct > 0:
                    busy.append((pct, pid))
            if pid == own:
                out.update(self_cpu=pct, self_rss=buf[8], self_nj_s=rate(buf[42], self.energy, gap))
                self.energy = buf[42]
        self.processes = current
        out.update(visible=len(current), listed=count if count > 0 else None,
                   top=[(round(pct, 2), pid) for pct, pid in sorted(busy, reverse=True)[:5]])
        return out


class ProbePolicy:
    """A reversible trial affects only this worker's optional sensor frequency."""
    def __init__(self):
        self.interval = 1
        self.window = []
        self.before = None
        self.cooldown = 0
        self.history = deque(maxlen=24)

    def observe(self, now, cpu, child, blocked=False):
        if blocked or cpu is None or child is None:
            if self.interval != 1:
                self.history.append(dict(at=now, result="reset", reason="pause or discontinuity"))
            self.interval, self.before = 1, None
            self.cooldown = now + 60
            self.window.clear()
            return
        if now < self.cooldown or self.interval == 5 and self.before is None:
            return
        self.window.append((cpu,child))
        if len(self.window) < 60:
            return
        total, helper = (sum(column) / len(self.window) for column in zip(*self.window))
        self.window.clear()
        if self.before is None:
            if total > 0.1 and helper > 0.03:
                self.before = (total, helper)
                self.interval = 5
                self.history.append(dict(at=now, result="trial", reason="probe CPU above budget",
                                         cpu_before=total, probe_before=helper, seconds=5))
        else:
            base, cost = self.before
            improved = total < base and helper < cost * 0.75
            self.interval = 5 if improved else 1
            self.before = None
            self.history.append(dict(at=now, result="kept" if improved else "rolled back",
                                     cpu_before=base, cpu_after=total, probe_before=cost,
                                     probe_after=helper, seconds=self.interval))
            failures = sum(e["result"] == "rolled back" for e in self.history)
            self.cooldown = now + min(3600, 300 * 2**failures)


def save_history(path, events):
    """Persist only bounded scheduling evidence. No process list or personal data."""
    import tempfile
    fd, name = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "w") as output:
            json.dump(list(events), output, allow_nan=False)
            output.flush()
            os.fsync(output.fileno())
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def load_history(path):
    try:
        with path.open() as source:
            entries = json.loads(source.read(32768))
        if isinstance(entries, list):
            return [r for r in entries[-24:] if isinstance(r, dict)
                    and r.get("result") in ("trial", "kept", "rolled back", "reset")
                    and isinstance(r.get("at"), (float, int))]
    except (OSError, ValueError):
        pass
    return []


def loop(listener, worker):
    sampler = Sampler()
    policy = ProbePolicy()
    journal = ROOT / "schedule.json"
    policy.history.extend(load_history(journal))
    if policy.history and policy.history[-1]["result"] in ("trial", "kept"):
        # A new process always starts at the default interval.
        policy.history.append(dict(at=time.time(), result="reset", reason="worker restart"))
    journal_ok = True
    latest = b'{"available":false}\n'
    pending = None
    slow = {}
    deadline = next_probe = last = 0
    seq = 0
    with selectors.DefaultSelector() as events:
        events.register(listener, selectors.EVENT_READ)
        while True:
            if events.select(max(0, deadline-time.monotonic())):
                conn, _ = listener.accept()
                with conn:
                    conn.setblocking(False)
                    try:
                        conn.sendall(latest)
                    except OSError:
                        pass
            tick = time.monotonic()
            if tick < deadline:
                continue
            now = time.time()
            row = sampler.sample(now)
            row["lag_ms"] = max(0, (tick-deadline)*1000) if deadline and not row["gap"] else None
            deadline = tick + 1 if row["gap"] else deadline + 1
            if row["gap"]:
                slow, next_probe = {}, 0
                sampler.denied_until.clear()
            helper = None
            if pending and pending.done():
                result = pending.result()
                pending = None
                if not row["gap"] and 0 <= now-result["at"] < 3:
                    helper = 100 * result["cost"] / (now-last)
                    dt = result["at"]-slow.get("at", result["at"])
                    for key in ("read","write"):
                        if key in slow and key in result and result.get("drivers") == slow.get("drivers") and 0 < dt <= 8 and result[key] >= slow[key]:
                            result[key+"_s"] = (result[key]-slow[key])/dt
                    slow = result
            if helper is None and pending is None and slow:
                helper = 0.0
            last = now
            total = row.get("self_cpu")  # already includes the native sensor thread
            paused = os.path.lexists(Path.home()/".config/sys-optimizer.emergency-disable")
            previous = policy.history[-1] if policy.history else None
            sensors_ok = slow and now-slow["at"] <= policy.interval+3 and any(
                k in slow for k in ("gpu", "battery", "read"))
            if helper is not None or not sensors_ok or paused:
                policy.observe(now, total, helper, paused or row["gap"] or not sensors_ok or not journal_ok)
            if policy.history and policy.history[-1] is not previous:
                try:
                    save_history(journal, policy.history)
                except OSError:
                    journal_ok = False
                    policy.observe(now, None, None, blocked=True)
            if paused or not journal_ok:
                next_probe = min(next_probe, tick + policy.interval)
            row["journal_ok"] = journal_ok
            if pending is None and tick >= next_probe:
                pending = worker.submit(expensive)
                next_probe = deadline + policy.interval - 1 - 0.05
            seq += 1
            row.update(seq=seq, available=True, sensors=slow, probe_seconds=policy.interval,
                       events=list(policy.history)[-4:], paused=paused, cpu_with_probes=total)
            latest = json.dumps(row, allow_nan=False, separators=(",",":")).encode()+b"\n"


def bind_monitor(listener, endpoint):
    """Darwin limits sun_path to 104 bytes, including the terminator."""
    if len(os.fsencode(endpoint)) < 104:
        listener.bind(str(endpoint))
        return
    # Only the address passed to bind needs to be short. The socket stays
    # inside the same locked, private monitor directory after alias cleanup.
    import tempfile
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="orbit-bind-") as tmp:
        alias = Path(tmp) / "live"
        alias.symlink_to(endpoint.parent.absolute(), target_is_directory=True)
        listener.bind(str(alias / endpoint.name))


def main():
    if sys.platform != "darwin":
        raise SystemExit("Live metrics require macOS")
    os.umask(0o077)
    ROOT.mkdir(mode=0o700, exist_ok=True)
    info = ROOT.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise SystemExit("Private monitor directory required")
    with socket.socket(socket.AF_UNIX) as listener, ThreadPoolExecutor(max_workers=1) as worker:
        lock = os.open(ROOT/"lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if os.path.lexists(SOCKET):
            if not stat.S_ISSOCK(SOCKET.lstat().st_mode):
                raise SystemExit("Unexpected file at monitor endpoint")
            SOCKET.unlink()
        bind_monitor(listener, SOCKET)
        listener.listen(8)
        loop(listener, worker)


if __name__ == "__main__":
    main()
