"""Process coalition intelligence, CPU usage deltas, orphan sweep, and alerts."""

import errno
import hashlib
import json
import math
import os
import re
import signal
import time
from typing import Any, Dict, List, Optional, Set, Tuple

from sys_optimizer.core import (
    ALERT_STAMP,
    IDLE_APP_STATE_FILE,
    atomic_write_text,
    read_epoch,
    run_cmd,
)
from sys_optimizer.telemetry import (
    get_host_cpu_ticks,
    get_per_core_cpu_ticks,
    get_proc_rusage,
)

_ORPHAN_PROTECTED_RE = re.compile(
    r"(?:Postgres|Antigravity|Grok Build|Cursor|Safari)\.app|/colima(\s|$)|/limactl(\s|$)|"
    r"/postgres(\s|$)|codex|chatgpt|^/(?:System|usr|bin|sbin|Library/Apple)/",
    re.IGNORECASE,
)
_ORPHAN_TARGET_RE = re.compile(r"^(?:/[^/\s]+)*/(?:chrome-headless-shell|wan-venv/bin/ffmpeg)(?:\s|$)")
_CPU_CENSUS_ETIME_RE = re.compile(r"(?:(?:[0-9]+-)?[0-9]+:)?[0-5]?[0-9]:[0-5]?[0-9]")


def _calc_tick_pcts(cur: Dict[str, int], prev: Dict[str, int]) -> Optional[Dict[str, float]]:
    du = cur["user"] - prev["user"]
    ds = cur["sys"] - prev["sys"]
    di = cur["idle"] - prev["idle"]
    dn = cur["nice"] - prev["nice"]
    if min(du, ds, di, dn) < 0:
        return None
    total = du + ds + di + dn
    if total <= 0:
        return None
    user_p = round((du + dn) * 100.0 / total, 1)
    sys_p = round(ds * 100.0 / total, 1)
    idle_p = round(di * 100.0 / total, 1)
    busy_p = round(max(0.0, min(100.0, 100.0 - idle_p)), 1)
    return {
        "user_pct": user_p,
        "sys_pct": sys_p,
        "idle_pct": idle_p,
        "busy_pct": busy_p,
    }


def compute_cpu_usage(
    cpu_telemetry: Dict[str, Any],
    ro_conn=None,
    sample_if_missing: bool = False,
    sample_delay: float = 0.08,
    *,
    sample_epoch: Optional[int] = None,
) -> Dict[str, Any]:
    """Compute CPU deltas only from an earlier stored or existing live baseline."""
    cur_host = cpu_telemetry.get("host_ticks")
    cur_cores = cpu_telemetry.get("per_core_ticks") or []
    wall_epoch = int(time.time())
    acquired = wall_epoch if sample_epoch is None else sample_epoch
    ordered_sample = type(acquired) is int and 0 < acquired <= wall_epoch

    prev_host: Optional[Dict[str, int]] = None
    prev_cores: Dict[int, Dict[str, int]] = {}
    baseline_age: Optional[int] = None
    source = "unavailable"
    baseline_status = "missing" if ordered_sample else "timestamp_unverified"

    if ordered_sample and ro_conn is not None:
        try:
            row = ro_conn.execute(
                "SELECT epoch, user_ticks, sys_ticks, idle_ticks, nice_ticks, per_core_json "
                "FROM mach_cpu_baseline WHERE id = 1"
            ).fetchone()
            if row:
                recorded = row["epoch"]
                if type(recorded) is not int or recorded <= 0:
                    baseline_status = "timestamp_unverified"
                elif recorded >= acquired:
                    # Equal integer-second timestamps also don't prove order.
                    baseline_status = "not_earlier"
                else:
                    prev_host = {
                        "user": int(row["user_ticks"]),
                        "sys": int(row["sys_ticks"]),
                        "idle": int(row["idle_ticks"]),
                        "nice": int(row["nice_ticks"]),
                    }
                    baseline_status = "earlier"
                    baseline_age = acquired - recorded
                    try:
                        for item in json.loads(row["per_core_json"] or "[]"):
                            prev_cores[int(item["core"])] = item
                    except (ValueError, TypeError, KeyError):
                        prev_cores = {}
        except Exception:
            prev_host = None

    host_pcts = _calc_tick_pcts(cur_host, prev_host) if cur_host and prev_host else None
    if host_pcts is not None:
        source = "sqlite_baseline"
    elif (cur_host and baseline_status not in ("not_earlier", "timestamp_unverified")
          and (sample_if_missing or prev_host is None)):
        # Keep the existing fallback for a missing baseline or an
        # explicitly requested sample, not for a known ordering anomaly.
        time.sleep(sample_delay)
        h2 = get_host_cpu_ticks()
        c2 = get_per_core_cpu_ticks()
        if h2:
            host_pcts = _calc_tick_pcts(h2, cur_host)
            if host_pcts is not None:
                source = "live_sample"
                prev_cores = {int(c["core"]): c for c in cur_cores}
                cur_cores = c2
                cpu_telemetry["host_ticks"] = h2
                cpu_telemetry["per_core_ticks"] = c2

    core_pcts: List[Dict[str, Any]] = []
    for c in cur_cores:
        cid = int(c["core"])
        prev_c = prev_cores.get(cid)
        pct = _calc_tick_pcts(c, prev_c) if prev_c else None
        entry: Dict[str, Any] = {"core": cid}
        if pct:
            entry.update(pct)
        core_pcts.append(entry)

    return {
        "source": source,
        "baseline_age_seconds": baseline_age,
        "baseline_status": baseline_status,
        "user_pct": host_pcts["user_pct"] if host_pcts else None,
        "sys_pct": host_pcts["sys_pct"] if host_pcts else None,
        "idle_pct": host_pcts["idle_pct"] if host_pcts else None,
        "busy_pct": host_pcts["busy_pct"] if host_pcts else None,
        "cores": core_pcts,
    }

def _parse_lsappinfo() -> Dict[int, Dict[str, Any]]:
    """Map PID -> {coalition_id, display_name, bundle_id} via lsappinfo list."""
    rc, out, err = run_cmd(["lsappinfo", "list"], timeout=3.0)
    pid_map: Dict[int, Dict[str, Any]] = {}
    if rc != 0 or not out or not isinstance(err,str) or err.strip():
        return pid_map

    blocks = re.split(r"(?=^\s*\d+\)\s+\")", out, flags=re.M)
    for blk in blocks:
        m_name = re.match(r'^\s*\d+\)\s+"([^"]+)"', blk)
        if not m_name:
            continue
        display_name = m_name.group(1)
        m_bid = re.search(r'bundleID="([^"]+)"', blk)
        bundle_id = m_bid.group(1) if m_bid else ""
        m_pid = re.search(r"\bpid\s*=\s*(\d+)", blk)
        lead_pid = int(m_pid.group(1)) if m_pid else 0

        m_coal = re.search(r"coalition:\s*(\d+)(?:\s*\{\s*([^}]+)\})?", blk)
        coal_id = int(m_coal.group(1)) if m_coal else 0
        pids: List[int] = []
        if m_coal and m_coal.group(2):
            for tok in m_coal.group(2).split():
                if tok.isdigit():
                    pids.append(int(tok))
        if lead_pid and lead_pid not in pids:
            pids.append(lead_pid)

        info = {
            "coalition_id": coal_id,
            "lead_pid": lead_pid,
            "display_name": display_name,
            "bundle_id": bundle_id,
        }
        for p in pids:
            # Prefer entries with an explicit bundleID or multi-PID coalition leader
            existing = pid_map.get(p)
            if existing is None or (not existing.get("bundle_id") and bundle_id):
                pid_map[p] = info
    return pid_map


def parse_etime_seconds(et: str) -> int:
    """Convert ps etime [[DD-]HH:]MM:SS into total seconds."""
    et = (et or "").strip()
    days = 0
    if "-" in et:
        d_part, et = et.split("-", 1)
        if d_part.isdigit():
            days = int(d_part)
    parts = et.split(":")
    try:
        nums = [int(x) for x in parts]
    except ValueError:
        return 0
    if len(nums) == 2:
        return days * 86400 + nums[0] * 60 + nums[1]
    if len(nums) == 3:
        return days * 86400 + nums[0] * 3600 + nums[1] * 60 + nums[2]
    return 0


def categorize_app(display_name: str, bundle_id: str, comm: str) -> str:
    """Classify process/coalition into clean domain categories."""
    blob = f"{display_name} {bundle_id} {comm}".lower()
    if any(
        k in blob
        for k in (
            "com.apple.safari",
            "safari.app",
            "webkit",
            "google chrome",
            "chromium",
            "firefox",
            "arc.app",
            "brave",
            "microsoft edge",
        )
    ):
        return "browser"
    if any(
        k in blob
        for k in (
            "antigravity",
            "grok build",
            "com.todesktop",
            "cursor.app",
            "visual studio code",
            "com.microsoft.vscode",
            "xcode",
            "zed.app",
            "jetbrains",
        )
    ):
        return "ide"
    if any(
        k in blob
        for k in ("colima", "limactl", "lima", "qemu", "docker", "vfkit", "virtualization")
    ):
        return "vm_container"
    if any(k in blob for k in ("postgres", "postmaster", "mysqld", "redis", "mongod")):
        return "database"
    if any(k in blob for k in ("coreaudiod", "ffmpeg", "vtdecoder", "music.app", "quicktime")):
        return "media"
    if any(
        k in blob
        for k in (
            "language_server",
            "codex",
            "claude",
            "/node",
            "python",
            "/bun",
            "/uv",
            "zsh",
        )
    ):
        return "cli_agent"
    if (
        bundle_id.startswith("com.apple.")
        or comm.startswith("/System/")
        or comm.startswith("/usr/libexec/")
        or comm.startswith("/sbin/")
        or display_name in ("WindowServer", "kernel_task", "launchd", "syslogd", "mDNSResponder")
    ):
        return "system"
    return "other"


def detect_runaway_cpu(
    raw_procs: List[Dict[str, Any]],
    groups: Optional[Dict[str, Dict[str, Any]]] = None,
    cpu_proc_threshold: float = 90.0,
    cpu_coalition_threshold: float = 200.0,
    min_etime: int = 60,
) -> Dict[str, Any]:
    """Identify high-CPU matches from this sample without auto-killing."""
    runaway_procs: List[Dict[str, Any]] = []
    for p in raw_procs:
        pid = int(p.get("pid", 0))
        if pid <= 1:
            continue
        pcpu = float(p.get("cpu_pct", 0.0))
        etime = int(p.get("etime_seconds", 0))
        if (pcpu >= cpu_proc_threshold and etime >= min_etime) or (
            pcpu >= 180.0 and etime >= 15
        ):
            comm = str(p.get("comm", ""))
            cat = str(p.get("category", "other"))
            protected = bool(
                _ORPHAN_PROTECTED_RE.search(comm)
                or cat in ("ide", "vm_container", "database", "system")
            )
            runaway_procs.append(
                {
                    "pid": pid,
                    "ppid": int(p.get("ppid", 0)),
                    "name": p.get("display_name") or os.path.basename(comm) or comm,
                    "category": cat,
                    "cpu_pct": pcpu,
                    "etime_seconds": etime,
                    "phys_footprint_mb": round(int(p.get("phys_footprint_bytes", 0)) / (1024**2), 1),
                    "logical_writes_bytes": int(p.get("logical_writes_bytes", 0)),
                    "billed_energy": int(p.get("billed_energy", 0)),
                    "protected": protected,
                    "comm": comm,
                }
            )
    runaway_procs.sort(key=lambda x: x["cpu_pct"], reverse=True)

    runaway_coalitions: List[Dict[str, Any]] = []
    if groups:
        for g in groups.values():
            gcpu = float(g.get("cpu_pct", 0.0))
            max_et = int(g.get("max_etime_seconds", 0))
            if gcpu >= cpu_coalition_threshold and max_et >= min_etime:
                runaway_coalitions.append(
                    {
                        "name": g["name"],
                        "coalition_key": g["coalition_key"],
                        "category": g["category"],
                        "cpu_pct": gcpu,
                        "procs": g["procs"],
                        "max_etime_seconds": max_et,
                        "phys_footprint_mb": round(g["phys_footprint_bytes"] / (1024**2), 1),
                    }
                )
        runaway_coalitions.sort(key=lambda x: x["cpu_pct"], reverse=True)

    return {
        "count": len(runaway_procs),
        "coalition_count": len(runaway_coalitions),
        "processes": runaway_procs[:15],
        "coalitions": runaway_coalitions[:10],
    }


def summarize_runaway_cpu(processes: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Report counts only when the current CPU census backs them."""
    unknown = {"status": "unavailable", "count": None, "coalition_count": None}
    sample = processes.get("runaway_cpu") if isinstance(processes, dict) else None
    if not isinstance(sample, dict):
        return unknown
    status = sample.get("census_status")
    if status == "partial":
        return dict(unknown, status="partial")
    if status != "observed":
        return unknown  # missing/denied and old snapshots without provenance
    count, coalition_count = sample.get("count"), sample.get("coalition_count")
    total, total_coalitions = processes.get("total_processes"), processes.get("total_coalitions")
    if (any(type(n) is not int for n in (count, coalition_count, total, total_coalitions))
            or not 0 <= count <= total or not 0 <= coalition_count <= total_coalitions
            or not 0 < total_coalitions <= total):
        return unknown
    return {"status": "observed", "count": count, "coalition_count": coalition_count}


class _ObservedProcesses(dict):
    """Public fields stay ranked; the current census is transient, not serialized.

    A name dropping out of the top 15 is not a process exit. Keep only the
    identifiers needed to answer one follow-up, not command lines, and do
    not write a full process list into snapshots, the DB or the dashboard.
    """
    __slots__ = ("_observed_epoch", "_observed_monotonic", "_complete", "_names", "_bundles", "_pids")

    def __init__(self, public, *, rows, complete, epoch, monotonic, uid):
        super().__init__(public)
        own = [r for r in rows if r["uid"] == uid]
        self._observed_epoch = epoch
        self._observed_monotonic = monotonic
        self._complete = complete
        self._pids = {r["pid"] for r in own}
        self._bundles = {str(r["bundle_id"]).casefold() for r in own if r["bundle_id"]}
        self._names = set()
        for row in own:
            for nm in (row["display_name"], *re.findall(r"/([^/]+\.app)/", row["comm"], re.I)):
                self._names.add(str(nm).casefold().removesuffix(".app"))

    def observe_quit(self, pending, now):
        epoch = self._observed_epoch
        request_epoch = pending.get("epoch")
        # The cycle's telemetry epoch may predate a lengthy snapshot.
        # Bound the actual decision age independently (also after suspend
        # or a wall-clock change), without changing any quit-policy timing.
        if (type(request_epoch) not in (int,float) or not 0 < request_epoch < epoch
                or not -15 <= now - epoch <= 300 or not 0 <= time.time() - epoch <= 300
                or not 0 <= time.monotonic() - self._observed_monotonic <= 300):
            return {"state":"unavailable", "reason":"no_fresh_followup"}
        name = str(pending.get("name") or "").strip().casefold().removesuffix(".app")
        bundle = str(pending.get("bundle_id") or "").casefold()
        recorded_pids = pending.get("pids")
        pids = (set(recorded_pids) if isinstance(recorded_pids, list) and 0 < len(recorded_pids) <= 25
                and all(type(p) is int and 1 < p <= 2**31-1 for p in recorded_pids) else set())
        if (name and name in self._names) or (bundle and bundle in self._bundles):
            return {"state":"still_running", "source":"observed_current_user_process",
                    "observed_epoch":epoch}
        if not self._complete:
            return {"state":"unavailable", "reason":"incomplete_process_census"}
        # PID may have been reused. Its continued presence alone cannot
        # establish either that the target exited or that it is still running.
        if not pids or pids.intersection(self._pids):
            return {"state":"unavailable", "reason":"original_process_identity_unconfirmed"}
        # A successful, syntactically complete ps result might still omit
        # a row. A read-only process-group lookup corroborates absence for
        # each recorded PID without sending any signal or reading content.
        # A permission error, a reused PID or an unavailable syscall is not
        # evidence of disappearance. Do not claim whole-app or RAM gains.
        query = getattr(os, "getpgid", None)
        if query is None:
            return {"state":"unavailable", "reason":"pid_presence_unavailable"}
        for pid in pids:
            try:
                query(pid)
            except OSError as exc:
                if exc.errno == errno.ESRCH:
                    continue
                return {"state":"unavailable", "reason":"pid_presence_unavailable"}
            return {"state":"unavailable", "reason":"original_pid_still_present"}
        return {"state":"exit_observed", "source":"ps_absence_and_original_pids_confirmed_gone",
                "verified_scope":"recorded_processes_at_observation_only",
                "whole_app_termination_attributed":None, "observed_epoch":epoch}


def collect_processes(limit: int = 15, *, observe_quit: bool = False) -> Dict[str, Any]:
    """Collect running processes, Mach phys_footprint, disk I/O, energy, and coalitions."""
    my_uid = os.getuid()
    coalition_map = _parse_lsappinfo()

    # Stamp the actual census acquisition, not subsequent per-process work:
    # a delayed render or expensive rusage sweep cannot make an old sample fresh.
    census_epoch, census_mono = int(time.time()), time.monotonic()
    rc, out, probe_err = run_cmd(
        ["ps", "-axo", "pid=,ppid=,uid=,pcpu=,pmem=,rss=,etime=,state=,comm="],
        timeout=4.0,
    )
    raw_procs: List[Dict[str, Any]] = []
    groups: Dict[str, Dict[str, Any]] = {}
    cpu_elapsed_parse_ok = True

    if rc == 0 and out:
        for ln in out.splitlines():
            parts = ln.strip().split(None, 8)
            if len(parts) < 9:
                continue
            try:
                pid = int(parts[0])
                ppid = int(parts[1])
                uid = int(parts[2])
                pcpu = float(parts[3])
                pmem = float(parts[4])
                rss_kb = int(parts[5])
                etime_str = parts[6]
                state = parts[7]
                comm = parts[8].strip()
            except ValueError:
                continue

            rss_bytes = rss_kb * 1024
            rusage = get_proc_rusage(pid) if uid == my_uid else None
            phys_bytes = rusage["phys_footprint"] if rusage else rss_bytes
            disk_read_b = int(rusage["disk_read_bytes"]) if rusage else 0
            disk_write_b = int(rusage["disk_write_bytes"]) if rusage else 0
            logical_writes_b = int(rusage.get("ri_logical_writes", 0)) if rusage else 0
            billed_energy = int(rusage.get("ri_billed_energy", 0)) if rusage else 0
            pageins = int(rusage.get("ri_pageins", 0)) if rusage else 0
            instructions = int(rusage.get("ri_instructions", 0)) if rusage else 0
            cycles = int(rusage.get("ri_cycles", 0)) if rusage else 0
            etime_sec = parse_etime_seconds(etime_str)
            if cpu_elapsed_parse_ok and not _CPU_CENSUS_ETIME_RE.fullmatch(etime_str):
                cpu_elapsed_parse_ok = False

            coal = coalition_map.get(pid)
            if coal:
                cid = coal["coalition_id"]
                disp = coal["display_name"]
                bid = coal["bundle_id"]
                ckey = f"coalition:{bid or disp}:{cid}"
            else:
                bid = ""
                m_app = re.search(r"/([^/]+\.app)/", comm)
                if m_app:
                    disp = m_app.group(1)
                    ckey = f"app:{disp}"
                else:
                    disp = os.path.basename(comm) or comm
                    ckey = f"bin:{disp}"

            category = categorize_app(disp, bid, comm)
            raw_procs.append(
                {
                    "pid": pid,
                    "ppid": ppid,
                    "uid": uid,
                    "cpu_pct": pcpu,
                    "mem_pct": pmem,
                    "rss_bytes": rss_bytes,
                    "phys_footprint_bytes": phys_bytes,
                    "footprint_source": "rusage" if rusage else "ps_rss",
                    "disk_read_bytes": disk_read_b,
                    "disk_write_bytes": disk_write_b,
                    "logical_writes_bytes": logical_writes_b,
                    "billed_energy": billed_energy,
                    "pageins": pageins,
                    "instructions": instructions,
                    "cycles": cycles,
                    "etime_seconds": etime_sec,
                    "state": state,
                    "comm": comm,
                    "coalition_key": ckey,
                    "display_name": disp,
                    "bundle_id": bid,
                    "category": category,
                }
            )

            grp = groups.get(ckey)
            if grp is None:
                grp = {
                    "coalition_key": ckey,
                    "name": disp,
                    "bundle_id": bid,
                    "category": category,
                    "procs": 0,
                    "rss_bytes": 0,
                    "phys_footprint_bytes": 0,
                    "disk_read_bytes": 0,
                    "disk_write_bytes": 0,
                    "logical_writes_bytes": 0,
                    "billed_energy": 0,
                    "pageins": 0,
                    "instructions": 0,
                    "cycles": 0,
                    "max_etime_seconds": 0,
                    "cpu_pct": 0.0,
                    "pids": [],
                }
                groups[ckey] = grp
            # Use only the already collected native process-start identity for the
            # current owner's LaunchServices-identified leader; helpers/names/PIDs
            # alone cannot tie two runs to the same app instance.
            start = (rusage or {}).get("proc_start_abstime")
            if (uid == my_uid and coal and coal.get("lead_pid") == pid and bid
                    and type(start) is int and start > 0 and pid > 1):
                seed = json.dumps([uid,bid,pid,start],separators=(",",":"))
                token = hashlib.sha256(seed.encode("utf-8")).hexdigest()
                grp["guard_leader_token"] = token if "guard_leader_token" not in grp else None
            grp["procs"] += 1
            grp["rss_bytes"] += rss_bytes
            grp["phys_footprint_bytes"] += phys_bytes
            grp["disk_read_bytes"] += disk_read_b
            grp["disk_write_bytes"] += disk_write_b
            grp["logical_writes_bytes"] += logical_writes_b
            grp["billed_energy"] += billed_energy
            grp["pageins"] += pageins
            grp["instructions"] += instructions
            grp["cycles"] += cycles
            if etime_sec > grp["max_etime_seconds"]:
                grp["max_etime_seconds"] = etime_sec
            grp["cpu_pct"] = round(grp["cpu_pct"] + pcpu, 1)
            grp["pids"].append(pid)

    observed_ids = {r["pid"] for r in raw_procs}
    # Partial legacy dashboards may still render available rows; an incomplete or
    # diagnostic-bearing census cannot establish an identity for automatic action.
    guard_sample_ok = (rc == 0 and isinstance(probe_err,str) and not probe_err.strip() and 1 in observed_ids
            and any(r["pid"]==os.getpid() and r["uid"]==my_uid for r in raw_procs)
            and len(out.splitlines()) == len(raw_procs) == len(observed_ids)
            and all(r["pid"]>0 and r["ppid"]>=0 and math.isfinite(r["cpu_pct"]) and r["cpu_pct"]>=0 for r in raw_procs))
    ranked = sorted(
        groups.values(),
        key=lambda g: (g["phys_footprint_bytes"], g["rss_bytes"], g["cpu_pct"]),
        reverse=True,
    )

    top_coalitions: List[Dict[str, Any]] = []
    for g in ranked[:limit]:
        top_coalitions.append(_GuardAppRow(
            {
                "name": g["name"],
                "coalition_key": g["coalition_key"],
                "bundle_id": g["bundle_id"],
                "category": g["category"],
                "procs": g["procs"],
                "rss_mb": round(g["rss_bytes"] / (1024**2), 1),
                "rss_bytes": g["rss_bytes"],
                "phys_footprint_mb": round(g["phys_footprint_bytes"] / (1024**2), 1),
                "phys_footprint_bytes": g["phys_footprint_bytes"],
                "cpu_pct": g["cpu_pct"],
                "disk_read_bytes": g["disk_read_bytes"],
                "disk_write_bytes": g["disk_write_bytes"],
                "logical_writes_bytes": g["logical_writes_bytes"],
                "logical_writes_mb": round(g["logical_writes_bytes"] / (1024**2), 1),
                "billed_energy": g["billed_energy"],
                "pageins": g["pageins"],
                "instructions": g["instructions"],
                "cycles": g["cycles"],
                "pids": g["pids"][:25],
            }, token=(g.get("guard_leader_token") if guard_sample_ok else None), epoch=census_epoch, mono=census_mono
        ))

    top_cpu = sorted(ranked, key=lambda g: g["cpu_pct"], reverse=True)[:8]
    top_cpu_list = [
        {
            "name": g["name"],
            "coalition_key": g["coalition_key"],
            "category": g["category"],
            "cpu_pct": g["cpu_pct"],
            "procs": g["procs"],
            "phys_footprint_mb": round(g["phys_footprint_bytes"] / (1024**2), 1),
            "logical_writes_bytes": g["logical_writes_bytes"],
            "billed_energy": g["billed_energy"],
        }
        for g in top_cpu
    ]

    top_io = sorted(
        ranked,
        key=lambda g: (g["logical_writes_bytes"], g["disk_write_bytes"], g["disk_read_bytes"]),
        reverse=True,
    )[:8]
    top_io_list = [
        {
            "name": g["name"],
            "coalition_key": g["coalition_key"],
            "category": g["category"],
            "procs": g["procs"],
            "logical_writes_bytes": g["logical_writes_bytes"],
            "logical_writes_mb": round(g["logical_writes_bytes"] / (1024**2), 1),
            "disk_read_bytes": g["disk_read_bytes"],
            "disk_write_bytes": g["disk_write_bytes"],
            "pageins": g["pageins"],
        }
        for g in top_io
        if (g["logical_writes_bytes"] + g["disk_write_bytes"] + g["disk_read_bytes"]) > 0
    ]

    top_energy = sorted(ranked, key=lambda g: g["billed_energy"], reverse=True)[:8]
    top_energy_list = [
        {
            "name": g["name"],
            "coalition_key": g["coalition_key"],
            "category": g["category"],
            "procs": g["procs"],
            "billed_energy": g["billed_energy"],
            "cpu_pct": g["cpu_pct"],
            "instructions": g["instructions"],
            "cycles": g["cycles"],
        }
        for g in top_energy
        if g["billed_energy"] > 0
    ]

    runaway_cpu = detect_runaway_cpu(raw_procs, groups=groups)
    # Reuse the existing ps acquisition qualification. A malformed age can
    # look like zero seconds to the detector; do not display its totals.
    if guard_sample_ok and cpu_elapsed_parse_ok:
        runaway_cpu["census_status"] = "observed"
    else:
        runaway_cpu.update(census_status="partial" if raw_procs else "unavailable",
                           count=None, coalition_count=None)
    orphans = find_orphan_candidates(raw_procs)

    # Single highest-RSS process label (matching v1 un-truncated alert style)
    top_single = max(raw_procs, key=lambda p: p["rss_bytes"], default=None)
    top_single_label = "none"
    if top_single:
        rss_mb = round(top_single["rss_bytes"] / (1024**2))
        comm = top_single["comm"]
        bname = os.path.basename(comm)
        m_app = re.search(r"/([^/]+\.app)/", comm)
        if m_app:
            app_name = m_app.group(1)
            if app_name != bname and app_name not in bname:
                label = f"{app_name} ({bname})"
            else:
                label = bname
        else:
            label = bname
        top_single_label = f"{rss_mb}MB {label}"

    result = {
        "total_processes": len(raw_procs),
        "total_coalitions": len(groups),
        "top_apps": top_coalitions[:5],
        "top_coalitions": top_coalitions,
        "top_cpu": top_cpu_list,
        "top_io": top_io_list,
        "top_energy": top_energy_list,
        "runaway_cpu": runaway_cpu,
        "top_single_label": top_single_label,
        "orphan_candidates": orphans,
    }
    if not observe_quit:
        return result
    # A zero exit from ps with empty, partially parsed, or truncated
    # output does not establish absence. Both launchd and our own live
    # process must be present, and every nonempty input row must parse.
    known = {r["pid"] for r in raw_procs}
    census_complete = bool(rc == 0 and not (probe_err or "").strip() and
        len(raw_procs) == len([ln for ln in out.splitlines() if ln.strip()]) == len(known)
        and 1 in known and any(r["pid"] == os.getpid() and r["uid"] == my_uid for r in raw_procs))
    return _ObservedProcesses(result, rows=raw_procs, complete=census_complete,
                              epoch=census_epoch, monotonic=census_mono, uid=my_uid)


def find_orphan_candidates(
    raw_procs: Optional[List[Dict[str, Any]]] = None,
    min_etime: int = 1800,
) -> List[Dict[str, Any]]:
    """Find strictly allowlisted orphan processes matching v1 safety rules."""
    live = raw_procs is None
    if live:
        rc, out, _ = run_cmd(
            ["ps", "-axo", "pid=,ppid=,pcpu=,etime=,command="], timeout=3.0
        )
        raw_procs = []
        if rc == 0 and out:
            for ln in out.splitlines():
                parts = ln.strip().split(None, 4)
                if len(parts) < 5:
                    continue
                try:
                    raw_procs.append(
                        {
                            "pid": int(parts[0]),
                            "ppid": int(parts[1]),
                            "cpu_pct": float(parts[2]),
                            "etime_seconds": parse_etime_seconds(parts[3]),
                            "comm": parts[4].strip(),
                        }
                    )
                except ValueError:
                    continue

    self_pid = os.getpid()
    ppid_self = os.getppid()
    matches: List[Dict[str, Any]] = []
    for p in raw_procs:
        pid = p["pid"]
        if pid <= 1 or pid == self_pid or pid == ppid_self:
            continue
        if p["ppid"] != 1:
            continue
        if p["etime_seconds"] < min_etime or p["cpu_pct"] >= 1.0:
            continue
        cmd = p["comm"]
        if _ORPHAN_PROTECTED_RE.search(cmd):
            continue
        if _ORPHAN_TARGET_RE.search(cmd) and math.isfinite(p["cpu_pct"]):
            candidate = dict(pid=pid, etime_seconds=p["etime_seconds"],
                             cpu_pct=p["cpu_pct"], command=cmd)
            if live:
                ticks = (get_proc_rusage(pid) or {}).get("proc_start_abstime")
                if not ticks:
                    continue
                candidate["start_ticks"] = ticks
            matches.append(candidate)
    return matches


def _revalidate_orphan_identity(cand: Dict[str, Any], min_etime: int) -> Tuple[bool, Optional[str]]:
    """Identity re-validation immediately before SIGTERM: a fresh ps
    lookup must still show the same pid as a ppid=1, idle, allowlisted
    orphan with the exact same command. Any mismatch or unavailable
    ps -> notify-only, never kill (PID-reuse / race protection).
    There are no exempt kill sites in this module."""
    pid = int(cand.get("pid") or 0)
    if pid <= 1 or pid == os.getpid() or pid == os.getppid():
        return False, "protected_pid"
    rc, out, _ = run_cmd(
        ["ps", "-p", str(pid), "-o", "pid=,ppid=,pcpu=,etime=,command="], timeout=3.0
    )
    if rc != 0 or not (out or "").strip():
        return False, "identity_unavailable"
    parts = out.strip().split(None, 4)
    if len(parts) < 5:
        return False, "identity_unavailable"
    try:
        cur_pid, cur_ppid = int(parts[0]), int(parts[1])
        cur_cpu = float(parts[2])
        cur_etime = parse_etime_seconds(parts[3])
    except ValueError:
        return False, "identity_unavailable"
    cur_cmd = parts[4].strip()
    if cur_pid != pid:
        return False, "identity_pid_mismatch"
    if cur_ppid != 1:
        return False, "identity_not_orphan"
    if cur_cmd != str(cand.get("command") or ""):
        return False, "identity_command_changed"
    if _ORPHAN_PROTECTED_RE.search(cur_cmd):
        return False, "protected_process"
    if not _ORPHAN_TARGET_RE.search(cur_cmd):
        return False, "identity_not_allowlisted"
    if "start_ticks" in cand:
        start = (get_proc_rusage(pid) or {}).get("proc_start_abstime")
        if not start or cand["start_ticks"] != start:
            return False, "identity_start_changed"
    if not math.isfinite(cur_cpu) or cur_etime < min_etime or cur_cpu >= 1.0:
        return False, "identity_no_longer_idle"
    return True, None


def perform_orphan_sweep(
    cfg: Dict[str, int],
    processes: Optional[Dict[str, Any]] = None,
    dry_run: bool = False,
) -> Dict[str, Any]:
    """Terminate allowlisted ppid=1 idle orphan processes cleanly."""
    if not dry_run:
        try:
            from sys_optimizer.core import destructive_blocked_reason
            blocked = destructive_blocked_reason(cfg)
        except Exception:
            blocked = "safety_unverified:gate_unavailable"
        if blocked:
            return {"candidates": [], "killed": 0, "signaled": 0,
                    "skipped": [], "actions": [],
                    "messages": ["Destructive actions blocked "
                                 "(fail-closed): " + blocked],
                    "destructive_blocked": blocked}
    candidates = find_orphan_candidates(min_etime=cfg["ORPHAN_MIN_ETIME"])
    killed = 0
    signaled = 0
    messages: List[str] = []
    skipped: List[Dict[str, Any]] = []

    for c in candidates:
        pid = c["pid"]
        if dry_run:
            messages.append(
                f"[dry-run] Would send SIGTERM to orphan PID {pid} "
                f"(ppid=1, etime={c['etime_seconds']}s, cpu={c['cpu_pct']:.1f}%): {c['command']}"
            )
            continue
        ok, reason = _revalidate_orphan_identity(c, cfg["ORPHAN_MIN_ETIME"])
        if not ok:
            skipped.append({"pid": pid, "reason": reason, "command": c["command"]})
            messages.append(
                f"Notify-only (cross-check gate: {reason}): orphan PID {pid} not signaled: {c['command']}"
            )
            continue
        try:
            os.kill(pid, signal.SIGTERM)
            time.sleep(0.25)
            try:
                os.kill(pid, 0)
                signaled += 1
            except ProcessLookupError:
                killed += 1
        except (ProcessLookupError, PermissionError, OSError):
            continue

    actions: List[str] = []
    if killed > 0:
        actions.append(f"killed_{killed}_orphans")
    if signaled > 0:
        actions.append(f"sigterm_{signaled}_orphans")

    return {
        "candidates": candidates,
        "killed": killed,
        "signaled": signaled,
        "skipped": skipped,
        "actions": actions,
        "messages": messages,
    }


def perform_pressure_alert(
    cfg: Dict[str, int],
    telemetry: Dict[str, Any],
    top_single_label: str,
    dry_run: bool = False,
) -> Dict[str, Any]:
    """Send cooldown-guarded macOS memory pressure notification via osascript argv."""
    mem = telemetry["memory"]
    free_pct = mem["free_pct"]
    vm_p = mem["vm_pressure_level"]
    pressure_bad = (0 <= free_pct < 15) or (vm_p >= 2)
    if not pressure_bad:
        return {"triggered": False, "actions": [], "messages": []}

    now = telemetry["epoch"]
    last_alert = read_epoch(ALERT_STAMP)
    cooldown = cfg["ALERT_COOLDOWN"]
    title = "Mac Optimizer: High Memory Pressure"
    body = f"Free RAM: {free_pct}% ({mem['vm_pressure_label']}) — Top: {top_single_label}"

    if int(cfg.get("QUIET_ALERTS", 0) or 0) != 0:
        msg = f"[dry-run] Memory pressure alert suppressed by QUIET_ALERTS=1: {body}"
        return {"triggered": False, "suppressed": True, "actions": [], "messages": [msg] if dry_run else []}

    if now - last_alert < cooldown:
        msg = (
            f"[dry-run] Memory pressure alert suppressed by 15m cooldown "
            f"(last {now - last_alert}s ago): {body}"
        )
        return {"triggered": False, "suppressed": True, "actions": [], "messages": [msg] if dry_run else []}

    if dry_run:
        return {
            "triggered": True,
            "suppressed": False,
            "actions": [],
            "messages": [f"[dry-run] Would send notification '{title}': {body}"],
        }

    script = (
        "on run argv\n"
        "  set alertTitle to item 1 of argv\n"
        "  set alertBody to item 2 of argv\n"
        "  display notification alertBody with title alertTitle\n"
        "end run\n"
    )
    import subprocess

    try:
        subprocess.run(
            ["osascript", "-", title, body],
            input=script,
            text=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5.0,
        )
    except Exception:
        pass
    try:
        atomic_write_text(ALERT_STAMP, str(now) + "\n", mode=0o600)
    except OSError:
        pass

    return {
        "triggered": True,
        "suppressed": False,
        "actions": [f"low_ram_alert_{free_pct}%"],
        "messages": [],
    }


_IDLE_APP_SKIP_NAMES = {
    "Finder",
    "Postgres",
    "Postgres.app",
    "Terminal",
    "Activity Monitor",
    "System Settings",
    "loginwindow",
    "loginwindow.app",
    "WindowServer",
    "chronod",
    "Siri",
    "Notification Centre",
}


def _get_frontmost_app_name(*, strict=False) -> str:
    """Existing read-only foreground lookup. A final veto never accepts ambiguous output."""
    rc, out, err = run_cmd(["lsappinfo", "front"], timeout=2.0)
    if rc != 0 or not isinstance(out,str) or not out.strip():
        return ""
    asn = out.strip().splitlines()[0].strip()
    if strict and (not isinstance(err,str) or err.strip() or len(out.strip().splitlines()) != 1 or
                   not re.fullmatch(r"ASN:0x[0-9a-fA-F]+-0x[0-9a-fA-F]+:?",asn)):
        return ""
    rc2, info, err = run_cmd(["lsappinfo", "info", "-only", "name", asn], timeout=2.0)
    if rc2 != 0 or not isinstance(info,str):
        return ""
    if strict:
        if not isinstance(err,str) or err.strip() or len(info.strip().splitlines()) != 1:
            return ""
        m = re.fullmatch(r'(?P<quote>"?)(?:LSDisplayName|CFBundleDisplayName|name)(?P=quote)\s*=\s*"(?P<app>[^"\r\n]{1,128})"',info.strip(),re.I)
        return m.group("app").strip() if m and m.group("app").isprintable() else ""
    return info.split("=",1)[1].strip().strip('"') if "=" in info else ""


class _GuardAppRow(dict):
    """Private, live generation evidence. JSON/DB/read-only replay can never authorize quits."""
    __slots__ = ("_guard_token","_guard_epoch","_guard_mono")
    def __init__(self, public, *, token, epoch, mono):
        super().__init__(public)
        self._guard_token, self._guard_epoch, self._guard_mono = token, epoch, mono


_GUARD_MAX_SAMPLE_GAP = 390  # nominal five-minute tick plus scheduling jitter; a missed tick resets

def _guard_number(v):
    try:
        return type(v) in (int,float) and math.isfinite(v) and v >= 0
    except OverflowError:
        return False


def _guard_sample(row, now):
    if not isinstance(row,_GuardAppRow) or not isinstance(row._guard_token,str) or not re.fullmatch(r"[0-9a-f]{64}",row._guard_token):
        return None
    epoch,mono = row._guard_epoch,row._guard_mono
    if not all(_guard_number(v) for v in (epoch,mono,now)) or not -15 <= now-epoch <= 300:
        return None
    if not 0 <= time.time()-epoch <= 300 or not 0 <= time.monotonic()-mono <= 300:
        return None
    return row._guard_token,epoch,mono


def _valid_idle_evidence(prior):
    if not isinstance(prior,dict) or not isinstance(prior.get("token"),str) or not re.fullmatch(r"[0-9a-f]{64}",prior["token"]):
        return False
    if not all(_guard_number(prior.get(k)) for k in ("first","last","first_mono","last_mono")):
        return False
    count = prior.get("samples")
    wall = prior["last"]-prior["first"]
    mono = prior["last_mono"]-prior["first_mono"]
    return (type(count) is int and 1 <= count <= 10000000 and 0 <= wall <= (count-1)*_GUARD_MAX_SAMPLE_GAP
            and 0 <= mono <= (count-1)*_GUARD_MAX_SAMPLE_GAP and abs(wall-mono)<=10)


def _next_idle_evidence(row, prior, now):
    sample = _guard_sample(row,now)
    if sample is None:
        return None
    token,epoch,mono = sample
    base = {"token":token,"first":epoch,"last":epoch,"first_mono":mono,"last_mono":mono,"samples":1}
    if not _valid_idle_evidence(prior) or prior["token"] != token:
        return base
    dw,dm=epoch-prior["last"],mono-prior["last_mono"]
    if dw==dm==0:
        return dict(prior)  # rereading the identical census cannot buy another sample
    if not (0<dw<=_GUARD_MAX_SAMPLE_GAP and 0<dm<=_GUARD_MAX_SAMPLE_GAP and abs(dw-dm)<=10):
        return base
    result = dict(prior,last=epoch,last_mono=mono,samples=prior["samples"]+1)
    return result if _valid_idle_evidence(result) else base


def ram_idle_evidence_reason(row, entry, now, minimum):
    sample = _guard_sample(row,now)
    if sample is None:
        return "idle_identity_unavailable"
    proof = entry.get("guard_samples") if isinstance(entry,dict) else None
    if not _valid_idle_evidence(proof) or (proof["token"],proof["last"],proof["last_mono"]) != sample:
        return "idle_history_unverified"
    if proof["samples"] < 4 or min(proof["last"]-proof["first"],proof["last_mono"]-proof["first_mono"]) < minimum:
        return "idle_observation_window_short"
    return None


def perform_idle_app_warning(
    cfg: Dict[str, Any],
    processes: Dict[str, Any],
    dry_run: bool = False,
    now: Optional[int] = None,
) -> Dict[str, Any]:
    """Warn via macOS notification when a non-frontmost heavy GUI app is idle >=5m (never kills)."""
    ts_now = int(time.time()) if now is None else int(now)
    warn_sec = int(cfg.get("IDLE_APP_WARN_SECONDS", 300) or 300)
    min_mb = float(cfg.get("IDLE_APP_MIN_MB", 500) or 500)
    cooldown = int(cfg.get("IDLE_APP_COOLDOWN", 1800) or 1800)

    state: Dict[str, Dict[str, int]] = {}
    if os.path.isfile(IDLE_APP_STATE_FILE):
        try:
            with open(IDLE_APP_STATE_FILE, "r", encoding="utf-8") as f:
                loaded = json.load(f)
                if isinstance(loaded, dict):
                    state = loaded
        except (OSError, ValueError, TypeError):
            state = {}

    front_app = _get_frontmost_app_name().lower()
    coalitions = processes.get("top_coalitions") or []
    active_keys = set()
    warned: List[str] = []
    messages: List[str] = []

    for c in coalitions:
        name = str(c.get("name") or "")
        cat = str(c.get("category") or "")
        fp_mb = c.get("phys_footprint_mb")
        cpu = c.get("cpu_pct")
        if not _guard_number(fp_mb) or not _guard_number(cpu):
            continue
        if not name or name in _IDLE_APP_SKIP_NAMES or cat == "system":
            continue
        if front_app and (front_app in name.lower() or name.lower() in front_app):
            continue
        if fp_mb < min_mb or cpu >= 1.0:
            continue

        key = str(c.get("coalition_key") or name)
        active_keys.add(key)
        entry = state.get(key) if isinstance(state.get(key),dict) else {}
        if not _guard_number(entry.get("idle_since")) or not _guard_number(entry.get("last_notified")):
            entry = {"idle_since":ts_now,"last_notified":0}
        # A separate advisory timer is not evidence of uninterrupted observation.
        guarded = None
        if front_app and isinstance(c, _GuardAppRow):
            from sys_optimizer.perf_plus import assess_app_quit_protection
            assessed = assess_app_quit_protection(c, frontmost=front_app, require_known_frontmost=True)
            if assessed.get("safe_to_quit") is True:
                guarded = _next_idle_evidence(c,entry.get("guard_samples"),ts_now)
        if guarded is None:
            entry.pop("guard_samples",None)
        else:
            entry["guard_samples"] = guarded
        idle_since = int(entry.get("idle_since", ts_now))
        last_notified = int(entry.get("last_notified", 0))

        if ts_now - idle_since >= warn_sec and ts_now - last_notified >= cooldown:
            title = "ORBIT: Background App Idle (5m+)"
            body = f"{name} is idle in background ({int(round(fp_mb))} MB RAM) — Cmd+Q if not in use"
            if int(cfg.get("QUIET_ALERTS", 0) or 0) != 0:
                if dry_run:
                    messages.append(f"[dry-run] Idle app alert suppressed by QUIET_ALERTS=1: {body}")
            elif dry_run:
                messages.append(f"[dry-run] Would send notification '{title}': {body}")
            else:
                import subprocess

                script = (
                    "on run argv\n"
                    "  display notification (item 2 of argv) with title (item 1 of argv)\n"
                    "end run\n"
                )
                try:
                    subprocess.run(
                        ["osascript", "-", title, body],
                        input=script,
                        text=True,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        timeout=5.0,
                    )
                except Exception:
                    pass
                entry["last_notified"] = ts_now
                warned.append(name)

        entry["idle_since"] = idle_since
        state[key] = entry

    # Drop apps that became active, frontmost, or closed
    new_state = {k: v for k, v in state.items() if k in active_keys}
    if not dry_run:
        try:
            atomic_write_text(IDLE_APP_STATE_FILE, json.dumps(new_state, separators=(",", ":")), mode=0o600)
        except OSError:
            pass

    actions = [f"idle_app_warn_{len(warned)}"] if warned else []
    return {"warned": warned, "tracked": len(new_state), "actions": actions, "messages": messages}


# ---------------------------------------------------------------------------
# ORBIT 2.0 M5: Application Resource Intelligence & Advisory Policies
# ---------------------------------------------------------------------------

_DEFAULT_APP_EXCLUSIONS = {
    "kernel_task",
    "launchd",
    "windowserver",
    "finder",
    "dock",
    "postgres",
    "colima",
    "limactl",
    "docker",
    "sys-auto-optimize",
}
_KV_APP_OBS_KEY = "orbit_m5_app_obs"
_KV_APP_POLICIES_KEY = "orbit_m5_app_policies"


def classify_process_ownership(
    pid: int,
    uid: Optional[int] = None,
    cmdline: Optional[str] = None,
    category: Optional[str] = None,
    my_uid: Optional[int] = None,
) -> str:
    """Differentiate orbit_owned, user_app, macos_system, and unknown (non-actionable).

    ``my_uid`` is injectable for tests simulating a macOS GUI user (501)
    on a root test runner; production defaults to ``os.getuid()``.
    Root-owned processes are never orbit_owned/user_app: Orbit is a
    per-user LaunchAgent, so a uid-0 lookalike is system/non-actionable
    even if this process itself happens to run as root.
    """
    if not isinstance(pid, int) or pid <= 0:
        return "unknown"
    effective_my_uid = os.getuid() if my_uid is None else my_uid
    if pid == 1 or (uid is not None and uid == 0):
        return "macos_system"
    cl = (cmdline or "").lower()
    if ("sys-auto-optimize" in cl or "sys_optimizer" in cl) and (
        uid is None or uid == effective_my_uid
    ):
        return "orbit_owned"
    if (category or "").lower() == "system":
        return "macos_system"
    if uid is not None and uid == effective_my_uid and (cl or category):
        return "user_app"
    return "unknown"


def evaluate_app_policies(
    processes_data: Optional[Dict[str, Any]],
    cfg: Optional[Dict[str, Any]] = None,
    rw_conn: Any = None,
    exclusions: Optional[Tuple[str, ...]] = None,
    now_epoch: Optional[int] = None,
    my_uid: Optional[int] = None,
) -> Dict[str, Any]:
    """Evaluate sustained per-app resource policies (strictly advisory-only for user apps).

    ``my_uid`` is injectable for tests (see classify_process_ownership);
    rows without a uid are assumed to belong to that user, as before.
    """
    effective_my_uid = os.getuid() if my_uid is None else my_uid
    c = cfg or {}
    now = int(time.time()) if now_epoch is None else int(now_epoch)
    if int(c.get("ORBIT_APP_POLICIES", 1)) == 0:
        return {"ok": True, "enabled": False, "advisory_only": True, "advisories": [], "classifications": {}}

    if not processes_data or not isinstance(processes_data, dict):
        return {"ok": False, "enabled": True, "advisory_only": True, "error": "missing_process_telemetry", "advisories": [], "classifications": {}}

    obs_epoch = processes_data.get("epoch")
    if isinstance(obs_epoch, (int, float)) and obs_epoch > 0 and (now - int(obs_epoch)) > 600:
        return {"ok": False, "enabled": True, "advisory_only": True, "error": "stale_process_telemetry", "advisories": [], "classifications": {}}

    min_obs = max(1, int(c.get("ORBIT_APP_MIN_OBSERVATIONS", 3)))
    cooldown = max(60, int(c.get("ORBIT_APP_ALERT_COOLDOWN_SEC", 1800)))
    max_procs = max(10, int(c.get("ORBIT_APP_MAX_PROCESSES", 100)))
    cpu_thr = float(c.get("ORBIT_APP_CPU_THRESHOLD_PCT", 60.0))
    mem_thr_mb = float(c.get("ORBIT_APP_MEM_THRESHOLD_MB", 1536))
    cpu_mon = int(c.get("ORBIT_APP_CPU_MONITORING", 1)) == 1
    mem_mon = int(c.get("ORBIT_APP_MEMORY_MONITORING", 1)) == 1
    alerts_on = int(c.get("ORBIT_APP_RESOURCE_ALERTS", 1)) == 1

    excl_set = set(_DEFAULT_APP_EXCLUSIONS)
    if exclusions:
        excl_set.update(x.strip().lower() for x in exclusions if x)

    obs_state: Dict[str, Any] = {}
    if rw_conn is not None:
        from sys_optimizer.core import get_cached, set_cached
        cached = get_cached(rw_conn, _KV_APP_OBS_KEY)
        if isinstance(cached, dict):
            obs_state = cached

    items = (processes_data.get("top_apps") or processes_data.get("coalitions") or [])[:max_procs]
    advisories: List[Dict[str, Any]] = []
    classifications: Dict[str, str] = {}
    seen_names: Set[str] = set()

    for app in items:
        name = str(app.get("name") or app.get("display_name") or "").strip()
        if not name:
            continue
        key = name.lower()
        if key in seen_names or key in excl_set:
            continue
        seen_names.add(key)

        cat = str(app.get("category") or "")
        pid = int(app.get("pid") or 0)
        uid = app.get("uid")
        own = classify_process_ownership(pid if pid > 0 else 1000, uid=uid if uid is not None else effective_my_uid, cmdline=name, category=cat, my_uid=effective_my_uid)
        if own == "macos_system":
            continue

        cpu_pct = float(app.get("cpu_pct") or 0.0) if cpu_mon else 0.0
        mem_mb = float(app.get("phys_footprint_mb") or app.get("rss_mb") or 0.0) if mem_mon else 0.0
        high_cpu = cpu_mon and cpu_pct >= cpu_thr
        high_mem = mem_mon and mem_mb >= mem_thr_mb

        rec = obs_state.get(key) if isinstance(obs_state.get(key), dict) else {"cpu_streak": 0, "mem_streak": 0, "last_alert": 0}
        rec["cpu_streak"] = int(rec.get("cpu_streak", 0)) + 1 if high_cpu else 0
        rec["mem_streak"] = int(rec.get("mem_streak", 0)) + 1 if high_mem else 0
        rec["last_cpu"] = cpu_pct
        rec["last_mem_mb"] = mem_mb
        rec["last_seen"] = now

        if own == "unknown" and not cat:
            cls = "unknown"
        elif rec["cpu_streak"] >= min_obs and rec["mem_streak"] >= min_obs:
            cls = "resource_intensive"
        elif rec["cpu_streak"] >= min_obs:
            cls = "sustained_high_cpu"
        elif rec["mem_streak"] >= min_obs:
            cls = "high_memory"
        else:
            cls = "normal"
        classifications[name] = cls

        if alerts_on and cls in ("resource_intensive", "sustained_high_cpu", "high_memory"):
            last_al = int(rec.get("last_alert") or 0)
            if last_al == 0 or (now - last_al) >= cooldown:
                rec["last_alert"] = now
                advisories.append({
                    "app": name,
                    "ownership": own,
                    "classification": cls,
                    "advisory_only": True,
                    "cpu_pct": round(cpu_pct, 1),
                    "memory_mb": round(mem_mb, 1),
                    "cpu_streak": rec["cpu_streak"],
                    "mem_streak": rec["mem_streak"],
                    "recommendation": f"Inspect '{name}' ({cls}: cpu={cpu_pct:.1f}%, mem={mem_mb:.0f} MiB); no automatic termination performed.",
                })
        obs_state[key] = rec

    # Bound obs_state to 64 most recent entries
    if len(obs_state) > 64:
        obs_state = dict(sorted(obs_state.items(), key=lambda kv: int(kv[1].get("last_seen") or 0), reverse=True)[:64])

    summary = {
        "ok": True,
        "enabled": True,
        "advisory_only": True,
        "epoch": now,
        "evaluated_count": len(classifications),
        "safari": collect_safari_webkit_footprint(processes_data, my_uid=effective_my_uid),
        "advisories": advisories,
        "classifications": classifications,
    }
    if rw_conn is not None:
        try:
            from sys_optimizer.core import set_cached
            set_cached(rw_conn, _KV_APP_OBS_KEY, 86400, obs_state)
            set_cached(rw_conn, _KV_APP_POLICIES_KEY, 86400, summary)
            rw_conn.commit()
        except Exception:
            pass
    return summary


_SAFARI_HOME = os.path.expanduser("~")
_SAFARI_PROTECTED_DATA_PATHS = (
    os.path.join(_SAFARI_HOME, "Library", "Safari"),
    os.path.join(_SAFARI_HOME, "Library", "Containers", "com.apple.Safari"),
    os.path.join(_SAFARI_HOME, "Library", "WebKit"),
    os.path.join(_SAFARI_HOME, "Library", "Cookies"),
)


def collect_safari_webkit_footprint(
    processes_data: Optional[Dict[str, Any]] = None,
    ps_lines: Optional[List[str]] = None,
    my_uid: Optional[int] = None,
) -> Dict[str, Any]:
    """Identify Apple Safari (com.apple.Safari) and associated WebKit helpers; strictly advisory-only.

    ``my_uid`` is injectable for tests simulating a macOS GUI user.
    Root-owned Safari/WebKit processes are never counted as the user's
    footprint, even when this process runs as root.
    """
    bundle_id = "com.apple.Safari"
    safari_app_installed = os.path.isdir("/Applications/Safari.app") or os.path.isdir("/System/Volumes/Preboot/Cryptexes/App/System/Applications/Safari.app")
    lines = ps_lines
    if lines is None:
        rc, out, _ = run_cmd(
            ["/bin/ps", "-axo", "pid=,ppid=,uid=,%cpu=,rss=,comm="],
            timeout=3.0,
        )
        lines = out.splitlines() if (rc == 0 and out) else []

    effective_my_uid = os.getuid() if my_uid is None else my_uid
    main_pids: List[int] = []
    webkit_pids: List[int] = []
    total_cpu = 0.0
    total_rss_kb = 0

    for ln in lines:
        parts = ln.strip().split(None, 5)
        if len(parts) < 6:
            continue
        try:
            pid, ppid, uid = int(parts[0]), int(parts[1]), int(parts[2])
            cpu = float(parts[3])
            rss_kb = int(parts[4])
        except ValueError:
            continue
        if uid == 0 or uid != effective_my_uid:
            continue
        cmd = parts[5]
        cl = cmd.lower()
        is_main = ("safari.app/contents/macos/safari" in cl) or cl.endswith("/safari")
        is_webkit = (
            "com.apple.webkit" in cl
            or "webkit.webcontent" in cl
            or "webkit.networking" in cl
            or "webkit.gpu" in cl
            or "safarigraphicsandmedia" in cl
        )
        if is_main:
            main_pids.append(pid)
            total_cpu += cpu
            total_rss_kb += rss_kb
        elif is_webkit and (not main_pids or ppid == 1 or ppid in main_pids or "safari" in cl or "webkit" in cl):
            webkit_pids.append(pid)
            total_cpu += cpu
            total_rss_kb += rss_kb

    return {
        "bundle_id": bundle_id,
        "installed": safari_app_installed,
        "advisory_only": True,
        "protected_data_paths": list(_SAFARI_PROTECTED_DATA_PATHS),
        "main_process_count": len(main_pids),
        "webkit_helper_count": len(webkit_pids),
        "safari_active": bool(main_pids or webkit_pids),
        "total_cpu_pct": round(total_cpu, 1),
        "total_rss_mb": round(total_rss_kb / 1024.0, 1),
    }


def record_m5_effectiveness(
    rw_conn: Any,
    rule_id: str,
    action: str,
    pre_metric: Dict[str, Any],
    post_metric: Dict[str, Any],
    bytes_reclaimed: int = 0,
    now_epoch: Optional[int] = None,
) -> Dict[str, Any]:
    """Record honest before/after optimization effectiveness into V4 effectiveness_log."""
    now = int(time.time()) if now_epoch is None else int(now_epoch)
    pre_v = pre_metric.get("value")
    post_v = post_metric.get("value")
    metric = pre_metric.get("metric")
    # Existing latency/count metrics use lower-is-better; scheduled disk capacity
    # is explicitly named, since a drop in available bytes is a regression.
    comparable = metric == post_metric.get("metric") and metric in (None, "disk_free_bytes")
    if comparable and all(type(v) in (int, float) and math.isfinite(v) for v in (pre_v, post_v)):
        delta = round(post_v - pre_v, 3)
        favorable = delta > 0 if metric == "disk_free_bytes" else delta < 0
        verdict = "no_change" if delta == 0 else "improved" if favorable else "regression"
    else:
        delta = None
        verdict = "insufficient_evidence"

    summary = f"{verdict} (delta={delta}, reclaimed={bytes_reclaimed}B)"
    if rw_conn is not None:
        try:
            rw_conn.execute(
                """
                INSERT INTO effectiveness_log(
                    epoch, rule_id, action, pre_metric_json, post_metric_json, delta_summary, bytes_reclaimed
                ) VALUES(?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    now,
                    rule_id,
                    action,
                    json.dumps(pre_metric, separators=(",", ":")),
                    json.dumps(post_metric, separators=(",", ":")),
                    summary,
                    int(max(0, bytes_reclaimed)),
                ),
            )
            rw_conn.commit()
        except Exception:
            pass
    return {"ok": True, "verdict": verdict, "delta": delta, "summary": summary}


# ---------------------------------------------------------------------------
# ORBIT 2.1 Phase 4: Actionable Advisory-Only Native macOS Notifications
# ---------------------------------------------------------------------------

_KV_APP_NOTIFY_COOLDOWN_KEY = "orbit_v21_app_notify_cooldowns"
_KV_SAFARI_STREAK_KEY = "orbit_v21_safari_high_streak"
_SAFARI_NOTIFY_FOOTPRINT_MB = 3500.0


def _send_macos_notification(title: str, body: str) -> bool:
    """Send a single calm macOS notification via osascript argv; fail silently if unavailable."""
    import subprocess

    script = (
        "on run argv\n"
        "  set alertTitle to item 1 of argv\n"
        "  set alertBody to item 2 of argv\n"
        "  display notification alertBody with title alertTitle\n"
        "end run\n"
    )
    try:
        res = subprocess.run(
            ["/usr/bin/osascript", "-", title, body],
            input=script,
            text=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5.0,
        )
        return res.returncode == 0
    except Exception:
        return False


def dispatch_app_advisory_notifications(
    app_policy_res: Optional[Dict[str, Any]],
    telemetry: Optional[Dict[str, Any]] = None,
    cfg: Optional[Dict[str, Any]] = None,
    rw_conn: Any = None,
    dry_run: bool = False,
    now_epoch: Optional[int] = None,
    notifier_fn: Optional[Any] = None,
) -> Dict[str, Any]:
    """Send calm, cooldown-guarded native macOS notifications for sustained Safari/app advisories (strictly advisory_only=True)."""
    from sys_optimizer.core import get_cached, is_emergency_disabled, set_cached

    c = cfg or {}
    now = int(time.time()) if now_epoch is None else int(now_epoch)
    if int(c.get("ORBIT_APP_NOTIFICATIONS", 1)) == 0:
        return {"ok": True, "advisory_only": True, "enabled": False, "sent": [], "eligible": [], "reason": "disabled_in_config"}
    if int(c.get("QUIET_ALERTS", 0) or 0) != 0:
        return {"ok": True, "advisory_only": True, "enabled": True, "sent": [], "eligible": [], "reason": "quiet_alerts_enabled"}
    if is_emergency_disabled(c):
        return {"ok": True, "advisory_only": True, "enabled": True, "sent": [], "eligible": [], "reason": "emergency_disable_active"}

    ap = app_policy_res if isinstance(app_policy_res, dict) else {}
    min_obs = max(1, int(c.get("ORBIT_APP_MIN_OBSERVATIONS", 3)))
    cooldown = max(300, int(c.get("ORBIT_APP_NOTIFY_COOLDOWN_SEC", 14400)))
    mem_tel = (telemetry or {}).get("memory") if isinstance(telemetry, dict) else {}
    vm_pressure = int((mem_tel or {}).get("vm_pressure_level") or 1)
    pressure_elevated = vm_pressure >= 2

    cooldowns: Dict[str, int] = {}
    safari_streak = 0
    if rw_conn is not None:
        raw_cd = get_cached(rw_conn, _KV_APP_NOTIFY_COOLDOWN_KEY, now=now)
        if isinstance(raw_cd, dict):
            cooldowns = {str(k): int(v) for k, v in raw_cd.items() if isinstance(v, (int, float))}
        raw_ss = get_cached(rw_conn, _KV_SAFARI_STREAK_KEY, now=now)
        if isinstance(raw_ss, dict):
            safari_streak = int(raw_ss.get("streak") or 0)

    candidates: List[Dict[str, Any]] = []
    seen_keys: Set[str] = set()

    # 1. Dedicated Safari + WebKit coalition check
    saf = ap.get("safari") if isinstance(ap.get("safari"), dict) else {}
    saf_active = bool(saf.get("safari_active"))
    saf_mb = float(saf.get("total_rss_mb") or 0.0)
    saf_helpers = int(saf.get("webkit_helper_count") or 0)
    saf_high = saf_active and (saf_mb >= _SAFARI_NOTIFY_FOOTPRINT_MB or (pressure_elevated and saf_mb >= float(c.get("ORBIT_APP_MEM_THRESHOLD_MB", 1536))))
    new_saf_streak = (safari_streak + 1) if saf_high else 0
    if rw_conn is not None and not dry_run:
        try:
            set_cached(rw_conn, _KV_SAFARI_STREAK_KEY, 3600, {"streak": new_saf_streak, "updated_epoch": now}, now=now)
        except Exception:
            pass

    if saf_high and new_saf_streak >= min_obs:
        gb_str = f"{saf_mb / 1024.0:.1f} GB" if saf_mb >= 1024.0 else f"{int(round(saf_mb))} MiB"
        candidates.append({
            "key": "com.apple.safari",
            "app": "Safari",
            "helper_count": saf_helpers,
            "memory_mb": round(saf_mb, 1),
            "streak": new_saf_streak,
            "title": "ORBIT 2.1 Advisory",
            "body": f"Safari + {saf_helpers} WebKit helpers using {gb_str} — consider closing idle tabs",
        })
        seen_keys.add("com.apple.safari")
        seen_keys.add("safari")

    # 2. Other sustained user-app advisories from evaluate_app_policies
    for adv in (ap.get("advisories") or []):
        app_name = str(adv.get("app") or "").strip()
        k = app_name.lower()
        if not app_name or k in seen_keys:
            continue
        mem_mb = float(adv.get("memory_mb") or 0.0)
        cpu_pct = float(adv.get("cpu_pct") or 0.0)
        m_streak = int(adv.get("mem_streak") or 0)
        c_streak = int(adv.get("cpu_streak") or 0)
        sustained = (m_streak >= min_obs) or (c_streak >= min_obs)
        if not sustained:
            continue
        if not (pressure_elevated or mem_mb >= _SAFARI_NOTIFY_FOOTPRINT_MB):
            continue
        gb_str = f"{mem_mb / 1024.0:.1f} GB" if mem_mb >= 1024.0 else f"{int(round(mem_mb))} MiB"
        candidates.append({
            "key": k,
            "app": app_name,
            "helper_count": 0,
            "memory_mb": round(mem_mb, 1),
            "streak": max(m_streak, c_streak),
            "title": "ORBIT 2.1 Advisory",
            "body": f"{app_name} sustained high usage ({gb_str}, {cpu_pct:.0f}% CPU) — advisory only",
        })
        seen_keys.add(k)

    sent: List[Dict[str, Any]] = []
    eligible: List[Dict[str, Any]] = []
    suppressed: List[Dict[str, Any]] = []
    send_fn = notifier_fn if notifier_fn is not None else _send_macos_notification

    for cand in candidates:
        last_sent = int(cooldowns.get(cand["key"]) or 0)
        if last_sent > 0 and (now - last_sent) < cooldown:
            suppressed.append({
                "app": cand["app"],
                "reason": "cooldown_active",
                "cooldown_remaining_sec": cooldown - (now - last_sent),
            })
            continue
        eligible.append(cand)
        if dry_run:
            continue
        # Send at most ONE notification per scheduled tick to stay calm
        if not sent:
            ok_sent = bool(send_fn(cand["title"], cand["body"]))
            cooldowns[cand["key"]] = now
            sent.append({
                "app": cand["app"],
                "title": cand["title"],
                "body": cand["body"],
                "delivered": ok_sent,
                "advisory_only": True,
            })

    if rw_conn is not None and not dry_run:
        try:
            set_cached(rw_conn, _KV_APP_NOTIFY_COOLDOWN_KEY, 604800, cooldowns, now=now)
            rw_conn.commit()
        except Exception:
            pass

    return {
        "ok": True,
        "advisory_only": True,
        "enabled": True,
        "dry_run": dry_run,
        "safari_streak": new_saf_streak,
        "safari_footprint_mb": round(saf_mb, 1),
        "safari_helpers": saf_helpers,
        "vm_pressure_elevated": pressure_elevated,
        "eligible": eligible,
        "sent": sent,
        "suppressed": suppressed,
    }
