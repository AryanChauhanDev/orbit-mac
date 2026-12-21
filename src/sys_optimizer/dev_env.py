"""Developer environment, Colima/Docker active-cmd guard, Postgres, and --doctor checks."""

import fcntl
import json
import os
import re
import shutil
import signal
import sqlite3
import time
from typing import Any, Dict, List, Optional, Tuple

from sys_optimizer.core import (
    COLIMA_ACTIVE_DIR,
    COLIMA_BIN,
    COLIMA_LOCK,
    COLIMA_PID,
    COLIMA_STAMP,
    DETERMINISTIC_PATH,
    DOCKER_WRAPPER,
    DOCS_DIR,
    HOME,
    LAUNCHAGENT_LABEL,
    LAUNCHAGENT_PLIST,
    LOCAL_BIN,
    LOCAL_LIB_PKG,
    MULTI_AP_REPO,
    ORBIT_SYMLINK,
    PG_SOCKET,
    PLUGINS_DIR,
    PROTECTED_PATHS,
    REAL_DOCKER,
    RUNTIME_CONF,
    SYSOPT_BIN,
    SYSOPT_SYMLINK,
    atomic_write_text,
    ensure_run_dir,
    get_cached,
    load_config,
    load_runtime_config,
    read_epoch,
    ro_query,
    run_cmd,
)


def get_launchagent_status() -> Dict[str, Any]:
    """Inspect LaunchAgent status via launchctl print gui/<uid>/com.user.sys-optimizer."""
    uid = os.getuid()
    rc, out, _ = run_cmd(
        ["launchctl", "print", f"gui/{uid}/{LAUNCHAGENT_LABEL}"], timeout=3.0
    )
    info: Dict[str, Any] = {
        "label": LAUNCHAGENT_LABEL,
        "loaded": False,
        "state": "not loaded",
        "runs": 0,
        "last_exit_code": "n/a",
        "spawn_type": "unknown",
        "run_interval": "n/a",
    }
    if rc != 0 or not out:
        return info

    info["loaded"] = True
    for ln in out.splitlines():
        if " = " not in ln:
            continue
        k, v = ln.split(" = ", 1)
        ks = k.strip()
        vs = v.strip()
        if ks == "state" and info["state"] == "not loaded":
            info["state"] = vs
        elif ks == "runs" and vs.isdigit():
            info["runs"] = int(vs)
        elif ks == "last exit code":
            info["last_exit_code"] = vs
        elif ks == "spawn type":
            info["spawn_type"] = vs
        elif ks == "run interval":
            info["run_interval"] = vs
    return info


def _pid_lstart(pid: int) -> str:
    rc, out, _ = run_cmd(["ps", "-p", str(pid), "-o", "lstart="], timeout=2.0)
    return out.strip() if rc == 0 else ""


def _is_watcher_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    rc, out, _ = run_cmd(["ps", "-p", str(pid), "-o", "command="], timeout=2.0)
    return rc == 0 and "colima-autostop-watcher" in (out or "")


# v2.5 cross-check gate coverage for dev_env destructive sites.
# The unlink sites here are own-artifact exempt: Orbit/docker-wrapper
# pid/stamp/.cmd lockfiles under the run dir. The removal gate would
# always block them (fresh mtime, pid/lock identity is the point), so
# identity is verified instead: exact expected path, regular
# non-symlink file, owned by this uid, recorded pid dead or lstart
# mismatched (.cmd), then unlink + postcheck-gone. The watcher
# SIGTERM is identity-re-validated immediately before signaling;
# any mismatch is notify-only.


def _unlink_own_artifact(path: str, allowed_exact: Tuple[str, ...] = (), allowed_dir: str = "", suffix: str = "") -> bool:
    """Unlink an Orbit-owned pid/stamp/.cmd artifact after identity
    checks (see above). Returns True only if removed + postcheck ok."""
    ap = os.path.abspath(path)
    if allowed_exact and ap not in {os.path.abspath(x) for x in allowed_exact}:
        return False
    if allowed_dir and os.path.dirname(ap) != os.path.abspath(allowed_dir):
        return False
    if suffix and not ap.endswith(suffix):
        return False
    try:
        st = os.lstat(ap)
    except OSError:
        return False
    import stat as _stat

    if _stat.S_ISLNK(st.st_mode) or not _stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid():
        return False
    try:
        os.unlink(ap)
    except OSError:
        return False
    return not os.path.lexists(ap)  # postcheck


def _gate_kill_watcher(pid: int) -> Tuple[bool, Optional[str]]:
    """Identity re-validation before SIGTERM to the colima-autostop
    watcher: pid sane/not self, fresh ps command still identifies the
    watcher (checked twice), no protected process names."""
    if pid <= 1 or pid == os.getpid() or pid == os.getppid():
        return False, "protected_pid"
    for _ in range(2):
        if not _is_watcher_alive(pid):
            return False, "identity_not_watcher"
        rc, out, _ = run_cmd(["ps", "-p", str(pid), "-o", "command="], timeout=2.0)
        cmd = (out or "").strip()
        if rc != 0 or "colima-autostop-watcher" not in cmd:
            return False, "identity_not_watcher"
        if any(x in cmd for x in ("Postgres.app", "Antigravity", "Cursor", "Safari.app")):
            return False, "protected_process"
    return True, None


def has_active_docker_cmds(cleanup_dead: bool = False) -> Dict[str, Any]:
    """Check RUN_DIR/colima-active-cmds/*.cmd verifying PID + lstart to stop build races."""
    active: List[Dict[str, Any]] = []
    dead_files: List[str] = []
    observed = True
    try:
        with os.scandir(COLIMA_ACTIVE_DIR) as scan:
            entries = list(scan)
    except FileNotFoundError:
        return {"active_count": 0, "active_cmds": active, "dead_files": dead_files, "count_observed": True}
    except OSError:
        return {"active_count": 0, "active_cmds": active, "dead_files": dead_files, "count_observed": False}

    for entry in entries:
        if not entry.name.endswith(".cmd"):
            continue
        if entry.is_symlink():
            observed = False
            continue
        try:
            with open(entry.path, "r", encoding="utf-8", errors="replace") as f:
                lines = [ln.strip() for ln in f.readlines()]
            pid = int(lines[0]) if len(lines) >= 1 and lines[0].isdigit() else 0
            rec_lstart = lines[1] if len(lines) >= 2 else ""
            started_epoch = int(lines[2]) if len(lines) >= 3 and lines[2].isdigit() else 0
            subcmd = lines[3] if len(lines) >= 4 else ""
        except (OSError, ValueError):
            observed = False
            dead_files.append(entry.path)
            if cleanup_dead:
                # own-artifact exempt (see _unlink_own_artifact):
                # unreadable/malformed .cmd lockfile in run dir
                _unlink_own_artifact(entry.path, allowed_dir=COLIMA_ACTIVE_DIR, suffix=".cmd")
            continue

        alive = False
        if pid > 0:
            try:
                os.kill(pid, 0)
                cur_lstart = _pid_lstart(pid)
                if cur_lstart and rec_lstart and cur_lstart == rec_lstart:
                    alive = True
                if not cur_lstart or not rec_lstart:
                    observed = False
            except ProcessLookupError:
                alive = False
            except OSError:
                observed = False
                alive = False
        else:
            observed = False

        if alive:
            active.append(
                {
                    "pid": pid,
                    "subcmd": subcmd,
                    "started_epoch": started_epoch,
                    "file": entry.path,
                }
            )
        else:
            dead_files.append(entry.path)
            if cleanup_dead:
                # own-artifact exempt: recorded pid dead or lstart
                # mismatch verified above (identity check)
                _unlink_own_artifact(entry.path, allowed_dir=COLIMA_ACTIVE_DIR, suffix=".cmd")

    return {
        "count_observed": observed,
        "active_count": len(active),
        "active_cmds": active,
        "dead_files": dead_files,
    }


def _colima_has_live_artifacts() -> bool:
    """Fast <1ms check whether Colima VM socket or lima PID is alive."""
    sock = os.path.join(HOME, ".colima", "default", "docker.sock")
    if os.path.exists(sock):
        return True
    lima_dir = os.path.join(HOME, ".colima", "_lima", "colima")
    if os.path.isdir(lima_dir):
        try:
            for entry in os.scandir(lima_dir):
                if entry.name.endswith(".pid") and entry.is_file(follow_symlinks=False):
                    pid = read_epoch(entry.path)
                    if pid > 0:
                        try:
                            os.kill(pid, 0)
                            return True
                        except OSError:
                            pass
        except OSError:
            pass
    return False


def probe_colima(
    cfg: Dict[str, int],
    power: Dict[str, Any],
    deep_probe: bool = False,
) -> Dict[str, Any]:
    """Probe Colima VM, containers, idle stamp, watcher PID, and active docker commands."""
    now = int(time.time())
    idle_limit = cfg["IDLE_SECONDS"]
    batt_pct = power.get("battery_pct")
    if power.get("on_battery") and isinstance(batt_pct, int) and batt_pct <= 30:
        idle_limit = cfg["LOW_BATT_IDLE_SECONDS"]

    stamp_epoch = read_epoch(COLIMA_STAMP)
    watcher_pid: Optional[int] = None
    if os.path.isfile(COLIMA_PID):
        wp = read_epoch(COLIMA_PID)
        if _is_watcher_alive(wp):
            watcher_pid = wp

    active_info = has_active_docker_cmds(cleanup_dead=False)

    running = False
    containers = 0
    idle_elapsed = -1
    executable = os.access(COLIMA_BIN, os.X_OK)
    observation = "unverified"
    default_target = not any(os.environ.get(key) for key in ("COLIMA_HOME","LIMA_HOME","COLIMA_PROFILE"))
    if default_target and not executable:
        # A known absent configured program is not evidence that all VMs are stopped.
        try:
            os.lstat(COLIMA_BIN)
        except FileNotFoundError:
            observation = "configured_program_absent"
        except OSError:
            pass
    if executable and (deep_probe or _colima_has_live_artifacts()):
        rc_c, status_out, status_err = run_cmd([COLIMA_BIN, "status"], timeout=4.0)
        text = ((status_out or "") + "\n" + (status_err or "")).strip()
        if (default_target and rc_c == 0
                and re.search(r"^(?:INFO\[\d+\]\s+)?colima is running using [^\r\n]+$", text, re.MULTILINE)
                and not re.search(r"(?i)warning|warn\[|error|fatal|denied|timeout", text)):
            observation = "reported_running"
        # A nonzero status alone cannot prove stopped; no extra host call here.
        if rc_c == 0:
            running = True
            if os.access(REAL_DOCKER, os.X_OK):
                rc_ps, out_ps, _ = run_cmd([REAL_DOCKER, "ps", "-q"], timeout=4.0)
                if rc_ps == 0:
                    containers = len([ln for ln in (out_ps or "").splitlines() if ln.strip()])
            if stamp_epoch > 0:
                idle_elapsed = max(0, now - stamp_epoch)

    return {
        "governor_colima_observation": observation,
        "governor_tracked_commands_observed": active_info.get("count_observed") is True,
        "running": running,
        "containers_running": containers,
        "idle_seconds": idle_elapsed,
        "idle_limit": idle_limit,
        "stamp_epoch": stamp_epoch,
        "watcher_pid": watcher_pid,
        "active_docker_cmds": active_info["active_count"],
        "active_cmds_detail": active_info["active_cmds"],
        "dead_cmd_files": len(active_info["dead_files"]),
    }


def _acquire_colima_lock(timeout_sec: float = 2.0) -> Optional[int]:
    """Acquire non-blocking flock with timeout on user-private colima-autostop.lock."""
    try:
        ensure_run_dir()
        fd = os.open(COLIMA_LOCK, os.O_CREAT | os.O_RDWR, 0o600)
    except OSError:
        return None
    deadline = time.monotonic() + timeout_sec
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return fd
        except BlockingIOError:
            if time.monotonic() >= deadline:
                os.close(fd)
                return None
            time.sleep(0.05)
        except OSError:
            os.close(fd)
            return None


def _release_colima_lock(fd: Optional[int]) -> None:
    if fd is None:
        return
    try:
        fcntl.flock(fd, fcntl.LOCK_UN)
    except OSError:
        pass
    try:
        os.close(fd)
    except OSError:
        pass


def _confirmed_stopped(rc: int, out: str, err: str) -> bool:
    """A failed probe alone cannot distinguish a stopped VM from a timeout."""
    text = ((out or "") + "\n" + (err or "")).strip()
    return rc == 1 and bool(re.fullmatch(r"(?:FATA\[\d+\]\s+)?colima is not running", text))


def perform_colima_idle_check(
    cfg: Dict[str, int],
    power: Dict[str, Any],
    dry_run: bool = False,
) -> Dict[str, Any]:
    """Stop idle Colima VM (respecting active docker commands) or clean stale watcher."""
    if not dry_run:
        try:
            from sys_optimizer.core import destructive_blocked_reason
            blocked = destructive_blocked_reason(cfg)
        except Exception:
            blocked = "safety_unverified:gate_unavailable"
        if blocked:
            colima = probe_colima(cfg, power, deep_probe=False)
            return {"colima": colima, "actions": [],
                    "messages": ["Destructive actions blocked "
                                 "(fail-closed): " + blocked],
                    "destructive_blocked": blocked}
    colima = probe_colima(cfg, power, deep_probe=True)
    now = int(time.time())
    actions: List[str] = []
    messages: List[str] = []

    if (not colima.get("governor_tracked_commands_observed")
            or any(os.environ.get(k) for k in ("COLIMA_HOME", "LIMA_HOME", "COLIMA_PROFILE"))
            or (colima["running"] and colima.get("governor_colima_observation") != "reported_running")):
        return {"colima": colima, "actions": [], "messages": ["Colima target or activity unverified"]}

    if not colima["running"]:
        has_artifacts = (
            os.path.exists(COLIMA_PID)
            or os.path.exists(COLIMA_STAMP)
            or colima["dead_cmd_files"] > 0
        )
        if not has_artifacts:
            return {"colima": colima, "actions": actions, "messages": messages}
        if dry_run:
            messages.append(
                f"[dry-run] Colima is stopped — would clean up lingering autostop watcher "
                f"({colima['watcher_pid'] or 'none'}) and PID/stamp/dead cmd files"
            )
            return {"colima": colima, "actions": actions, "messages": messages}

        lfd = _acquire_colima_lock(2.0)
        if lfd is not None:
            try:
                status = run_cmd([COLIMA_BIN, "status"], timeout=4.0)
                if _confirmed_stopped(*status) and not colima["active_docker_cmds"]:
                    cleaned = False
                    wp = read_epoch(COLIMA_PID)
                    if _is_watcher_alive(wp):
                        ok, reason = _gate_kill_watcher(wp)
                        if ok:
                            try:
                                os.kill(wp, signal.SIGTERM)
                                cleaned = True
                            except OSError:
                                pass
                        else:
                            messages.append(
                                f"Notify-only (cross-check gate: {reason}): watcher PID {wp} not signaled"
                            )
                    for p in (COLIMA_PID, COLIMA_STAMP):
                        # own-artifact exempt pid/stamp lockfiles
                        if os.path.lexists(p) and _unlink_own_artifact(
                            p, allowed_exact=(COLIMA_PID, COLIMA_STAMP)
                        ):
                            cleaned = True
                    cmd_res = has_active_docker_cmds(cleanup_dead=True)
                    if cmd_res["dead_files"]:
                        cleaned = True
                    if cleaned:
                        actions.append("cleaned_stale_colima_watcher")
                        colima["watcher_pid"] = None
                        colima["dead_cmd_files"] = 0
            finally:
                _release_colima_lock(lfd)
        return {"colima": colima, "actions": actions, "messages": messages}

    # Colima is running
    if dry_run:
        if colima["active_docker_cmds"] > 0:
            messages.append(
                f"[dry-run] Colima has {colima['active_docker_cmds']} active docker command(s) — would refresh stamp and keep VM alive"
            )
        elif colima["stamp_epoch"] == 0:
            messages.append(
                f"[dry-run] Colima is running without an idle stamp — would initialize {COLIMA_STAMP} (limit={colima['idle_limit']}s)"
            )
        else:
            diff = max(0, now - colima["stamp_epoch"])
            if diff >= colima["idle_limit"] and colima["containers_running"] == 0:
                messages.append(
                    f"[dry-run] Would stop idle Colima VM (idle={diff}s >= {colima['idle_limit']}s, containers=0) "
                    f"and kill watcher {colima['watcher_pid'] or 'none'}"
                )
            else:
                messages.append(
                    f"[dry-run] Colima active/within grace (idle={diff}s/{colima['idle_limit']}s, containers={colima['containers_running']})"
                )
        return {"colima": colima, "actions": actions, "messages": messages}

    lfd = _acquire_colima_lock(2.0)
    if lfd is not None:
        try:
            rc_c, _, _ = run_cmd([COLIMA_BIN, "status"], timeout=4.0)
            if rc_c == 0:
                cmd_res = has_active_docker_cmds(cleanup_dead=False)
                if not cmd_res.get("count_observed"):
                    return {"colima": colima, "actions": [], "messages": ["Docker activity unverified"]}
                if cmd_res["active_count"] > 0:
                    try:
                        atomic_write_text(COLIMA_STAMP, f"{now}\n", mode=0o644)
                    except OSError:
                        pass
                else:
                    last_epoch = read_epoch(COLIMA_STAMP)
                    if last_epoch == 0:
                        try:
                            atomic_write_text(COLIMA_STAMP, f"{now}\n", mode=0o644)
                        except OSError:
                            pass
                    elif (now - last_epoch) >= colima["idle_limit"]:
                        rc_ps, out_ps, err_ps = run_cmd([REAL_DOCKER, "--context", "colima", "ps", "-q"], timeout=4.0)
                        if rc_ps == 0 and not (out_ps or "").strip() and not (err_ps or "").strip():
                            rc_stop, _, _ = run_cmd([COLIMA_BIN, "stop"], timeout=20.0)
                            after = run_cmd([COLIMA_BIN, "status"], timeout=4.0)
                            if rc_stop != 0 or not _confirmed_stopped(*after):
                                messages.append("Colima stop unconfirmed. Tracking files preserved.")
                                colima["governor_colima_observation"] = "unverified"
                            else:
                                colima["governor_colima_observation"] = "reported_stopped"
                                wp = read_epoch(COLIMA_PID)
                                if _is_watcher_alive(wp):
                                    ok, reason = _gate_kill_watcher(wp)
                                    if ok:
                                        try:
                                            os.kill(wp, signal.SIGTERM)
                                        except OSError:
                                            pass
                                    else:
                                        messages.append(
                                            f"Notify-only (cross-check gate: {reason}): watcher PID {wp} not signaled"
                                        )
                                for p in (COLIMA_PID, COLIMA_STAMP):
                                    # own-artifact exempt pid/stamp lockfiles
                                    if os.path.lexists(p):
                                        _unlink_own_artifact(
                                            p, allowed_exact=(COLIMA_PID, COLIMA_STAMP)
                                        )
                                colima["running"] = False
                                colima["watcher_pid"] = None
                                actions.append("stopped_idle_colima")
        finally:
            _release_colima_lock(lfd)
    return {"colima": colima, "actions": actions, "messages": messages}


def probe_postgres_fast(deep: bool = False) -> Dict[str, Any]:
    """Fast <1ms Postgres socket + TCP probe."""
    import socket  # lazy: only the Postgres TCP probe needs it
    sock_exists = os.path.exists(PG_SOCKET)
    tcp_open = False
    try:
        with socket.create_connection(("127.0.0.1", 5432), timeout=0.05):
            tcp_open = True
    except OSError:
        tcp_open = False

    pg_isready_status = ""
    if deep:
        pg_bin = shutil.which("pg_isready", path=DETERMINISTIC_PATH)
        if pg_bin:
            rc, out, _ = run_cmd([pg_bin, "-h", "127.0.0.1", "-p", "5432"], timeout=2.0)
            pg_isready_status = (out or "").strip() if rc == 0 else (out or "").strip()

    return {
        "socket_exists": sock_exists,
        "port_5432_listening": tcp_open,
        "healthy": sock_exists or tcp_open,
        "pg_isready": pg_isready_status,
    }


def _parse_json_lines(raw: str) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    for ln in (raw or "").splitlines():
        s = ln.strip()
        if not s:
            continue
        try:
            obj = json.loads(s)
            if isinstance(obj, dict):
                rows.append(obj)
        except ValueError:
            continue
    return rows


def _read_colima_yaml() -> Dict[str, Any]:
    colima_yaml = os.path.join(HOME, ".colima", "default", "colima.yaml")
    colima_cfg: Dict[str, Any] = {"present": os.path.isfile(colima_yaml), "path": colima_yaml}
    if colima_cfg["present"]:
        try:
            with open(colima_yaml, "r", encoding="utf-8", errors="replace") as f:
                txt = f.read()
            for key in ("cpu", "memory", "disk", "vmType", "arch", "runtime", "mountType"):
                m = re.search(rf"^{key}:\s*(.+)$", txt, flags=re.M)
                if m:
                    colima_cfg[key] = m.group(1).strip()
        except OSError:
            pass
    return colima_cfg


def collect_docker_status(
    cfg: Optional[Dict[str, int]] = None,
    power: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Read-only Colima/Docker inventory; strictly zero cold-start if Colima is stopped."""
    eff_cfg = cfg or load_config()
    rt = load_runtime_config()
    colima_probe = probe_colima(eff_cfg, power or {}, deep_probe=False)
    if rt.get("IDLE_SECONDS", "").isdigit() and int(rt["IDLE_SECONDS"]) > 0:
        colima_probe["idle_limit"] = int(rt["IDLE_SECONDS"])
        colima_probe["idle_limit_source"] = "runtime_conf"
    else:
        colima_probe["idle_limit_source"] = "config_default"

    colima_cfg = _read_colima_yaml()
    binaries = {
        "colima": os.access(COLIMA_BIN, os.X_OK),
        "docker_wrapper": os.access(DOCKER_WRAPPER, os.X_OK),
        "docker_bin": os.access(REAL_DOCKER, os.X_OK),
        "lima": os.access(os.path.join(LOCAL_BIN, "lima"), os.X_OK),
        "limactl": os.access(os.path.join(LOCAL_BIN, "limactl"), os.X_OK),
    }

    containers: List[Dict[str, Any]] = []
    images: List[Dict[str, Any]] = []
    volumes: List[Dict[str, Any]] = []
    system_df: List[Dict[str, Any]] = []
    system_df_raw = ""

    if colima_probe["running"] and binaries["docker_bin"]:
        rc_df, out_df, _ = run_cmd([REAL_DOCKER, "system", "df", "--format", "{{json .}}"], timeout=4.0)
        if rc_df == 0 and out_df:
            system_df = _parse_json_lines(out_df)
        rc_dfr, out_dfr, _ = run_cmd([REAL_DOCKER, "system", "df"], timeout=4.0)
        if rc_dfr == 0 and out_dfr:
            system_df_raw = out_dfr.strip()

        rc_ps, out_ps, _ = run_cmd([REAL_DOCKER, "ps", "-a", "--format", "{{json .}}"], timeout=4.0)
        if rc_ps == 0 and out_ps:
            containers = _parse_json_lines(out_ps)

        rc_im, out_im, _ = run_cmd([REAL_DOCKER, "images", "--format", "{{json .}}"], timeout=4.0)
        if rc_im == 0 and out_im:
            images = _parse_json_lines(out_im)

        rc_vl, out_vl, _ = run_cmd([REAL_DOCKER, "volume", "ls", "--format", "{{json .}}"], timeout=4.0)
        if rc_vl == 0 and out_vl:
            volumes = _parse_json_lines(out_vl)

    return {
        "running": colima_probe["running"],
        "cold_start_avoided": not colima_probe["running"],
        "containers_running": colima_probe["containers_running"],
        "containers_total": len(containers),
        "images_count": len(images),
        "volumes_count": len(volumes),
        "idle_seconds": colima_probe["idle_seconds"],
        "idle_limit": colima_probe["idle_limit"],
        "idle_limit_source": colima_probe["idle_limit_source"],
        "stamp_epoch": colima_probe["stamp_epoch"],
        "watcher_pid": colima_probe["watcher_pid"],
        "active_docker_cmds": colima_probe["active_docker_cmds"],
        "active_cmds_detail": colima_probe["active_cmds_detail"],
        "dead_cmd_files": colima_probe["dead_cmd_files"],
        "colima_config": colima_cfg,
        "binaries": binaries,
        "system_df": system_df,
        "system_df_raw": system_df_raw,
        "containers": containers[:30],
        "images": images[:30],
        "volumes": volumes[:30],
    }


def collect_postgres_status() -> Dict[str, Any]:
    """Read-only Postgres 19 cluster, pgdata/pglogs, pg_isready, and safe psql inspection."""
    pg_probe = probe_postgres_fast(deep=True)
    pgdata_dir = os.path.join(HOME, ".local", "pgdata")
    pglogs_dir = os.path.join(HOME, ".local", "pglogs")
    pg_bin_dir = os.path.join(HOME, "Applications", "Postgres.app", "Contents", "Versions", "19", "bin")

    psql_bin = shutil.which("psql", path=DETERMINISTIC_PATH)
    pg_isready_bin = shutil.which("pg_isready", path=DETERMINISTIC_PATH)
    psql_ver = ""
    if psql_bin:
        rc_v, out_v, _ = run_cmd([psql_bin, "--version"], timeout=2.0)
        if rc_v == 0 and out_v:
            psql_ver = out_v.strip().splitlines()[0]

    pg_version_file = os.path.join(pgdata_dir, "PG_VERSION")
    cluster_version = ""
    if os.path.isfile(pg_version_file):
        try:
            with open(pg_version_file, "r", encoding="utf-8", errors="replace") as f:
                cluster_version = f.read().strip()
        except OSError:
            pass

    postmaster_pid_path = os.path.join(pgdata_dir, "postmaster.pid")
    postmaster_info: Dict[str, Any] = {"present": os.path.isfile(postmaster_pid_path)}
    if postmaster_info["present"]:
        try:
            with open(postmaster_pid_path, "r", encoding="utf-8", errors="replace") as f:
                plines = [ln.strip() for ln in f.readlines()]
            if len(plines) >= 1 and plines[0].isdigit():
                postmaster_info["pid"] = int(plines[0])
            if len(plines) >= 3 and plines[2].isdigit():
                postmaster_info["start_epoch"] = int(plines[2])
            if len(plines) >= 4 and plines[3].isdigit():
                postmaster_info["port"] = int(plines[3])
            if len(plines) >= 5:
                postmaster_info["socket_dir"] = plines[4]
        except OSError:
            pass

    from sys_optimizer.storage import scan_dir_stats

    pgdata_stats = scan_dir_stats(pgdata_dir) if os.path.isdir(pgdata_dir) else {"disk_bytes": 0, "file_count": 0}

    pglogs_files: List[Dict[str, Any]] = []
    oversized_logs = 0
    recent_log_tail: List[str] = []
    if os.path.isdir(pglogs_dir):
        try:
            for entry in sorted(os.scandir(pglogs_dir), key=lambda e: e.name):
                if entry.is_symlink() or not entry.is_file(follow_symlinks=False):
                    continue
                st = entry.stat(follow_symlinks=False)
                sz = int(st.st_size)
                if entry.name.endswith(".log") and sz > 10485760:
                    oversized_logs += 1
                pglogs_files.append(
                    {
                        "name": entry.name,
                        "path": entry.path,
                        "size_bytes": sz,
                        "disk_bytes": int(st.st_blocks) * 512,
                        "mtime": int(st.st_mtime),
                    }
                )
            main_log = os.path.join(pglogs_dir, "postgres.log")
            if os.path.isfile(main_log):
                with open(main_log, "r", encoding="utf-8", errors="replace") as f:
                    lines = [ln.rstrip("\n") for ln in f]
                recent_log_tail = lines[-10:]
        except OSError:
            pass

    # Query DBs & connections via psql ONLY when port 5432 is listening
    psql_query_ok = False
    psql_note = "port 5432 not listening"
    server_version = ""
    max_connections: Optional[int] = None
    databases: List[Dict[str, Any]] = []
    connections_by_state: Dict[str, int] = {}
    total_connections = 0

    if pg_probe["port_5432_listening"] and psql_bin:
        psql_env = {"PGCONNECT_TIMEOUT": "2"}
        from sys_optimizer.core import deterministic_env

        env_full = deterministic_env(psql_env)
        base_args = [psql_bin, "-h", "127.0.0.1", "-p", "5432", "-d", "postgres", "-AtF", "|"]
        rc_v, out_v, err_v = run_cmd(base_args + ["-c", "SELECT version();"], timeout=2.5, env=env_full)
        if rc_v != 0:
            rc_v2, out_v2, err_v2 = run_cmd(
                base_args + ["-U", "postgres", "-c", "SELECT version();"], timeout=2.5, env=env_full
            )
            if rc_v2 == 0:
                rc_v, out_v, err_v = rc_v2, out_v2, err_v2
                base_args = base_args + ["-U", "postgres"]
            else:
                err_txt = (err_v or err_v2 or "").strip().splitlines()
                psql_note = err_txt[0] if err_txt else "psql query requires role/auth"
        if rc_v == 0:
            psql_query_ok = True
            psql_note = "ok"
            server_version = (out_v or "").strip().splitlines()[0] if out_v else ""
            rc_mc, out_mc, _ = run_cmd(base_args + ["-c", "SHOW max_connections;"], timeout=2.0, env=env_full)
            if rc_mc == 0 and (out_mc or "").strip().isdigit():
                max_connections = int(out_mc.strip())
            rc_db, out_db, _ = run_cmd(
                base_args
                + [
                    "-c",
                    "SELECT datname, pg_database_size(datname) FROM pg_database WHERE datistemplate = false ORDER BY 2 DESC;",
                ],
                timeout=2.5,
                env=env_full,
            )
            if rc_db == 0 and out_db:
                for ln in out_db.splitlines():
                    if "|" not in ln:
                        continue
                    dn, dsz = ln.split("|", 1)
                    databases.append(
                        {"name": dn.strip(), "size_bytes": int(dsz) if dsz.strip().isdigit() else 0}
                    )
            rc_cn, out_cn, _ = run_cmd(
                base_args
                + ["-c", "SELECT COALESCE(state, 'background'), count(*) FROM pg_stat_activity GROUP BY 1;"],
                timeout=2.5,
                env=env_full,
            )
            if rc_cn == 0 and out_cn:
                for ln in out_cn.splitlines():
                    if "|" not in ln:
                        continue
                    st_name, cnt_str = ln.split("|", 1)
                    cnt = int(cnt_str) if cnt_str.strip().isdigit() else 0
                    connections_by_state[st_name.strip()] = cnt
                    total_connections += cnt
    elif pg_probe["port_5432_listening"] and not psql_bin:
        psql_note = "psql binary not found"

    return {
        "healthy": pg_probe["healthy"],
        "socket_exists": pg_probe["socket_exists"],
        "port_5432_listening": pg_probe["port_5432_listening"],
        "pg_isready": pg_probe["pg_isready"],
        "cluster": {
            "version": cluster_version or "19",
            "pgdata_path": pgdata_dir,
            "pgdata_exists": os.path.isdir(pgdata_dir),
            "pgdata_disk_bytes": pgdata_stats["disk_bytes"],
            "pglogs_path": pglogs_dir,
            "pglogs_exists": os.path.isdir(pglogs_dir),
            "oversized_logs_count": oversized_logs,
            "postmaster": postmaster_info,
            "postgres_app_bin_exists": os.path.isdir(pg_bin_dir),
            "psql_version": psql_ver,
        },
        "psql_query_ok": psql_query_ok,
        "psql_note": psql_note,
        "server_version": server_version,
        "max_connections": max_connections,
        "total_connections": total_connections,
        "connections_by_state": connections_by_state,
        "databases": databases,
        "pglogs": pglogs_files,
        "recent_log_tail": recent_log_tail,
    }


def probe_services(cfg: Dict[str, int], power: Dict[str, Any], deep: bool = False) -> Dict[str, Any]:
    """Collect LaunchAgent, Colima/Docker, and Postgres service health."""
    la = get_launchagent_status()
    colima = probe_colima(cfg, power, deep_probe=deep)
    pg = probe_postgres_fast(deep=deep)
    return {
        "launch_agent": la,
        "colima": colima,
        "postgres": pg,
    }


def _find_all_which(cmd_name: str, search_path: str) -> List[str]:
    found: List[str] = []
    seen = set()
    for d in search_path.split(":"):
        if not d:
            continue
        cand = os.path.join(d, cmd_name)
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            rp = os.path.realpath(cand)
            if cand not in seen:
                seen.add(cand)
                found.append(cand if rp == cand else f"{cand} -> {rp}")
    return found


def audit_developer_env(ro_conn=None, force_live: bool = False) -> Dict[str, Any]:
    """Audit developer toolchain, PATH shadows, clean env-i PATH, Colima, and git repo read-only."""
    now = int(time.time())
    if not force_live and ro_conn is not None:
        cached = get_cached(ro_conn, "dev_env_v2", now=now)
        if isinstance(cached, dict) and "tools" in cached:
            return cached

    tools_spec = [
        ("node", ["--version"]),
        ("npm", ["--version"]),
        ("pnpm", ["--version"]),
        ("bun", ["--version"]),
        ("uv", ["--version"]),
        ("python3", ["--version"]),
        ("git", ["--version"]),
        ("gh", ["--version"]),
        ("psql", ["--version"]),
        ("pg_isready", ["--version"]),
        ("docker", ["--version"]),
        ("docker-bin", ["--version"]),
        ("colima", ["version"]),
        ("lima", ["--version"]),
        ("limactl", ["--version"]),
        ("xcode-select", ["-p"]),
        ("brew", ["--version"]),
    ]
    from sys_optimizer.core import DETERMINISTIC_PATH

    tools: List[Dict[str, Any]] = []
    shadows: List[Dict[str, Any]] = []
    for name, args in tools_spec:
        if name == "python3":
            path = (
                "/usr/bin/python3"
                if os.path.exists("/usr/bin/python3")
                else shutil.which("python3", path=DETERMINISTIC_PATH)
            )
        else:
            path = shutil.which(name, path=DETERMINISTIC_PATH)
        all_paths = _find_all_which(name, DETERMINISTIC_PATH)
        version = ""
        present = bool(path)
        if path:
            rc, out, err = run_cmd([path] + args, timeout=3.0)
            txt = (out or err or "").strip().splitlines()
            if txt:
                version = txt[0].strip()
        if len(all_paths) > 1:
            shadows.append({"tool": name, "locations": all_paths})
        tools.append(
            {
                "name": name,
                "present": present,
                "path": path or "",
                "version": version,
                "shadow_count": max(0, len(all_paths) - 1),
            }
        )

    # Clean non-interactive zsh PATH check (tests ~/.zshenv without interactive ~/.zshrc)
    rc_env, _, err_env = run_cmd(
        [
            "env",
            "-i",
            f"HOME={HOME}",
            "PATH=/usr/bin:/bin",
            "zsh",
            "-c",
            "command -v sysopt >/dev/null && command -v docker >/dev/null && command -v limactl >/dev/null && command -v pg_isready >/dev/null",
        ],
        timeout=3.0,
        env={"HOME": HOME, "PATH": "/usr/bin:/bin"},
    )
    clean_env_ok = rc_env == 0

    # Colima YAML summary
    colima_cfg = _read_colima_yaml()

    # Passive Docker reclaimable ONLY if Colima already running
    docker_df: Optional[str] = None
    if _colima_has_live_artifacts():
        rc_c, _, _ = run_cmd([COLIMA_BIN, "status"], timeout=3.0)
        if rc_c == 0 and os.access(REAL_DOCKER, os.X_OK):
            rc_df, out_df, _ = run_cmd([REAL_DOCKER, "system", "df"], timeout=4.0)
            if rc_df == 0:
                docker_df = (out_df or "").strip()

    # Strictly read-only git repo health on optional ORBIT_DEV_REPO
    repo_health: Dict[str, Any] = {"path": MULTI_AP_REPO, "exists": bool(MULTI_AP_REPO and os.path.isdir(MULTI_AP_REPO))}
    if repo_health["exists"]:
        rc_st, out_st, _ = run_cmd(["git", "-C", MULTI_AP_REPO, "status", "--porcelain=v1"], timeout=3.0)
        rc_fs, out_fs, _ = run_cmd(["git", "-C", MULTI_AP_REPO, "config", "--get", "core.fsmonitor"], timeout=2.0)
        rc_uc, out_uc, _ = run_cmd(["git", "-C", MULTI_AP_REPO, "config", "--get", "core.untrackedCache"], timeout=2.0)
        rc_dm, out_dm, _ = run_cmd(["git", "-C", MULTI_AP_REPO, "fsmonitor--daemon", "status"], timeout=2.0)
        rc_co, out_co, _ = run_cmd(["git", "-C", MULTI_AP_REPO, "count-objects", "-v"], timeout=3.0)
        dirty_lines = [ln for ln in (out_st or "").splitlines() if ln.strip()]
        repo_health.update(
            {
                "clean": rc_st == 0 and len(dirty_lines) == 0,
                "dirty_count": len(dirty_lines),
                "core_fsmonitor": (out_fs or "").strip(),
                "core_untracked_cache": (out_uc or "").strip(),
                "fsmonitor_daemon": (out_dm or "").strip() or ("active" if rc_dm == 0 else "inactive"),
                "objects_summary": {
                    k.strip(): v.strip()
                    for k, v in (ln.split(":", 1) for ln in (out_co or "").splitlines() if ":" in ln)
                },
            }
        )

    return {
        "updated_epoch": now,
        "tools": tools,
        "shadows": shadows,
        "clean_env_zsh_ok": clean_env_ok,
        "clean_env_err": (err_env or "").strip() if not clean_env_ok else "",
        "colima_config": colima_cfg,
        "docker_system_df": docker_df,
        "repo_health": repo_health,
    }


def run_doctor(
    cfg: Dict[str, int],
    services: Dict[str, Any],
    dev_env: Dict[str, Any],
    ro_conn=None,
) -> Dict[str, Any]:
    """Run comprehensive read-only diagnostics (v1 checks + v2 Python/SQLite checks)."""
    checks: List[Dict[str, str]] = []

    def add(status: str, msg: str) -> None:
        checks.append({"status": status, "message": msg})

    # 1. Broken symlinks in ~/.local/bin and sysopt symlink
    broken: List[str] = []
    if os.path.isdir(LOCAL_BIN):
        try:
            for entry in sorted(os.scandir(LOCAL_BIN), key=lambda e: e.name):
                if entry.is_symlink() and not os.path.exists(entry.path):
                    broken.append(f"{entry.path} -> {os.readlink(entry.path)}")
        except OSError:
            pass
    if not broken:
        add("OK", "No broken symlinks in ~/.local/bin")
    else:
        add("FAIL", f"Broken symlinks in ~/.local/bin: {'; '.join(broken)}")

    if os.path.islink(SYSOPT_SYMLINK) and os.access(SYSOPT_SYMLINK, os.X_OK):
        add("OK", f"Symlink ~/.local/bin/sysopt -> {os.readlink(SYSOPT_SYMLINK)}")
    else:
        add("FAIL", "Missing or non-executable symlink ~/.local/bin/sysopt")

    if os.path.islink(ORBIT_SYMLINK) and os.access(ORBIT_SYMLINK, os.X_OK):
        if os.path.realpath(ORBIT_SYMLINK) == os.path.realpath(SYSOPT_BIN):
            add("OK", f"Symlink ~/.local/bin/orbit -> {os.readlink(ORBIT_SYMLINK)}")
        else:
            add("FAIL", f"Unexpected target for ~/.local/bin/orbit -> {os.readlink(ORBIT_SYMLINK)}")
    elif os.path.lexists(ORBIT_SYMLINK):
        add("FAIL", "Invalid non-symlink or non-executable ~/.local/bin/orbit")
    else:
        add("WARN", "Missing symlink ~/.local/bin/orbit (create via ln -s sys-auto-optimize ~/.local/bin/orbit)")

    # 2. zsh -n syntax checks
    for zf in (
        SYSOPT_BIN,
        DOCKER_WRAPPER,
        os.path.join(HOME, ".zshenv"),
        os.path.join(HOME, ".zshrc"),
    ):
        if os.access(zf, os.R_OK):
            rc, _, _ = run_cmd(["zsh", "-n", zf], timeout=2.0)
            if rc == 0:
                add("OK", f"zsh -n passed: {zf}")
            else:
                add("FAIL", f"zsh -n failed: {zf}")
        else:
            add("FAIL", f"zsh file missing/unreadable: {zf}")

    # 3. Python module compile check in-memory (zero .pyc disk writes!)
    py_files: List[str] = []
    if os.path.isdir(LOCAL_LIB_PKG):
        for entry in sorted(os.scandir(LOCAL_LIB_PKG), key=lambda e: e.name):
            if entry.name.endswith(".py") and entry.is_file(follow_symlinks=False):
                py_files.append(entry.path)
    py_bad: List[str] = []
    for pf in py_files:
        try:
            with open(pf, "r", encoding="utf-8") as f:
                compile(f.read(), pf, "exec")
        except Exception as exc:
            py_bad.append(f"{os.path.basename(pf)}: {exc}")
    if py_files and not py_bad:
        add("OK", f"Python AST/compile passed across {len(py_files)} modules in ~/.local/lib/sys_optimizer")
    else:
        add("FAIL", f"Python compile errors: {'; '.join(py_bad) or 'no modules found'}")

    # 4. LaunchAgent plist & loaded status
    if os.access(LAUNCHAGENT_PLIST, os.R_OK):
        rc_pl, _, _ = run_cmd(["plutil", "-lint", LAUNCHAGENT_PLIST], timeout=2.0)
        if rc_pl == 0:
            add("OK", f"plutil -lint passed: {LAUNCHAGENT_PLIST}")
        else:
            add("FAIL", f"plutil -lint failed: {LAUNCHAGENT_PLIST}")
    else:
        add("FAIL", f"LaunchAgent plist missing: {LAUNCHAGENT_PLIST}")

    la = services["launch_agent"]
    if la["loaded"]:
        if "background" in la["spawn_type"].lower():
            add(
                "OK",
                f"LaunchAgent loaded ({LAUNCHAGENT_LABEL}, spawn={la['spawn_type']}, runs={la['runs']}, last_exit={la['last_exit_code']})",
            )
        else:
            add("WARN", f"LaunchAgent loaded with unexpected spawn type '{la['spawn_type']}'")
    else:
        add("FAIL", f"LaunchAgent not loaded: gui/{os.getuid()}/{LAUNCHAGENT_LABEL}")

    # 5. Container/VM binaries & colima.yaml
    for bname in ("colima", "lima", "limactl", "docker-bin", "docker"):
        bp = os.path.join(LOCAL_BIN, bname)
        if os.access(bp, os.X_OK):
            add("OK", f"Executable present: ~/.local/bin/{bname}")
        else:
            add("FAIL", f"Missing executable: ~/.local/bin/{bname}")

    if dev_env.get("colima_config", {}).get("present"):
        add("OK", "Colima config present: ~/.colima/default/colima.yaml")
    else:
        add("WARN", "Colima default colima.yaml not created yet")

    # 6. Clean env-i non-interactive zsh PATH check
    if dev_env.get("clean_env_zsh_ok"):
        add("OK", "Non-interactive zsh PATH exposes sysopt, docker, limactl, pg_isready")
    else:
        add("FAIL", "Non-interactive zsh PATH missing expected tools (check ~/.zshenv)")

    # 7. Postgres port 5432
    pg = services["postgres"]
    if pg["port_5432_listening"]:
        add("OK", "Postgres listening on port 5432")
    elif pg["socket_exists"]:
        add("OK", "Postgres socket present (/tmp/.s.PGSQL.5432)")
    else:
        add("WARN", "Postgres not listening on port 5432 (stopped or different port)")

    # 8. SQLite history DB integrity & schema v4 checks (if present)
    expected_v4_tables = (
        "alerts",
        "incidents",
        "approvals",
        "timeline_events",
        "governor_state",
        "effectiveness_log",
        "network_samples",
        "twin_baselines",
        "governor_transitions",
        "benchmark_runs",
    )
    if ro_conn is not None:
        try:
            row = ro_conn.execute("PRAGMA quick_check").fetchone()
            ok_db = bool(row and row[0] == "ok")
            cnt = ro_conn.execute("SELECT COUNT(*) FROM telemetry_samples").fetchone()[0]
            if ok_db:
                add("OK", f"SQLite history.db quick_check=ok ({cnt} telemetry samples)")
            else:
                add("FAIL", f"SQLite history.db quick_check returned: {row[0] if row else 'empty'}")

            ver_rows = ro_query(
                ro_conn, "SELECT value FROM schema_meta WHERE key = 'schema_version'"
            )
            db_ver = str(ver_rows[0]["value"]) if ver_rows else "unknown"
            table_rows = ro_query(
                ro_conn, "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
            existing_tables = {str(r["name"]) for r in table_rows}
            missing_v4 = [t for t in expected_v4_tables if t not in existing_tables]
            if db_ver == "4" and not missing_v4:
                add("OK", "SQLite schema_version=4 (all 10 ORBIT v4 tables present)")
            elif not missing_v4:
                add("OK", f"All 10 ORBIT v4 tables present (schema_version={db_ver})")
            elif db_ver == "4":
                add("FAIL", f"SQLite schema_version=4 missing ORBIT tables: {', '.join(missing_v4)}")
            else:
                add("WARN", f"SQLite schema_version={db_ver}; run 'sysopt --collect' to migrate to v4")
        except sqlite3.Error as exc:
            add("FAIL", f"SQLite history.db error: {exc}")
    else:
        add("WARN", "SQLite history.db not yet initialized (run 'sysopt --collect')")

    # 8b. Runtime / Plugins / Docs paths
    if os.path.isfile(RUNTIME_CONF):
        rt_vals = load_runtime_config(RUNTIME_CONF)
        add("OK", f"Governor runtime config active ({RUNTIME_CONF}, profile={rt_vals.get('GOVERNOR_PROFILE', 'auto')})")
    if os.path.isdir(PLUGINS_DIR):
        add("OK", f"ORBIT plugins dir present: {PLUGINS_DIR}")
    if os.path.isdir(DOCS_DIR):
        add("OK", f"ORBIT docs dir present: {DOCS_DIR}")

    # 9. Protected boundaries intact
    for pdir in PROTECTED_PATHS[:7]:
        if os.path.exists(pdir):
            add("OK", f"Protected path intact: {pdir}")
        else:
            add("WARN", f"Protected path absent: {pdir}")

    passed = sum(1 for c in checks if c["status"] == "OK")
    warnings = sum(1 for c in checks if c["status"] == "WARN")
    failed = sum(1 for c in checks if c["status"] == "FAIL")

    return {
        "checks": checks,
        "passed": passed,
        "warnings": warnings,
        "failed": failed,
        "ok": failed == 0,
    }
