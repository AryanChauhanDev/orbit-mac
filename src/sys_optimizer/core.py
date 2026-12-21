"""Core configuration, protected boundaries, atomic I/O, and SQLite v3 WAL store."""

import json
import os
import re
import sqlite3
import subprocess
import tempfile
import time
from collections import deque
from typing import Any, Dict, List, Optional, Sequence, Tuple

from sys_optimizer import SCHEMA_VERSION

HOME = os.path.expanduser("~")
LOCAL_BIN = os.path.join(HOME, ".local", "bin")
LOCAL_LIB_PKG = os.path.join(HOME, ".local", "lib", "sys_optimizer")
SHARE_DIR = os.path.join(HOME, ".local", "share")
OPT_DIR = os.path.join(SHARE_DIR, "sys-optimizer")
DB_PATH = os.path.join(OPT_DIR, "history.db")
DASHBOARD_HTML = os.path.join(OPT_DIR, "dashboard.html")
BACKUPS_DIR = os.path.join(OPT_DIR, "backups")
QUARANTINE_DIR = os.path.join(OPT_DIR, "quarantine")
DOCS_DIR = os.path.join(OPT_DIR, "docs")
PLUGINS_DIR = os.path.join(OPT_DIR, "plugins")
LOG_FILE = os.path.join(SHARE_DIR, "sys-optimizer.log")
LOCK_FILE = os.path.join(SHARE_DIR, "sys-optimizer.lock")
HEAVY_STAMP = os.path.join(SHARE_DIR, "sys-optimizer.heavy-stamp")
ALERT_STAMP = os.path.join(SHARE_DIR, "sys-optimizer.alert-stamp")
IDLE_APP_STATE_FILE = os.path.join(OPT_DIR, "idle_apps.json")
CONF_FILE = os.path.join(HOME, ".config", "sys-optimizer.conf")
RUNTIME_CONF = os.path.join(HOME, ".config", "sys-optimizer.runtime")
EMERGENCY_DISABLE_FILE = os.path.join(HOME, ".config", "sys-optimizer.emergency-disable")
SAFE_MODE_FILE = os.path.join(OPT_DIR, "safe_mode.json")

LAUNCHAGENT_LABEL = "com.user.sys-optimizer"
LAUNCHAGENT_PLIST = os.path.join(
    HOME, "Library", "LaunchAgents", f"{LAUNCHAGENT_LABEL}.plist"
)

REAL_DOCKER = os.path.join(LOCAL_BIN, "docker-bin")
DOCKER_WRAPPER = os.path.join(LOCAL_BIN, "docker")
COLIMA_BIN = os.path.join(LOCAL_BIN, "colima")
SYSOPT_BIN = os.path.join(LOCAL_BIN, "sys-auto-optimize")
SYSOPT_SYMLINK = os.path.join(LOCAL_BIN, "sysopt")
ORBIT_SYMLINK = os.path.join(LOCAL_BIN, "orbit")

RUN_DIR = os.path.join(OPT_DIR, "run")
COLIMA_STAMP = os.path.join(RUN_DIR, "colima-autostop.stamp")
COLIMA_PID = os.path.join(RUN_DIR, "colima-autostop.pid")
COLIMA_LOCK = os.path.join(RUN_DIR, "colima-autostop.lock")
COLIMA_ACTIVE_DIR = os.path.join(RUN_DIR, "colima-active-cmds")
PG_SOCKET = "/tmp/.s.PGSQL.5432"
PRIMARY_DEV_REPO = os.environ.get("ORBIT_DEV_REPO", "").strip()
MULTI_AP_REPO = PRIMARY_DEV_REPO

# File-use checks must not pick up a user-installed tool ahead of the OS.
SYSTEM_LSOF = "/usr/sbin/lsof" if os.uname().sysname == "Darwin" else "/usr/bin/lsof"

DETERMINISTIC_PATH = ":".join(
    [
        LOCAL_BIN,
        os.path.join(HOME, ".local", "node", "bin"),
        os.path.join(HOME, "Applications", "Postgres.app", "Contents", "Versions", "19", "bin"),
        "/usr/bin",
        "/bin",
        "/usr/sbin",
        "/sbin",
    ]
)

PROTECTED_PATHS = [
    os.path.join(HOME, "Library", "Caches", "ms-playwright"),
    os.path.join(HOME, ".colima"),
    os.path.join(HOME, "Library", "Caches", "colima"),
    os.path.join(HOME, ".local", "share", "lima"),
    os.path.join(HOME, ".local", "pgdata"),
    os.path.join(HOME, ".local", "pglogs"),
    os.path.join(HOME, "Applications", "Postgres.app"),
    "/Applications/Antigravity.app",
    "/Applications/Grok Build.app",
    os.path.join(HOME, "Library", "Logs", "Antigravity"),
    os.path.join(HOME, "Library", "Logs", "Cursor"),
]
if PRIMARY_DEV_REPO:
    PROTECTED_PATHS.append(PRIMARY_DEV_REPO)

TCC_LAUNCHAGENT_SKIP_DIRS = {
    os.path.join(HOME, "Desktop"),
    os.path.join(HOME, "Documents"),
    os.path.join(HOME, "Downloads"),
    os.path.join(HOME, "Library", "Mail"),
    os.path.join(HOME, "Library", "Messages"),
    os.path.join(HOME, "Library", "Safari"),
    os.path.join(HOME, "Library", "Cookies"),
    os.path.join(HOME, "Library", "HomeKit"),
}

DEFAULT_CONF: Dict[str, Any] = {
    "IDLE_SECONDS": 90,
    "LOW_BATT_IDLE_SECONDS": 30,
    "HEAVY_INTERVAL": 7200,
    "QUIET_ALERTS": 0,
    "AUTO_CLEAN": 1,
    "GOVERNOR_PROFILE": "auto",
    "ALERT_COOLDOWN": 900,
    "IDLE_APP_WARN_SECONDS": 300,
    "IDLE_APP_MIN_MB": 500,
    "IDLE_APP_COOLDOWN": 1800,
    "ORPHAN_MIN_ETIME": 1800,
    "RETENTION_DAYS": 30,
    "MAX_HISTORY_ROWS": 10000,
    "CLEANUP_RETENTION_DAYS": 90,
    "MAX_CLEANUP_ROWS": 5000,
    "MAX_BACKUPS": 10,
    "SERVE_IDLE_TIMEOUT": 600,
    "TIMELINE_RETENTION_DAYS": 90,
    "MAX_TIMELINE_ROWS": 10000,
    "ALERTS_RETENTION_DAYS": 90,
    "MAX_ALERTS_ROWS": 2000,
    "INCIDENTS_RETENTION_DAYS": 90,
    "MAX_INCIDENTS_ROWS": 2000,
    "APPROVALS_RETENTION_DAYS": 90,
    "MAX_APPROVALS_ROWS": 1000,
    "EFFECTIVENESS_RETENTION_DAYS": 90,
    "MAX_EFFECTIVENESS_ROWS": 2000,
    "NETWORK_RETENTION_DAYS": 30,
    "MAX_NETWORK_ROWS": 10000,
    "ORBIT_GOVERNOR_ENABLED": 1,
    "PERF_PLUS_GOVERNOR_AUTO": 1,  # pre-existing dashboard / planner option
    "ORBIT_GOVERNOR_MODE": "smooth_daily",
    "ORBIT_SMOOTHNESS_FIRST": 1,
    "ORBIT_ADMISSION_CONTROL": 1,
    "ORBIT_CPU_ACTIVATE_RATIO": 0.85,
    "ORBIT_CPU_RECOVER_RATIO": 0.60,
    "ORBIT_MEM_PRESSURE_ACTIVATE": 2,
    "ORBIT_MEM_PRESSURE_RECOVER": 1,
    "ORBIT_BATT_ACTIVATE_PCT": 25,
    "ORBIT_BATT_RECOVER_PCT": 32,
    "ORBIT_THERMAL_ACTIVATE": "fair",
    "ORBIT_THERMAL_RECOVER": "nominal",
    "ORBIT_GOVERNOR_DEBOUNCE_SEC": 60,
    "ORBIT_GOVERNOR_MIN_RESIDENCE_SEC": 120,
    "ORBIT_RECOVERY_HYSTERESIS_SEC": 90,
    "ORBIT_RECOVERY_MIN_OBS": 2,
    "ORBIT_CLEANUP_PROFILE": "SAFE_AUTO",
    "ORBIT_CLEANUP_MIN_INTERVAL_SEC": 1800,
    "ORBIT_CLEANUP_MAX_FILES": 200,
    "ORBIT_CLEANUP_MAX_BYTES": 104857600,
    "ORBIT_STORAGE_PRESSURE_GIB": 20,
    "ORBIT_NETWORK_ENABLED": 1,
    "ORBIT_NETWORK_DNS_ENABLED": 1,
    "ORBIT_NETWORK_GATEWAY_ENABLED": 1,
    "ORBIT_NETWORK_INTERFACE_ENABLED": 1,
    "ORBIT_NETWORK_VPN_DETECTION": 1,
    "ORBIT_NETWORK_QUALITY_ON_DEMAND": 1,
    "ORBIT_DNS_PROBE_NAME": "example.com",
    "ORBIT_DNS_TIMEOUT_SEC": 2,
    "ORBIT_GATEWAY_TIMEOUT_SEC": 2,
    "ORBIT_NETWORK_SAMPLE_RETENTION_DAYS": 30,
    "ORBIT_NETWORK_PROFILE": "balanced",
    "ORBIT_APP_POLICIES": 1,
    "ORBIT_APP_RESOURCE_ALERTS": 1,
    "ORBIT_APP_CPU_MONITORING": 1,
    "ORBIT_APP_MEMORY_MONITORING": 1,
    "ORBIT_APP_MIN_OBSERVATIONS": 3,
    "ORBIT_APP_ALERT_COOLDOWN_SEC": 1800,
    "ORBIT_APP_MAX_PROCESSES": 100,
    "ORBIT_APP_ADVISORY_ONLY": 1,
    "ORBIT_APP_CPU_THRESHOLD_PCT": 60.0,
    "ORBIT_APP_MEM_THRESHOLD_MB": 1536,
    "ORBIT_EMERGENCY_DISABLE": 0,
    "ORBIT_SELF_RSS_BUDGET_MB": 128,
    "ORBIT_PYTHON_VENV": 1,
    "ORBIT_DEV_CACHE_CLEANUP": 1,
    "ORBIT_DEV_CACHE_MIN_AGE_DAYS": 7,
    "ORBIT_DEV_CACHE_MAX_MB_PER_RUN": 250,
    "ORBIT_DNS_SELF_HEAL": 1,
    "ORBIT_APP_NOTIFICATIONS": 1,
    "ORBIT_APP_NOTIFY_COOLDOWN_SEC": 14400,
    "ORBIT_DAILY_LATENCY_ENABLED": 1,
    "ORBIT_DAILY_LATENCY_INTERVAL_SEC": 86400,
    "ORBIT_DAILY_LATENCY_SKIP_ON_VPN": 1,
    "ORBIT_DAILY_SELFTEST_ENABLED": 1,
    "ORBIT_DAILY_SELFTEST_INTERVAL_SEC": 86400,
    "ORBIT_DAILY_SELFTEST_ALERT_ON_FAIL": 1,
    "ORBIT_DASHBOARD_REFRESH_ENABLED": 1,
    "ORBIT_DASHBOARD_REFRESH_INTERVAL_SEC": 900,
}

_CONF_RE = re.compile(r"^\s*([A-Z0-9_]+)\s*=\s*['\"]?([A-Za-z0-9_.-]+)['\"]?\s*(?:#.*)?$")
_RUNTIME_KV_RE = re.compile(r"^\s*([A-Z0-9_]+)\s*=\s*['\"]?([^'\"#\n]+?)['\"]?\s*(?:#.*)?$")
_BOOL_CONF_KEYS = {
    "QUIET_ALERTS",
    "AUTO_CLEAN",
    "ORBIT_GOVERNOR_ENABLED",
    "PERF_PLUS_GOVERNOR_AUTO",
    "ORBIT_SMOOTHNESS_FIRST",
    "ORBIT_ADMISSION_CONTROL",
    "ORBIT_NETWORK_ENABLED",
    "ORBIT_NETWORK_DNS_ENABLED",
    "ORBIT_NETWORK_GATEWAY_ENABLED",
    "ORBIT_NETWORK_INTERFACE_ENABLED",
    "ORBIT_NETWORK_VPN_DETECTION",
    "ORBIT_NETWORK_QUALITY_ON_DEMAND",
    "ORBIT_APP_POLICIES",
    "ORBIT_APP_RESOURCE_ALERTS",
    "ORBIT_APP_CPU_MONITORING",
    "ORBIT_APP_MEMORY_MONITORING",
    "ORBIT_EMERGENCY_DISABLE",
    "ORBIT_PYTHON_VENV",
    "ORBIT_DEV_CACHE_CLEANUP",
    "ORBIT_DNS_SELF_HEAL",
    "ORBIT_APP_NOTIFICATIONS",
    "ORBIT_DAILY_LATENCY_ENABLED",
    "ORBIT_DAILY_LATENCY_SKIP_ON_VPN",
    "ORBIT_DAILY_SELFTEST_ENABLED",
    "ORBIT_DAILY_SELFTEST_ALERT_ON_FAIL",
    "ORBIT_DASHBOARD_REFRESH_ENABLED",
}
_VALID_THERMAL_LEVELS = {"nominal", "fair", "serious", "critical"}
_VALID_CLEANUP_PROFILES = {"SAFE_AUTO", "STORAGE_PRESSURE", "MEMORY_GUARD", "BALANCED"}
_VALID_NETWORK_PROFILES = {"balanced", "performance", "low_data", "low_latency"}
_VALID_GOVERNOR_MODES = {
    "auto",
    "smooth_daily",
    "smooth_multitasking",
    "smooth_development",
    "smooth_media",
    "maximum_throughput",
    "battery_smooth",
    "eco",
    "battery_saver",
    "balanced",
    "normal",
    "performance",
    "heavy_dev",
    "maintenance",
    "diagnostic",
    "silent",
}


_TRUE_VALUES = {"1", "true", "yes", "on"}
_FALSE_VALUES = {"0", "false", "no", "off", ""}


def _flag_state(value: Any) -> Optional[bool]:
    """True/False for a recognised flag value, None if unrecognised.

    Unrecognised values are a safety-check failure: callers that gate
    destructive actions must fail closed, never guess "off".
    """
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    text = str(value).strip().lower()
    if text in _TRUE_VALUES:
        return True
    if text in _FALSE_VALUES:
        return False
    return None


def is_emergency_disabled(
    cfg: Optional[Dict[str, Any]] = None,
    sentinel_path: str = EMERGENCY_DISABLE_FILE,
) -> bool:
    """Emergency sentinel/config check, fail-closed.

    The sentinel file is checked first so a malformed config value can
    never lose sentinel protection. An unrecognised config value or an
    unreadable sentinel state counts as disabled (paused), not as off.
    """
    try:
        os.lstat(sentinel_path)
        return True
    except FileNotFoundError:
        pass
    except OSError:
        return True
    if cfg is not None and "ORBIT_EMERGENCY_DISABLE" in cfg:
        state = _flag_state(cfg.get("ORBIT_EMERGENCY_DISABLE"))
        if state is None:
            return True
        if state:
            return True
    return False


def destructive_blocked_reason(
    cfg: Optional[Dict[str, Any]] = None,
    env: Optional[Dict[str, Any]] = None,
    sentinel_path: str = EMERGENCY_DISABLE_FILE,
    safe_mode_path: str = SAFE_MODE_FILE,
    *, require_explicit_flags: bool = False,
) -> Optional[str]:
    """Fail-closed gate for every destructive operation.

    Returns a block reason, or None only when every safety check was
    positively verified as clear. Unreadable/corrupt/unknown safety
    state blocks destructive actions; read-only/report/notify paths
    do not consult this gate and keep working.
    """
    def parse(value):
        # A recorded recovery intent must not move files on an explicitly
        # empty safety field. Other consumers keep their historic flag format.
        if require_explicit_flags and (not isinstance(value, (bool, int, float, str))
                or (isinstance(value, str) and not value.strip())):
            return None
        return _flag_state(value)

    try:
        if is_emergency_disabled(cfg, sentinel_path=sentinel_path):
            return "emergency_stop"
        env = os.environ if env is None else env
        for key in ("PERF_PLUS_EMERGENCY_STOP", "ORBIT_EMERGENCY_DISABLE"):
            if key in env:
                state = parse(env.get(key))
                if state is None:
                    return "safety_unverified:bad_env_flag"
                if state:
                    return "emergency_stop"
        for key in (("PERF_PLUS_EMERGENCY_STOP", "ORBIT_EMERGENCY_DISABLE")
                    if require_explicit_flags else ("PERF_PLUS_EMERGENCY_STOP",)):
            if cfg is not None and key in cfg:
                state = parse(cfg[key])
                if state is None:
                    return "safety_unverified:bad_cfg_flag"
                if state:
                    return "emergency_stop"
        try:
            with open(safe_mode_path, encoding="utf-8") as fh:
                safe = json.load(fh)
        except FileNotFoundError:
            safe = {"active": False}
        except (OSError, ValueError):
            return "safety_unverified:safe_mode_unreadable"
        if not isinstance(safe, dict) or "active" not in safe:
            return "safety_unverified:safe_mode_corrupt"
        active = parse(safe.get("active"))
        if active is None:
            return "safety_unverified:safe_mode_corrupt"
        if active:
            return "safe_mode"
    except Exception:
        return "safety_unverified:check_failed"
    return None


def load_config(
    conf_path: str = CONF_FILE,
    runtime_path: str = RUNTIME_CONF,
) -> Dict[str, Any]:
    """Read validated overrides from ~/.config/sys-optimizer.conf and merge runtime governor state."""
    cfg: Dict[str, Any] = dict(DEFAULT_CONF)
    if os.path.isfile(conf_path) and os.access(conf_path, os.R_OK):
        try:
            with open(conf_path, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    m = _CONF_RE.match(line)
                    if not m:
                        continue
                    k, raw_v = m.group(1), m.group(2).strip()
                    if k not in cfg:
                        continue
                    if k in _BOOL_CONF_KEYS:
                        if raw_v in ("0", "1"):
                            cfg[k] = int(raw_v)
                    elif k in ("GOVERNOR_PROFILE", "ORBIT_GOVERNOR_MODE"):
                        if raw_v.lower() in _VALID_GOVERNOR_MODES:
                            cfg[k] = raw_v.lower()
                    elif k in ("ORBIT_THERMAL_ACTIVATE", "ORBIT_THERMAL_RECOVER"):
                        if raw_v.lower() in _VALID_THERMAL_LEVELS:
                            cfg[k] = raw_v.lower()
                    elif k in ("ORBIT_CPU_ACTIVATE_RATIO", "ORBIT_CPU_RECOVER_RATIO"):
                        try:
                            fv = float(raw_v)
                            if 0.0 < fv <= 4.0:
                                cfg[k] = fv
                        except ValueError:
                            pass
                    elif k in ("ORBIT_GOVERNOR_DEBOUNCE_SEC", "ORBIT_GOVERNOR_MIN_RESIDENCE_SEC", "ORBIT_RECOVERY_HYSTERESIS_SEC") and raw_v.isdigit():
                        v = int(raw_v)
                        if 0 <= v <= 86400:
                            cfg[k] = v
                    elif k == "ORBIT_RECOVERY_MIN_OBS" and raw_v.isdigit():
                        v = int(raw_v)
                        if 1 <= v <= 20:
                            cfg[k] = v
                    elif k in ("ORBIT_MEM_PRESSURE_ACTIVATE", "ORBIT_MEM_PRESSURE_RECOVER") and raw_v.isdigit():
                        v = int(raw_v)
                        if v in (1, 2, 4):
                            cfg[k] = v
                    elif k in ("ORBIT_BATT_ACTIVATE_PCT", "ORBIT_BATT_RECOVER_PCT") and raw_v.isdigit():
                        v = int(raw_v)
                        if 5 <= v <= 100:
                            cfg[k] = v
                    elif k == "ORBIT_NETWORK_PROFILE":
                        norm_np = raw_v.lower().replace("-", "_")
                        if norm_np in _VALID_NETWORK_PROFILES:
                            cfg[k] = norm_np
                    elif k == "ORBIT_DNS_PROBE_NAME":
                        if re.match(r"^[A-Za-z0-9.-]{1,128}$", raw_v) and "." in raw_v:
                            cfg[k] = raw_v.lower()
                    elif k in ("ORBIT_DNS_TIMEOUT_SEC", "ORBIT_GATEWAY_TIMEOUT_SEC") and raw_v.isdigit():
                        v = int(raw_v)
                        if 1 <= v <= 15:
                            cfg[k] = v
                    elif k == "ORBIT_NETWORK_SAMPLE_RETENTION_DAYS" and raw_v.isdigit():
                        v = int(raw_v)
                        if 1 <= v <= 365:
                            cfg[k] = v
                    elif k == "ORBIT_APP_ADVISORY_ONLY":
                        # M5 strict safety: user application actions remain advisory-only
                        cfg[k] = 1
                    elif k == "ORBIT_APP_MIN_OBSERVATIONS" and raw_v.isdigit():
                        v = int(raw_v)
                        if 1 <= v <= 20:
                            cfg[k] = v
                    elif k == "ORBIT_APP_ALERT_COOLDOWN_SEC" and raw_v.isdigit():
                        v = int(raw_v)
                        if 60 <= v <= 86400:
                            cfg[k] = v
                    elif k == "ORBIT_APP_MAX_PROCESSES" and raw_v.isdigit():
                        v = int(raw_v)
                        if 10 <= v <= 500:
                            cfg[k] = v
                    elif k == "ORBIT_APP_CPU_THRESHOLD_PCT":
                        try:
                            fv = float(raw_v)
                            if 10.0 <= fv <= 400.0:
                                cfg[k] = fv
                        except ValueError:
                            pass
                    elif k == "ORBIT_APP_MEM_THRESHOLD_MB" and raw_v.isdigit():
                        v = int(raw_v)
                        if 128 <= v <= 16384:
                            cfg[k] = v
                    elif k == "ORBIT_SELF_RSS_BUDGET_MB" and raw_v.isdigit():
                        v = int(raw_v)
                        if 32 <= v <= 512:
                            cfg[k] = v
                    elif k == "ORBIT_DEV_CACHE_MIN_AGE_DAYS" and raw_v.isdigit():
                        v = int(raw_v)
                        if 1 <= v <= 365:
                            cfg[k] = v
                    elif k == "ORBIT_DEV_CACHE_MAX_MB_PER_RUN" and raw_v.isdigit():
                        v = int(raw_v)
                        if 10 <= v <= 2048:
                            cfg[k] = v
                    elif k == "ORBIT_APP_NOTIFY_COOLDOWN_SEC" and raw_v.isdigit():
                        v = int(raw_v)
                        if 300 <= v <= 86400:
                            cfg[k] = v
                    elif k in ("ORBIT_DAILY_LATENCY_INTERVAL_SEC", "ORBIT_DAILY_SELFTEST_INTERVAL_SEC") and raw_v.isdigit():
                        v = int(raw_v)
                        if 3600 <= v <= 604800:
                            cfg[k] = v
                    elif k == "ORBIT_CLEANUP_PROFILE":
                        if raw_v.upper() in _VALID_CLEANUP_PROFILES:
                            cfg[k] = raw_v.upper()
                    elif k in ("ORBIT_CLEANUP_MIN_INTERVAL_SEC", "ORBIT_CLEANUP_MAX_FILES", "ORBIT_CLEANUP_MAX_BYTES", "ORBIT_STORAGE_PRESSURE_GIB") and raw_v.isdigit():
                        v = int(raw_v)
                        if v > 0:
                            cfg[k] = v
                    elif isinstance(cfg[k], int) and raw_v.isdigit():
                        v = int(raw_v)
                        if v > 0:
                            cfg[k] = v
        except OSError:
            pass

    rt = load_runtime_config(runtime_path)
    for k in ("IDLE_SECONDS", "LOW_BATT_IDLE_SECONDS", "HEAVY_INTERVAL"):
        val = rt.get(k, "").strip()
        if val.isdigit() and int(val) > 0:
            cfg[k] = int(val)
    for k in ("QUIET_ALERTS", "AUTO_CLEAN"):
        val = rt.get(k, "").strip()
        if val.isdigit():
            cfg[k] = 1 if int(val) > 0 else 0
    prof = rt.get("GOVERNOR_PROFILE", "").strip()
    if prof:
        cfg["GOVERNOR_PROFILE"] = prof
    # The runtime profile may restrict cleanup but cannot promote a base/env
    # off or report to mutation. Keep source labels without exposing file paths.
    from sys_optimizer.cleanup_policy import Gate as _CleanupGate
    policy = _CleanupGate(conf_path=conf_path,runtime_path=runtime_path).snapshot()
    cfg["automatic_cleanup_policy"] = policy
    cfg["AUTO_CLEAN"] = int(policy["global"]["mode"] == "apply")
    for scope,key in (("tier_a","PERF_PLUS_AUTO_CLEAN"),("duplicates","PERF_PLUS_DUP_CLEAN")):
        cfg[key] = {"off":"0","report":"report","apply":"1"}[policy[scope]["mode"]]
    return cfg


def load_runtime_config(runtime_path: str = RUNTIME_CONF) -> Dict[str, str]:
    """Read key=value governor runtime state from ~/.config/sys-optimizer.runtime."""
    out: Dict[str, str] = {}
    if not os.path.isfile(runtime_path) or not os.access(runtime_path, os.R_OK):
        return out
    try:
        with open(runtime_path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                m = _RUNTIME_KV_RE.match(line)
                if not m:
                    continue
                out[m.group(1)] = m.group(2).strip()
    except OSError:
        pass
    return out


_STRIPPED_ENV_KEYS = ("PYTHONPATH", "PYTHONHOME", "NODE_OPTIONS", "PGPASSWORD")


def deterministic_env(extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    """Return a clean environment preserving HOME/USER/PATH while stripping risky overrides."""
    env = dict(os.environ)
    for k in _STRIPPED_ENV_KEYS:
        env.pop(k, None)
    env["PATH"] = DETERMINISTIC_PATH + (
        f":{env['PATH']}" if env.get("PATH") else ""
    )
    if extra:
        env.update(extra)
    return env


def ensure_run_dir() -> str:
    """Create user-private 0o700 RUN_DIR on mutating/runtime writes only."""
    os.makedirs(RUN_DIR, mode=0o700, exist_ok=True)
    os.chmod(RUN_DIR, 0o700)
    return RUN_DIR


def run_cmd(
    cmd: List[str],
    timeout: float = 5.0,
    text: bool = True,
    env: Optional[Dict[str, str]] = None,
) -> Tuple[int, Any, Any]:
    """Run a local subprocess safely without shell expansion."""
    try:
        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            text=text,
            env=env or deterministic_env(),
        )
        return proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired:
        return 124, "" if text else b"", "timeout" if text else b"timeout"
    except (FileNotFoundError, PermissionError, OSError) as exc:
        msg = str(exc)
        return 127, "" if text else b"", msg if text else msg.encode("utf-8", "replace")


def read_epoch(path: str) -> int:
    """Read an integer epoch timestamp from the first line of a stamp file."""
    try:
        if not os.path.isfile(path) or not os.access(path, os.R_OK):
            return 0
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            first = f.readline().strip()
        digits = "".join(ch for ch in first if ch.isdigit())
        return int(digits) if digits else 0
    except OSError:
        return 0


def atomic_write_text(path: str, content: str, mode: int = 0o644) -> None:
    """Atomically write text content via a same-directory temp file."""
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=f".{os.path.basename(path)}.", dir=parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(content)
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    except Exception:
        try:
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)
        except OSError:
            pass
        raise


def format_bytes(nbytes: float) -> str:
    """Format bytes in KiB/MiB/GiB matching v1 readability."""
    kb = float(nbytes) / 1024.0
    if kb >= 1048576.0:
        return f"{kb / 1048576.0:.1f} GiB"
    if kb >= 1024.0:
        return f"{kb / 1024.0:.1f} MiB"
    return f"{int(round(kb))} KiB"


def format_kb(kb: float) -> str:
    """Format KiB in KiB/MiB/GiB."""
    return format_bytes(float(kb) * 1024.0)


def read_recent_legacy_logs(limit: int = 30, log_path: str = LOG_FILE) -> List[str]:
    """Read last N lines of ~/.local/share/sys-optimizer.log without mutating.

    Bounded memory: a positive limit keeps only the last ``limit`` lines in
    a deque while streaming, so an unexpectedly huge log cannot be loaded
    whole. ``limit <= 0`` preserves the legacy "all lines" semantics.
    """
    if not os.path.isfile(log_path) or not os.access(log_path, os.R_OK):
        return []
    try:
        with open(log_path, "r", encoding="utf-8", errors="replace") as f:
            if limit > 0:
                return list(deque((ln.rstrip("\n") for ln in f),
                                  maxlen=limit))
            return [ln.rstrip("\n") for ln in f]
    except OSError:
        return []


def append_legacy_log(log_line: str, log_path: str = LOG_FILE, max_lines: int = 200) -> bool:
    """Keep the same capped v1 lines; confirm the visible replacement by readback."""
    if not isinstance(log_line,str) or "\n" in log_line or "\r" in log_line:
        raise ValueError("legacy log requires one line")
    parent = os.path.dirname(os.path.abspath(log_path))
    os.makedirs(parent, exist_ok=True)
    keep: Any = deque(maxlen=max_lines - 1) if max_lines >= 1 else []
    previous_file = None
    try:
        # An unreadable/damaged prior log is not an empty log. Leave
        # its bytes untouched rather than atomically replacing history.
        with open(log_path, "r", encoding="utf-8") as fh:
            st = os.fstat(fh.fileno())
            previous_file = (st.st_dev,st.st_ino)
            for line in fh:
                if line.strip():
                    keep.append(line.rstrip("\n"))
    except FileNotFoundError:
        if os.path.lexists(log_path):
            raise
    lines = list(keep)
    lines.append(log_line)
    atomic_write_text(log_path, "\n".join(lines) + "\n", mode=0o644)
    try:
        with open(log_path, "r", encoding="utf-8") as fh:
            st = os.fstat(fh.fileno())
            # A capped file may already contain exactly these lines. A
            # silent no-op cannot be credited as an observed replacement.
            if (st.st_dev,st.st_ino) == previous_file:
                return False
            for expected in lines:
                if fh.readline(len(expected) + 2) != expected + "\n":
                    return False
            return fh.read(1) == ""
    except (OSError, UnicodeError):
        return False


def is_launched_by_launchd() -> bool:
    """Detect whether execution was spawned by LaunchAgent com.user.sys-optimizer."""
    return os.environ.get("XPC_SERVICE_NAME", "") == LAUNCHAGENT_LABEL


_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS schema_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS telemetry_samples (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    epoch INTEGER NOT NULL,
    ts_iso TEXT NOT NULL,
    free_pct REAL,
    vm_pressure INTEGER,
    swap_used_bytes INTEGER,
    swap_total_bytes INTEGER,
    cpu_user_pct REAL,
    cpu_sys_pct REAL,
    cpu_idle_pct REAL,
    load_1m REAL,
    load_5m REAL,
    load_15m REAL,
    disk_avail_bytes INTEGER,
    disk_used_bytes INTEGER,
    disk_total_bytes INTEGER,
    disk_cap_pct REAL,
    caches_total_bytes INTEGER,
    battery_pct REAL,
    on_battery INTEGER,
    battery_power_mw REAL,
    thermal_state INTEGER,
    thermal_label TEXT,
    health_score REAL,
    colima_running INTEGER,
    payload_json TEXT
);

CREATE INDEX IF NOT EXISTS idx_telemetry_epoch ON telemetry_samples(epoch);

CREATE TABLE IF NOT EXISTS process_samples (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sample_id INTEGER NOT NULL REFERENCES telemetry_samples(id) ON DELETE CASCADE,
    epoch INTEGER NOT NULL,
    coalition_key TEXT NOT NULL,
    display_name TEXT NOT NULL,
    category TEXT NOT NULL,
    proc_count INTEGER NOT NULL,
    phys_footprint_bytes INTEGER NOT NULL,
    rss_bytes INTEGER NOT NULL,
    cpu_pct REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_proc_coalition_epoch ON process_samples(coalition_key, epoch);

CREATE TABLE IF NOT EXISTS mach_cpu_baseline (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    epoch INTEGER NOT NULL,
    user_ticks INTEGER NOT NULL,
    sys_ticks INTEGER NOT NULL,
    idle_ticks INTEGER NOT NULL,
    nice_ticks INTEGER NOT NULL,
    per_core_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS kv_cache (
    key TEXT PRIMARY KEY,
    updated_ts INTEGER NOT NULL,
    ttl_sec INTEGER NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS security_baselines (
    kind TEXT NOT NULL,
    subject TEXT NOT NULL,
    first_seen_ts INTEGER NOT NULL,
    last_seen_ts INTEGER NOT NULL,
    mtime_ns INTEGER,
    size_bytes INTEGER,
    mode INTEGER,
    sha256 TEXT,
    meta_json TEXT,
    PRIMARY KEY(kind, subject)
);

CREATE TABLE IF NOT EXISTS cleanup_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    epoch INTEGER NOT NULL,
    ts_iso TEXT NOT NULL,
    source TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT,
    bytes_reclaimed INTEGER DEFAULT 0,
    status TEXT NOT NULL,
    detail_json TEXT
);

CREATE INDEX IF NOT EXISTS idx_cleanup_epoch_rule ON cleanup_events(epoch, rule_id);

CREATE TABLE IF NOT EXISTS backups (
    backup_id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    epoch INTEGER NOT NULL,
    reason TEXT,
    path TEXT NOT NULL,
    item_count INTEGER NOT NULL,
    verified INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    epoch INTEGER NOT NULL,
    ts_iso TEXT NOT NULL,
    domain TEXT NOT NULL,
    severity TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    title TEXT NOT NULL,
    detail_json TEXT,
    status TEXT NOT NULL DEFAULT 'open',
    ack_ts INTEGER,
    resolved_ts INTEGER
);

CREATE INDEX IF NOT EXISTS idx_alerts_status_epoch ON alerts(status, epoch);
CREATE INDEX IF NOT EXISTS idx_alerts_rule ON alerts(rule_id, status);

CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    epoch INTEGER NOT NULL,
    ts_iso TEXT NOT NULL,
    kind TEXT NOT NULL,
    subject TEXT NOT NULL,
    path TEXT,
    summary TEXT NOT NULL,
    detail_json TEXT
);

CREATE INDEX IF NOT EXISTS idx_incidents_epoch ON incidents(epoch);
CREATE INDEX IF NOT EXISTS idx_incidents_subject ON incidents(subject, epoch);

CREATE TABLE IF NOT EXISTS approvals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_epoch INTEGER NOT NULL,
    updated_epoch INTEGER NOT NULL,
    risk_class TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    title TEXT NOT NULL,
    command TEXT NOT NULL,
    reason TEXT,
    params_json TEXT,
    status TEXT NOT NULL DEFAULT 'pending',
    decision_note TEXT,
    executed_epoch INTEGER
);

CREATE INDEX IF NOT EXISTS idx_approvals_status ON approvals(status, created_epoch);

CREATE TABLE IF NOT EXISTS timeline_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    epoch INTEGER NOT NULL,
    ts_iso TEXT NOT NULL,
    domain TEXT NOT NULL,
    kind TEXT NOT NULL,
    severity TEXT NOT NULL,
    summary TEXT NOT NULL,
    detail_json TEXT
);

CREATE INDEX IF NOT EXISTS idx_timeline_epoch_domain ON timeline_events(epoch, domain);

CREATE TABLE IF NOT EXISTS governor_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    active_profile TEXT NOT NULL,
    mode TEXT NOT NULL,
    updated_epoch INTEGER NOT NULL,
    reason TEXT,
    overrides_json TEXT
);

CREATE TABLE IF NOT EXISTS effectiveness_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    epoch INTEGER NOT NULL,
    rule_id TEXT NOT NULL,
    action TEXT NOT NULL,
    pre_metric_json TEXT,
    post_metric_json TEXT,
    delta_summary TEXT,
    bytes_reclaimed INTEGER DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_effectiveness_epoch ON effectiveness_log(epoch, rule_id);

CREATE TABLE IF NOT EXISTS network_samples (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    epoch INTEGER NOT NULL,
    iface TEXT NOT NULL,
    rx_bytes INTEGER NOT NULL,
    tx_bytes INTEGER NOT NULL,
    rx_errs INTEGER DEFAULT 0,
    tx_errs INTEGER DEFAULT 0,
    active_flows INTEGER DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_network_epoch_iface ON network_samples(epoch, iface);

CREATE TABLE IF NOT EXISTS twin_baselines (
    metric_key TEXT PRIMARY KEY,
    updated_epoch INTEGER NOT NULL,
    sample_count INTEGER NOT NULL,
    p50 REAL,
    p90 REAL,
    min_val REAL,
    max_val REAL,
    meta_json TEXT
);

CREATE TABLE IF NOT EXISTS governor_transitions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    epoch INTEGER NOT NULL,
    from_mode TEXT NOT NULL,
    to_mode TEXT NOT NULL,
    reason TEXT NOT NULL,
    trigger_metric TEXT,
    trigger_value REAL,
    power_source TEXT,
    thermal_state TEXT,
    memory_pressure TEXT,
    duration_in_prev_sec INTEGER DEFAULT 0,
    meta_json TEXT
);

CREATE INDEX IF NOT EXISTS idx_gov_trans_epoch ON governor_transitions(epoch);
CREATE INDEX IF NOT EXISTS idx_gov_trans_mode ON governor_transitions(to_mode, epoch);

CREATE TABLE IF NOT EXISTS benchmark_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    epoch INTEGER NOT NULL,
    suite TEXT NOT NULL,
    profile TEXT NOT NULL,
    python_version TEXT,
    status TEXT NOT NULL DEFAULT 'ok',
    duration_ms REAL,
    rss_mb REAL,
    cpu_pct REAL,
    memory_pressure TEXT,
    swap_mb REAL,
    battery_pct REAL,
    thermal_state TEXT,
    network_down_mbps REAL,
    network_up_mbps REAL,
    network_rpm INTEGER,
    metrics_json TEXT
);

CREATE INDEX IF NOT EXISTS idx_bench_epoch_suite ON benchmark_runs(epoch, suite);
"""

_V4_NETWORK_SAMPLE_COLUMNS = (
    ("dns_latency_ms", "REAL"),
    ("gateway_rtt_ms", "REAL"),
    ("link_speed_mbps", "REAL"),
    ("vpn_active", "INTEGER DEFAULT 0"),
    ("quality_source", "TEXT"),
)


def open_readonly_db(db_path: str = DB_PATH) -> Optional[sqlite3.Connection]:
    """Open history.db with immutable read-only URI; returns None if absent.

    Using mode=ro&immutable=1 guarantees zero filesystem or mtime mutations
    across .db, -wal, and -shm files.
    """
    if not os.path.isfile(db_path):
        return None
    try:
        # Lazy import: urllib.request pulls in ssl/http machinery
        # (~8 MB RSS measured) for what is only a path-quoting call.
        # urllib.parse.quote with safe="/" is pathname2url's core.
        from urllib.parse import quote as _quote_path

        uri = f"file:{_quote_path(os.path.abspath(db_path))}?mode=ro&immutable=1"
        conn = sqlite3.connect(uri, uri=True, timeout=1.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA query_only=ON")
        conn.execute("PRAGMA busy_timeout=3000")
        conn.execute("PRAGMA temp_store=MEMORY")
        conn.execute("PRAGMA cache_size=-8000")
        return conn
    except sqlite3.Error:
        return None


def ro_query(
    conn: Optional[sqlite3.Connection],
    sql: str,
    params: Sequence[Any] = (),
) -> List[sqlite3.Row]:
    """Execute a read-only SQLite query returning [] gracefully on OperationalError."""
    if conn is None:
        return []
    try:
        return conn.execute(sql, tuple(params)).fetchall()
    except sqlite3.OperationalError:
        return []


def migrate_db_to_v4(conn: sqlite3.Connection) -> Dict[str, Any]:
    """Idempotently and transactionally migrate history.db to ORBIT Schema v4."""
    added_cols: List[str] = []
    conn.execute("BEGIN IMMEDIATE")
    try:
        for stmt in _SCHEMA_SQL.split(";"):
            s = stmt.strip()
            if s:
                conn.execute(s)
        existing_cols = {
            row[1]
            for row in conn.execute("PRAGMA table_info(network_samples)").fetchall()
        }
        for col_name, col_def in _V4_NETWORK_SAMPLE_COLUMNS:
            if col_name not in existing_cols:
                conn.execute(
                    f"ALTER TABLE network_samples ADD COLUMN {col_name} {col_def}"
                )
                added_cols.append(col_name)
        conn.execute(
            "INSERT OR REPLACE INTO schema_meta(key, value) VALUES('schema_version', ?)",
            (str(SCHEMA_VERSION),),
        )
        conn.execute(
            "INSERT OR IGNORE INTO schema_meta(key, value) VALUES('schema_v4_migrated_epoch', ?)",
            (str(int(time.time())),),
        )
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    return {"schema_version": SCHEMA_VERSION, "added_network_columns": added_cols}


def open_writer_db(db_path: str = DB_PATH) -> sqlite3.Connection:
    """Open history.db in WAL writer mode and ensure schema v4 exists."""
    parent = os.path.dirname(os.path.abspath(db_path))
    os.makedirs(parent, exist_ok=True)
    conn = sqlite3.connect(db_path, timeout=3.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA busy_timeout=3000")
    conn.execute("PRAGMA temp_store=MEMORY")
    conn.execute("PRAGMA cache_size=-8000")
    conn.execute("PRAGMA foreign_keys=ON")
    migrate_db_to_v4(conn)
    return conn


def close_writer_db(conn: Optional[sqlite3.Connection]) -> None:
    """Commit, truncate WAL back into main DB, and close writer connection."""
    if conn is None:
        return
    try:
        conn.commit()
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    except sqlite3.Error:
        pass
    finally:
        conn.close()


def get_cached(
    conn: Optional[sqlite3.Connection],
    key: str,
    now: Optional[int] = None,
    max_age_override: Optional[int] = None,
) -> Optional[Any]:
    """Read unexpired cached JSON from kv_cache using a read-only or rw conn."""
    if conn is None:
        return None
    ts_now = int(time.time()) if now is None else now
    try:
        row = conn.execute(
            "SELECT updated_ts, ttl_sec, payload_json FROM kv_cache WHERE key = ?",
            (key,),
        ).fetchone()
        if not row:
            return None
        ttl = max_age_override if max_age_override is not None else int(row["ttl_sec"])
        if ts_now - int(row["updated_ts"]) > ttl:
            return None
        return json.loads(row["payload_json"])
    except (sqlite3.Error, ValueError, TypeError):
        return None


def set_cached(
    conn: sqlite3.Connection,
    key: str,
    ttl_sec: int,
    payload: Any,
    now: Optional[int] = None,
) -> None:
    """Write JSON entry to kv_cache."""
    ts_now = int(time.time()) if now is None else now
    conn.execute(
        "INSERT OR REPLACE INTO kv_cache(key, updated_ts, ttl_sec, payload_json) VALUES(?, ?, ?, ?)",
        (key, ts_now, int(ttl_sec), json.dumps(payload, separators=(",", ":"))),
    )


def record_cleanup_event(
    conn: sqlite3.Connection,
    source: str,
    rule_id: str,
    action: str,
    target: str = "",
    bytes_reclaimed: int = 0,
    status: str = "ok",
    detail: Optional[Dict[str, Any]] = None,
    epoch: Optional[int] = None,
) -> None:
    """Record a cleanup, self-heal, or rollback event in SQLite."""
    ep = int(time.time()) if epoch is None else epoch
    ts_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ep))
    conn.execute(
        """
        INSERT INTO cleanup_events(
            epoch, ts_iso, source, rule_id, action, target, bytes_reclaimed, status, detail_json
        ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            ep,
            ts_iso,
            source,
            rule_id,
            action,
            target,
            int(bytes_reclaimed),
            status,
            json.dumps(detail or {}, separators=(",", ":")),
        ),
    )


def append_timeline_event(
    conn: Optional[sqlite3.Connection],
    domain: str,
    kind: str,
    severity: str = "info",
    summary: str = "",
    detail: Optional[Any] = None,
    epoch: Optional[int] = None,
) -> Optional[int]:
    """Append a chronological domain event into timeline_events."""
    if conn is None:
        return None
    ep = int(time.time()) if epoch is None else int(epoch)
    ts_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ep))
    detail_json = json.dumps(
        detail if detail is not None else {}, separators=(",", ":")
    )
    cur = conn.execute(
        """
        INSERT INTO timeline_events(epoch, ts_iso, domain, kind, severity, summary, detail_json)
        VALUES(?, ?, ?, ?, ?, ?, ?)
        """,
        (ep, ts_iso, str(domain), str(kind), str(severity), str(summary), detail_json),
    )
    return cur.lastrowid


def prune_retention(
    conn: sqlite3.Connection,
    cfg: Dict[str, int],
    now: Optional[int] = None,
) -> None:
    """Enforce bounded SQLite retention limits across v2 and v3 tables."""
    ts_now = int(time.time()) if now is None else now

    def _cfg(key: str) -> int:
        return int(cfg.get(key, DEFAULT_CONF[key]))

    tel_cutoff = ts_now - _cfg("RETENTION_DAYS") * 86400
    conn.execute("DELETE FROM telemetry_samples WHERE epoch < ?", (tel_cutoff,))
    conn.execute(
        """
        DELETE FROM telemetry_samples
        WHERE id NOT IN (
            SELECT id FROM telemetry_samples ORDER BY epoch DESC, id DESC LIMIT ?
        )
        """,
        (_cfg("MAX_HISTORY_ROWS"),),
    )

    cln_cutoff = ts_now - _cfg("CLEANUP_RETENTION_DAYS") * 86400
    conn.execute("DELETE FROM cleanup_events WHERE epoch < ?", (cln_cutoff,))
    conn.execute(
        """
        DELETE FROM cleanup_events
        WHERE id NOT IN (
            SELECT id FROM cleanup_events ORDER BY epoch DESC, id DESC LIMIT ?
        )
        """,
        (_cfg("MAX_CLEANUP_ROWS"),),
    )

    conn.execute(
        """
        DELETE FROM backups
        WHERE backup_id NOT IN (
            SELECT backup_id FROM backups ORDER BY epoch DESC LIMIT ?
        )
        """,
        (_cfg("MAX_BACKUPS"),),
    )

    # Bounded retention for v3 ORBIT tables
    v3_simple_tables = (
        ("timeline_events", "epoch", "TIMELINE_RETENTION_DAYS", "MAX_TIMELINE_ROWS"),
        ("incidents", "epoch", "INCIDENTS_RETENTION_DAYS", "MAX_INCIDENTS_ROWS"),
        ("effectiveness_log", "epoch", "EFFECTIVENESS_RETENTION_DAYS", "MAX_EFFECTIVENESS_ROWS"),
        ("network_samples", "epoch", "NETWORK_RETENTION_DAYS", "MAX_NETWORK_ROWS"),
    )
    for table, col, days_k, max_k in v3_simple_tables:
        try:
            cutoff = ts_now - _cfg(days_k) * 86400
            conn.execute(f"DELETE FROM {table} WHERE {col} < ?", (cutoff,))
            conn.execute(
                f"""
                DELETE FROM {table}
                WHERE id NOT IN (
                    SELECT id FROM {table} ORDER BY {col} DESC, id DESC LIMIT ?
                )
                """,
                (_cfg(max_k),),
            )
        except sqlite3.OperationalError:
            continue

    try:
        alt_cutoff = ts_now - _cfg("ALERTS_RETENTION_DAYS") * 86400
        conn.execute(
            "DELETE FROM alerts WHERE status != 'open' AND epoch < ?",
            (alt_cutoff,),
        )
        conn.execute(
            """
            DELETE FROM alerts
            WHERE id NOT IN (
                SELECT id FROM alerts
                ORDER BY CASE WHEN status = 'open' THEN 1 ELSE 0 END DESC, epoch DESC, id DESC
                LIMIT ?
            )
            """,
            (_cfg("MAX_ALERTS_ROWS"),),
        )
    except sqlite3.OperationalError:
        pass

    try:
        app_cutoff = ts_now - _cfg("APPROVALS_RETENTION_DAYS") * 86400
        conn.execute(
            "DELETE FROM approvals WHERE status != 'pending' AND updated_epoch < ?",
            (app_cutoff,),
        )
        conn.execute(
            """
            DELETE FROM approvals
            WHERE id NOT IN (
                SELECT id FROM approvals
                ORDER BY CASE WHEN status = 'pending' THEN 1 ELSE 0 END DESC, created_epoch DESC, id DESC
                LIMIT ?
            )
            """,
            (_cfg("MAX_APPROVALS_ROWS"),),
        )
    except sqlite3.OperationalError:
        pass


# ---------------------------------------------------------------------------
# ORBIT 2.1 Phase 4: Automated Daily 8-Point Working Self-Test
# ---------------------------------------------------------------------------

_KV_DAILY_SELFTEST_KEY = "orbit_daily_selftest_last_run"
_KV_DAILY_SELFTEST_ALERT_KEY = "orbit_daily_selftest_last_alert"
_SELFTEST_ALERT_COOLDOWN_SEC = 43200  # 12h


def run_daily_selftest(
    conn: Optional[sqlite3.Connection] = None,
    cfg: Optional[Dict[str, Any]] = None,
    now_epoch: Optional[int] = None,
    read_only: bool = True,
    force: bool = False,
    conf_path: str = CONF_FILE,
    plist_path: str = LAUNCHAGENT_PLIST,
    sentinel_path: str = EMERGENCY_DISABLE_FILE,
    notifier_fn: Optional[Any] = None,
    cmd_runner: Optional[Any] = None,
) -> Dict[str, Any]:
    """Run ORBIT 2.1 8-point live working self-test.

    When read_only=False (scheduled 300s cycle), gates via 24h kv_cache cooldown,
    persists structured JSON to kv_cache (orbit_daily_selftest_last_run), and sends
    at most ONE osascript notification per 12h ONLY on FAIL.
    """
    import importlib
    import resource as _res
    import stat as _stat
    import sys as _sys

    c = cfg if cfg is not None else load_config(conf_path=conf_path)
    now = int(time.time()) if now_epoch is None else int(now_epoch)
    interval = max(3600, int(c.get("ORBIT_DAILY_SELFTEST_INTERVAL_SEC", 86400)))
    runner = cmd_runner if cmd_runner is not None else run_cmd

    if not read_only and not force:
        if int(c.get("ORBIT_DAILY_SELFTEST_ENABLED", 1)) == 0:
            return {"ok": True, "skipped": True, "reason": "disabled_in_config"}
        if conn is not None:
            prev = get_cached(conn, _KV_DAILY_SELFTEST_KEY, now=now)
            if isinstance(prev, dict):
                last_ep = int(prev.get("epoch") or 0)
                if last_ep > 0 and (now - last_ep) < interval:
                    return {
                        "ok": True,
                        "skipped": True,
                        "reason": "cooldown",
                        "next_due_sec": interval - (now - last_ep),
                        "last_run": prev,
                    }

    checks: List[Dict[str, Any]] = []

    # 1. db_integrity
    db_ok = False
    db_detail = "db_unavailable"
    if conn is not None:
        try:
            ic = conn.execute("PRAGMA integrity_check").fetchone()[0]
            fk = conn.execute("PRAGMA foreign_key_check").fetchall()
            sv_row = conn.execute("SELECT value FROM schema_meta WHERE key='schema_version'").fetchone()
            sv = int(sv_row[0]) if sv_row else 0
            db_ok = (ic == "ok" and len(fk) == 0 and sv == 4)
            db_detail = f"integrity={ic}, fk_violations={len(fk)}, schema_version={sv}"
        except Exception as exc:
            db_detail = f"error: {exc}"
    checks.append({"id": "db_integrity", "status": "PASS" if db_ok else "FAIL", "detail": db_detail})

    # 2. config_security
    cfg_ok = False
    cfg_detail = "missing"
    try:
        if os.path.isfile(conf_path):
            mode = _stat.S_IMODE(os.lstat(conf_path).st_mode)
            parsed = load_config(conf_path=conf_path)
            cfg_ok = (mode == 0o600 and isinstance(parsed, dict) and len(parsed) >= 20)
            cfg_detail = f"mode={oct(mode)}, keys={len(parsed)}"
        else:
            cfg_detail = f"missing:{conf_path}"
    except OSError as exc:
        cfg_detail = f"error:{exc}"
    checks.append({"id": "config_security", "status": "PASS" if cfg_ok else "FAIL", "detail": cfg_detail})

    # 3. launchagent_health
    la_status = "FAIL"
    la_detail = "plist_missing"
    if os.path.isfile(plist_path):
        rc_lint, _, err_lint = runner(["/usr/bin/plutil", "-lint", plist_path], timeout=3.0)
        uid_num = os.getuid()
        rc_pr, out_pr, _ = runner(["/bin/launchctl", "print", f"gui/{uid_num}/{LAUNCHAGENT_LABEL}"], timeout=3.0)
        rc_dis, out_dis, _ = runner(["/bin/launchctl", "print-disabled", f"gui/{uid_num}"], timeout=3.0)
        disabled = False
        if rc_dis == 0 and out_dis:
            for ln in out_dis.splitlines():
                if LAUNCHAGENT_LABEL in ln and ("=> true" in ln.lower() or "=> disabled" in ln.lower()):
                    disabled = True
        loaded = rc_pr == 0 and bool(out_pr)
        last_exit: Optional[int] = None
        if loaded:
            m_ex = re.search(r"last exit code\s*=\s*(-?\d+)", out_pr)
            if m_ex:
                last_exit = int(m_ex.group(1))
        if rc_lint == 0 and loaded and not disabled and (last_exit in (0, None)):
            la_status = "PASS"
        la_detail = f"lint_rc={rc_lint}, loaded={loaded}, disabled={disabled}, last_exit={last_exit}"
    checks.append({"id": "launchagent_health", "status": la_status, "detail": la_detail})

    # 4. telemetry_freshness (< 20 min = 1200s)
    tf_status = "FAIL"
    tf_detail = "db_unavailable"
    if conn is not None:
        try:
            t_row = conn.execute("SELECT MAX(epoch) FROM telemetry_samples").fetchone()
            n_row = conn.execute("SELECT MAX(epoch) FROM network_samples").fetchone()
            t_ep = int(t_row[0]) if (t_row and t_row[0] is not None) else 0
            n_ep = int(n_row[0]) if (n_row and n_row[0] is not None) else 0
            t_age = (now - t_ep) if t_ep > 0 else 999999
            n_age = (now - n_ep) if n_ep > 0 else 999999
            if t_age <= 1200 and n_age <= 1200:
                tf_status = "PASS"
            elif t_ep > 0 and n_ep > 0 and t_age <= 3600:
                tf_status = "WARN"
            tf_detail = f"telemetry_age={t_age}s, network_age={n_age}s"
        except Exception as exc:
            tf_detail = f"error:{exc}"
    checks.append({"id": "telemetry_freshness", "status": tf_status, "detail": tf_detail})

    # 5. daily_latency_freshness (within 26h = 93600s, or honest deferred/pending)
    dl_status = "WARN"
    dl_detail = "not_yet_run"
    if conn is not None:
        try:
            dl_kv = get_cached(conn, "orbit_daily_latency_last_run", now=now)
            b_row = conn.execute(
                "SELECT epoch, suite, network_down_mbps, network_up_mbps, network_rpm FROM benchmark_runs ORDER BY epoch DESC LIMIT 1"
            ).fetchone()
            best_ep = 0
            if isinstance(dl_kv, dict) and int(dl_kv.get("epoch") or 0) > best_ep:
                best_ep = int(dl_kv["epoch"])
            if b_row and int(b_row["epoch"] or 0) > best_ep:
                best_ep = int(b_row["epoch"])
            if best_ep > 0 and (now - best_ep) <= 93600:
                dl_status = "PASS"
                dl_detail = f"age={now - best_ep}s (within 26h)"
            elif best_ep > 0:
                dl_status = "WARN"
                dl_detail = f"stale_age={now - best_ep}s (>26h)"
            else:
                dl_status = "WARN"
                dl_detail = "no_baseline_recorded_yet"
        except Exception as exc:
            dl_status = "FAIL"
            dl_detail = f"error:{exc}"
    checks.append({"id": "daily_latency_freshness", "status": dl_status, "detail": dl_detail})

    # 6. self_budget_and_breaker
    budget_mb = float(c.get("ORBIT_SELF_RSS_BUDGET_MB", 128))
    try:
        rss_mb = round(float(_res.getrusage(_res.RUSAGE_SELF).ru_maxrss) / (1024.0 * 1024.0), 2)
    except Exception:
        rss_mb = 0.0
    open_breakers: List[str] = []
    if conn is not None:
        raw_cb = get_cached(conn, "orbit_m6_circuit_breaker", now=now)
        if isinstance(raw_cb, dict):
            for op_name, ent in raw_cb.items():
                if isinstance(ent, dict) and now < int(ent.get("open_until") or 0):
                    open_breakers.append(str(op_name))
    sb_ok = (rss_mb < budget_mb) and (len(open_breakers) == 0)
    checks.append({
        "id": "self_budget_and_breaker",
        "status": "PASS" if sb_ok else "FAIL",
        "detail": f"self_rss={rss_mb}MiB/{budget_mb}MiB, open_breakers={open_breakers or 'none'}",
    })

    # 7. protected_paths
    prot_check_paths = [
        os.path.join(HOME, ".colima"),
        os.path.join(HOME, ".local", "pgdata"),
        os.path.join(HOME, "Library", "Safari"),
        os.path.join(HOME, "Library", "Caches", "ms-playwright"),
    ]
    present = [os.path.basename(p) for p in prot_check_paths if os.path.exists(p)]
    emerg = is_emergency_disabled(c, sentinel_path=sentinel_path)
    checks.append({
        "id": "protected_paths",
        "status": "PASS",
        "detail": f"present={len(present)}/{len(prot_check_paths)} ({','.join(present)}), emergency_disable={'ON' if emerg else 'OFF'}",
    })

    # 8. runtime_sanity
    py_ver = f"{_sys.version_info.major}.{_sys.version_info.minor}.{_sys.version_info.micro}"
    import_errs: List[str] = []
    for mod_name in ("sys_optimizer.core", "sys_optimizer.governor", "sys_optimizer.network", "sys_optimizer.storage", "sys_optimizer.resources"):
        try:
            importlib.import_module(mod_name)
        except Exception as exc:
            import_errs.append(f"{mod_name}:{exc}")
    rt_ok = (len(import_errs) == 0) and (_sys.version_info >= (3, 9))
    checks.append({
        "id": "runtime_sanity",
        "status": "PASS" if rt_ok else "FAIL",
        "detail": f"python={py_ver}, imports={'ok' if not import_errs else ','.join(import_errs)}",
    })

    passed_count = sum(1 for ch in checks if ch["status"] == "PASS")
    failed_checks = [ch for ch in checks if ch["status"] == "FAIL"]
    warn_checks = [ch for ch in checks if ch["status"] == "WARN"]
    if failed_checks:
        overall = "FAIL"
    elif warn_checks:
        overall = "WARN"
    else:
        overall = "PASS"

    result: Dict[str, Any] = {
        "ok": overall != "FAIL",
        "skipped": False,
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
        "epoch": now,
        "overall_status": overall,
        "passed_count": passed_count,
        "total_count": len(checks),
        "checks": checks,
        "alert_sent": False,
    }

    if not read_only and conn is not None:
        try:
            set_cached(conn, _KV_DAILY_SELFTEST_KEY, 604800, result, now=now)
            # Send ONE native macOS notification ONLY on FAIL (12h cooldown)
            if overall == "FAIL" and int(c.get("ORBIT_DAILY_SELFTEST_ALERT_ON_FAIL", 1)) == 1 and int(c.get("QUIET_ALERTS", 0) or 0) == 0:
                last_al = get_cached(conn, _KV_DAILY_SELFTEST_ALERT_KEY, now=now)
                last_al_ep = int(last_al) if isinstance(last_al, (int, float)) else 0
                if last_al_ep == 0 or (now - last_al_ep) >= _SELFTEST_ALERT_COOLDOWN_SEC:
                    fail_ids = ", ".join(ch["id"] for ch in failed_checks[:3])
                    title = "ORBIT 2.1 Daily Self-Test FAIL"
                    body = f"{passed_count}/{len(checks)} passed — failed: {fail_ids}"
                    sent_ok = False
                    if notifier_fn is not None:
                        sent_ok = bool(notifier_fn(title, body))
                    else:
                        script = (
                            "on run argv\n"
                            "  display notification (item 2 of argv) with title (item 1 of argv)\n"
                            "end run\n"
                        )
                        try:
                            r_os = subprocess.run(
                                ["/usr/bin/osascript", "-", title, body],
                                input=script,
                                text=True,
                                stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL,
                                timeout=5.0,
                            )
                            sent_ok = r_os.returncode == 0
                        except Exception:
                            sent_ok = False
                    result["alert_sent"] = sent_ok
                    set_cached(conn, _KV_DAILY_SELFTEST_ALERT_KEY, 86400, now, now=now)
                    set_cached(conn, _KV_DAILY_SELFTEST_KEY, 604800, result, now=now)
            conn.commit()
        except Exception:
            pass

    return result
