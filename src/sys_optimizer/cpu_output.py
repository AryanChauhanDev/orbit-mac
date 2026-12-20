"""Copy-on-change CPU views for reporting, never for probes or actions."""

import math
from typing import Any, Dict


LOAD_AVERAGE_FIELDS = ("load_1m", "load_5m", "load_15m")

_CPU_DISPLAY_FIELDS = frozenset(("cpu_pct", "cpu_busy_pct", "busy_pct",
                                 "user_pct", "sys_pct", "idle_pct",
                                 "cpu_user_pct", "cpu_sys_pct", "cpu_idle_pct"))


def json_cpu_view(value: Any) -> Any:
    """Reuse input until a non-finite CPU value needs a local display null."""
    changed = None
    if isinstance(value, dict):
        for key, item in value.items():
            if key in _CPU_DISPLAY_FIELDS and type(item) is float and not math.isfinite(item):
                actual = None
            elif isinstance(item, (dict, list, tuple)):
                actual = json_cpu_view(item)
            else:
                continue
            if actual is not item:
                if changed is None:
                    changed = dict(value)
                changed[key] = actual
    elif isinstance(value, (list, tuple)):
        for i, item in enumerate(value):
            if isinstance(item, (dict, list, tuple)):
                actual = json_cpu_view(item)
                if actual is not item:
                    if changed is None:
                        changed = list(value)
                    changed[i] = actual
    return value if changed is None else changed


def snapshot_cpu_view(snapshot: Dict[str, Any]) -> Dict[str, Any]:
    view = snapshot
    for key in ("cpu_usage", "processes", "top_apps"):
        sample = snapshot.get(key)
        display = json_cpu_view(sample)
        if display is not sample:
            if view is snapshot:
                view = dict(snapshot)
            view[key] = display
    return view


def load_average_view(cpu: Dict[str, Any]) -> Dict[str, Any]:
    """Project load averages for display without erasing raw decision values."""
    # Older snapshots had no acquisition flag; retain their existing output.
    unproven = "load_avg_acquired" in cpu and cpu["load_avg_acquired"] is not True
    invalid_loads = {
        key: None for key in LOAD_AVERAGE_FIELDS
        if (value := cpu.get(key)) is not None
        and (unproven or type(value) is float and not math.isfinite(value))
    }
    return {**cpu, **invalid_loads} if invalid_loads else cpu


def performance_json_view(snapshot: Dict[str, Any]) -> Dict[str, Any]:
    """Expose unavailable CPU percentages and load averages without touching the source."""
    view = snapshot_cpu_view(snapshot)
    telemetry = view.get("telemetry")
    cpu = telemetry.get("cpu") if isinstance(telemetry, dict) else None
    if not isinstance(cpu, dict):
        return view

    display_cpu = load_average_view(cpu)
    if display_cpu is cpu:
        return view
    return {**view, "telemetry": {**telemetry, "cpu": display_cpu}}
