"""Battery cycle counts in the read-only CLI, using generated Darwin probe replies."""
from contextlib import redirect_stderr, redirect_stdout
import io
import json
import plistlib
from pathlib import Path
import sys
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from sys_optimizer import cli, governor, power


_MISSING = object()
_IOREG = ["ioreg", "-r", "-a", "-n", "AppleSmartBattery"]
_PROFILER = ["system_profiler", "SPPowerDataType", "-json"]
_ASSERTIONS = ["pmset", "-g", "assertions"]
_TEL = {
    "power": {"source": "AC Power", "on_battery": False, "battery_pct": 86,
              "battery_state": "not charging", "low_power_mode": 0},
    "sysload": {"thermal_healthy": True},
    "memory": {"vm_pressure_level": 1},
    "disk": {"critical": False},
}


class BatteryCycleEvidence(unittest.TestCase):
    def read_battery(self, primary=_MISSING, fallback=_MISSING, *, cached=False):
        smart_battery = {"Voltage": 12000, "Amperage": 0, "ExternalConnected": True}
        if primary is not _MISSING:
            smart_battery["CycleCount"] = primary
        health = {"sppower_battery_health": "Normal",
                  "sppower_battery_health_maximum_capacity": "90%"}
        if fallback is not _MISSING:
            health["sppower_battery_cycle_count"] = fallback

        def probe(argv, **kw):
            if argv == _IOREG:
                self.assertIs(kw["text"], False)
                return 0, plistlib.dumps([smart_battery]), b""
            if argv == _PROFILER and not cached:
                payload = {"SPPowerDataType": [{"_name": "spbattery_information",
                                                "sppower_battery_health_info": health}]}
                return 0, json.dumps(payload), ""
            if argv == _ASSERTIONS:
                return 0, "Assertion status system-wide:", ""
            self.fail(f"unexpected probe: {argv}")

        db = object() if cached else None
        cached_power = {"available": True, "updated_epoch": 1_800_000_000, "health_status": "Normal",
                        "calibrated_max_capacity_pct": 90, "cycle_count": fallback}
        with (mock.patch.object(power, "run_cmd", side_effect=probe) as commands,
              mock.patch.object(power, "get_cached", return_value=cached_power) as cache,
              mock.patch.object(governor, "get_active_profile", return_value={}),
              mock.patch.object(power, "sleep_wake_status", return_value={"kind": "unavailable"})):
            detail = power.collect_power_detail(_TEL, ro_conn=db, force_live=not cached)

        self.assertEqual([c.args[0] for c in commands.call_args_list],
                         [_IOREG, _ASSERTIONS] if cached else [_IOREG, _PROFILER, _ASSERTIONS])
        self.assertEqual(cache.call_count, int(cached))
        return detail

    def run_report(self, detail, *, json_mode):
        snapshot = {"power": _TEL["power"], "battery_detail": detail}
        args = ["--battery"] + (["--json"] if json_mode else [])
        stdout, stderr = io.StringIO(), io.StringIO()
        with (mock.patch.object(cli, "load_config", return_value={}),
              mock.patch.object(cli, "open_readonly_db", return_value=None),
              mock.patch.object(cli, "build_snapshot", return_value=snapshot) as build,
              redirect_stdout(stdout), redirect_stderr(stderr)):
            status = cli.main(args)
        self.assertEqual((status, stderr.getvalue()), (0, ""))
        self.assertIs(build.call_args.kwargs["read_only"], True)
        return stdout.getvalue()

    def assert_reports(self, detail, expected, source):
        expected_text = "unavailable" if expected is None else str(expected)
        with self.subTest(surface="json"):
            payload = json.loads(self.run_report(detail, json_mode=True))["battery_detail"]
            self.assertEqual(payload["cycle_count"], expected)
            if expected is not None:
                self.assertIs(type(payload["cycle_count"]), int)
            self.assertEqual(payload["battery_health"]["cycle_count"], expected)
            self.assertEqual(payload["battery_health"]["cycle_count_source"], source)
            self.assertEqual(payload["battery_health"]["source"], "system_profiler_calibrated")
            self.assertEqual(payload["effective_health_pct"], 90)
            self.assertEqual(payload["power_watts"], 0.0)
        with self.subTest(surface="text"):
            cycles_line = next(row for row in self.run_report(detail, json_mode=False).splitlines()
                               if row.startswith("Health"))
            self.assertTrue(cycles_line.endswith(f" | Cycles: {expected_text}"), cycles_line)

    def test_current_measured_zero_must_not_use_an_old_positive_cached_count(self):
        detail = self.read_battery(0, 209, cached=True)
        self.assertEqual(detail["ioreg"]["cycle_count"], 0)
        self.assertEqual(detail["sppower"]["cycle_count"], 209)
        self.assert_reports(detail, 0, "ioreg")

    def test_measured_zero_without_fallback_remains_available(self):
        self.assert_reports(self.read_battery(0), 0, "ioreg")

    def test_positive_hardware_sample_has_precedence_over_profiler(self):
        self.assert_reports(self.read_battery(125, 21), 125, "ioreg")

    def test_valid_profiler_fallback_including_zero_is_not_dropped(self):
        for primary in (_MISSING, True, -3, "7"):
            with self.subTest(primary=type(primary).__name__):
                self.assert_reports(self.read_battery(primary, 0), 0, "system_profiler")

    def test_absent_and_invalid_counts_never_render_as_observed_numbers(self):
        for primary, fallback in ((_MISSING, _MISSING), (False, True), (-1, -9), ("0", "7"), (0.0, 1.5)):
            with self.subTest(primary=type(primary).__name__, fallback=type(fallback).__name__):
                self.assert_reports(self.read_battery(primary, fallback), None, None)


if __name__ == "__main__":
    unittest.main()
