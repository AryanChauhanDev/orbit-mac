"""Report against source availability explicitly; exercise generated malformed probe containers."""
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
import test_battery_cycle_evidence as fixtures


class BatterySourceAvailability(unittest.TestCase):
    def test_explicit_unavailability_wins_over_leftover_counts_in_cli_json(self):
        for primary, fallback, expected in (
            ({"present": False, "cycle_count": 208}, {"available": True, "cycle_count": 0}, (0, "system_profiler")),
            ({"present": False, "cycle_count": 0}, {"available": False, "cycle_count": 42}, (None, None)),
            ({"present": True, "cycle_count": -1}, {"available": False, "cycle_count": 0}, (None, None)),
            ({"present": True, "cycle_count": 0}, {"available": False, "cycle_count": 42}, (0, "ioreg")),
        ):
            with self.subTest(primary=primary, fallback=fallback):
                with (mock.patch.object(power, "collect_ioreg_battery", return_value=primary),
                      mock.patch.object(power, "collect_sppower", return_value=fallback),
                      mock.patch.object(governor, "get_active_profile", return_value={}),
                      mock.patch.object(power, "sleep_wake_status", return_value={"kind": "unavailable"})):
                    detail = power.collect_power_detail(fixtures._TEL, include_assertions=False)
                self.assertIs(detail["ioreg"], primary)
                self.assertIs(detail["sppower"], fallback)
                snap = {"power": fixtures._TEL["power"], "battery_detail": detail}
                out, err = io.StringIO(), io.StringIO()
                with (mock.patch.object(cli, "load_config", return_value={}),
                      mock.patch.object(cli, "open_readonly_db", return_value=None),
                      mock.patch.object(cli, "build_snapshot", return_value=snap),
                      redirect_stdout(out), redirect_stderr(err)):
                    self.assertEqual(cli.main(["--battery", "--json"]), 0)
                self.assertEqual(err.getvalue(), "")
                payload = json.loads(out.getvalue())["battery_detail"]
                selected = payload["battery_health"]
                self.assertEqual((selected["cycle_count"], selected["cycle_count_source"]), expected)
                self.assertEqual(payload["cycle_count"], expected[0])

    def test_absent_markers_keep_legacy_counts_but_malformed_markers_do_not(self):
        legacy = power.battery_health_summary({"cycle_count": 0}, {"cycle_count": 9})
        self.assertEqual((legacy["cycle_count"], legacy["cycle_count_source"]), (0, "ioreg"))
        for malformed in (None, "true", 1):
            with self.subTest(malformed=malformed):
                current = power.battery_health_summary({"present": malformed, "cycle_count": 0},
                                                       {"available": malformed, "cycle_count": 91})
                self.assertIsNone(current["cycle_count"])
                self.assertIsNone(current["cycle_count_source"])

    def test_ioreg_shape_wrong_but_valid_plist_does_not_throw_or_supply_zeros(self):
        for decoded in (["not an object"], [{"BatteryData": [12]}],
                        [{"PowerTelemetryData": "not an object"}], [{"AdapterDetails": 30}]):
            with self.subTest(decoded=decoded):
                answer = (0, plistlib.dumps(decoded), b"")
                with mock.patch.object(power, "run_cmd", return_value=answer) as probe:
                    outcome = power.collect_ioreg_battery()
                probe.assert_called_once_with(fixtures._IOREG, timeout=3.0, text=False)
                self.assertEqual(outcome, {"present": False})

    def test_profiler_shape_wrong_but_valid_json_is_unavailable(self):
        for decoded in (None, ["not a report"], {"SPPowerDataType": None},
                        {"SPPowerDataType": ["not an object"]},
                        {"SPPowerDataType": [{"_name": "spbattery_information",
                                             "sppower_battery_health_info": [92]}]}):
            with self.subTest(decoded=decoded):
                answer = (0, json.dumps(decoded), "")
                with mock.patch.object(power, "run_cmd", return_value=answer) as probe:
                    outcome = power.collect_sppower(force_live=True)
                probe.assert_called_once_with(fixtures._PROFILER, timeout=5.0)
                self.assertIs(outcome["available"], False)
                self.assertIsNone(outcome["cycle_count"])
                self.assertIsNone(outcome["calibrated_max_capacity_pct"])

    def test_unrelated_bad_profiler_entries_do_not_destroy_a_valid_battery_record(self):
        decoded = {"SPPowerDataType": ["unknown component", {"_name": "spbattery_information",
                    "sppower_battery_health_info": {"sppower_battery_cycle_count": 0}}]}
        with mock.patch.object(power, "run_cmd", return_value=(0, json.dumps(decoded), "")):
            result = power.collect_sppower(force_live=True)
        self.assertIs(result["available"], True)
        self.assertEqual(result["cycle_count"], 0)


if __name__ == "__main__":
    unittest.main()
