"""Synthetic AppleSmartBattery values through the read-only live reporting entry point."""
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


class BatteryNumericEvidence(unittest.TestCase):
    def report(self, **patch):
        hardware = {"CycleCount": 0, "ExternalConnected": True, "Voltage": 12000,
                    "Amperage": -500, "DesignCapacity": 5000, "NominalChargeCapacity": 4500,
                    "AppleRawMaxCapacity": 4000, **patch}

        def run(argv, **options):
            if argv == fixtures._IOREG:
                return (0, plistlib.dumps([hardware]), b"")
            if argv == fixtures._PROFILER:
                return (0, '{"SPPowerDataType": []}', "")
            self.fail(f"unexpected probe {argv!r}")

        with (mock.patch.object(power, "run_cmd", side_effect=run) as probes,
              mock.patch.object(governor, "get_active_profile", return_value={}),
              mock.patch.object(power, "sleep_wake_status", return_value={"kind": "unavailable"})):
            detail = power.collect_power_detail(fixtures._TEL, include_assertions=False)
        self.assertEqual([c.args[0] for c in probes.call_args_list], [fixtures._IOREG, fixtures._PROFILER])
        out, err = io.StringIO(), io.StringIO()
        snap = {"power": fixtures._TEL["power"], "battery_detail": detail}
        with (mock.patch.object(cli, "load_config", return_value={}),
              mock.patch.object(cli, "open_readonly_db", return_value=None),
              mock.patch.object(cli, "build_snapshot", return_value=snap) as build,
              redirect_stdout(out), redirect_stderr(err)):
            self.assertEqual(cli.main(["--battery", "--json"]), 0)
        self.assertEqual(err.getvalue(), "")
        self.assertIs(build.call_args.kwargs["read_only"], True)

        def invalid_constant(value):
            self.fail(f"nonstandard JSON constant: {value}")

        result = json.loads(out.getvalue(), parse_constant=invalid_constant)["battery_detail"]
        self.assertEqual(result["cycle_count"], 0)
        self.assertTrue(result["ioreg"]["present"])
        return result

    def test_malformed_voltage_does_not_crash_or_report_zero_watts(self):
        for bad in ("not a reading", {}, False, "nan"):
            with self.subTest(bad=bad):
                detail = self.report(Voltage=bad)
                self.assertIsNone(detail["power_watts"])
                self.assertIsNone(detail["ioreg"]["voltage_mv"])
                self.assertEqual(detail["ioreg"]["amperage_ma"], -500)
                self.assertEqual(detail["effective_health_pct"], 80.0)

    def test_zero_or_invalid_design_capacity_is_not_a_ratio(self):
        valid = self.report()
        for bad in ("0", 0, -10, "nan", "not numeric", True):
            with self.subTest(bad=bad):
                result = self.report(DesignCapacity=bad)
                self.assertIsNone(result["ioreg"]["design_capacity_mah"])
                self.assertIsNone(result["ioreg"]["raw_health_pct"])
                self.assertIsNone(result["ioreg"]["nominal_health_pct"])
                self.assertIsNone(result["effective_health_pct"])
                self.assertEqual(result["power_watts"], -6.0)
                for field in ("adaptive_profile", "charging_recommendation"):
                    self.assertEqual(result[field], valid[field])

    def test_zero_current_and_direct_zero_are_both_observed_values(self):
        idle = self.report(Amperage=0)
        self.assertEqual(idle["ioreg"]["amperage_ma"], 0)
        self.assertEqual(idle["power_watts"], 0.0)
        direct = self.report(Voltage="bad fallback", PowerTelemetryData={"BatteryPower": 0})
        self.assertEqual(direct["ioreg"]["battery_power_mw"], 0)
        self.assertEqual(direct["power_watts"], 0.0)
        self.assertIsNone(direct["ioreg"]["voltage_mv"])

    def test_malformed_direct_power_does_not_become_an_estimated_zero(self):
        for bad in (False, "unavailable", "Infinity", {"other": 3}):
            with self.subTest(bad=bad):
                detail = self.report(Amperage=0, PowerTelemetryData={"BatteryPower": bad})
                self.assertEqual(detail["ioreg"]["amperage_ma"], 0)
                self.assertIsNone(detail["ioreg"]["battery_power_mw"])
                self.assertIsNone(detail["power_watts"])

    def test_finite_numeric_text_and_signed_discharge_remain_supported(self):
        result = self.report(Voltage="12000", Amperage="-500", DesignCapacity="5000")
        self.assertEqual(result["power_watts"], -6.0)
        self.assertEqual(result["effective_health_pct"], 80.0)
        self.assertEqual(result["ioreg"]["nominal_health_pct"], 90.0)

    def test_nonzero_numeric_text_that_underflows_is_not_an_observed_zero(self):
        for tiny in ("1e-9999", "-2e-9999"):
            with self.subTest(tiny=tiny):
                voltage = self.report(Voltage=tiny)
                self.assertIsNone(voltage["ioreg"]["voltage_mv"])
                self.assertEqual(voltage["ioreg"]["amperage_ma"], -500)
                self.assertIsNone(voltage["power_watts"])
                current = self.report(Amperage=tiny)
                self.assertIsNone(current["ioreg"]["amperage_ma"])
                self.assertIsNone(current["power_watts"])

    def test_negative_voltage_cannot_reverse_discharge_and_literal_zero_is_valid(self):
        for voltage in (-12000, "-12000"):
            with self.subTest(voltage=voltage):
                detail = self.report(Voltage=voltage)
                self.assertIsNone(detail["ioreg"]["voltage_mv"])
                self.assertEqual(detail["ioreg"]["amperage_ma"], -500)
                self.assertIsNone(detail["power_watts"])
        signed = self.report(Voltage=12000, Amperage=-500)
        self.assertEqual(signed["power_watts"], -6.0)
        literal_zero = self.report(Voltage="0.000e-9999")
        self.assertEqual(literal_zero["ioreg"]["voltage_mv"], 0.0)
        self.assertEqual(literal_zero["power_watts"], 0.0)
        idle = self.report(Amperage="-0.000e-9999")
        self.assertEqual(idle["ioreg"]["amperage_ma"], 0.0)
        self.assertEqual(idle["power_watts"], 0.0)

    def test_bad_capacity_numerators_and_finite_operands_that_overflow_stay_unavailable(self):
        bad = self.report(NominalChargeCapacity="bad", AppleRawMaxCapacity="nan")
        self.assertIsNone(bad["ioreg"]["nominal_health_pct"])
        self.assertIsNone(bad["effective_health_pct"])
        overflow = self.report(Voltage=1e300, Amperage=1e300, DesignCapacity=1e-100,
                               NominalChargeCapacity=1e300, AppleRawMaxCapacity=1e300)
        self.assertIsNone(overflow["power_watts"])
        self.assertIsNone(overflow["ioreg"]["raw_health_pct"])
        self.assertIsNone(overflow["ioreg"]["nominal_health_pct"])


if __name__ == "__main__":
    unittest.main()
