"""Acquisition-to-CLI load-average evidence using only generated sysctl replies."""
from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import sys
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from sys_optimizer import cli, telemetry
from test_runaway_cpu_evidence import fixture_snap


FIELDS = ("load_1m", "load_5m", "load_15m")
LOAD_ARGV = ["sysctl", "-n", "kern.boottime", "vm.swapusage", "hw.memsize", "hw.ncpu",
             "hw.perflevel0.physicalcpu", "hw.perflevel1.physicalcpu", "vm.loadavg",
             "kern.memorystatus_level", "kern.memorystatus_vm_pressure_level"]


def sample(load="{ 0.00 2.50 3.75 }", *, ncpu="8", truncated=False):
    fields = ["{ sec = 123, usec = 0 }", "total = 32M used = 0M", "1073741824",
              ncpu, "4", "4", load, "48", "1"]
    return "\n".join(fields[:-1] if truncated else fields) + "\n"


class LoadAverageEvidence(unittest.TestCase):
    def collect(self, answer):
        def command(argv, **kw):
            if argv == LOAD_ARGV:
                return answer
            if argv == ["memory_pressure", "-Q"] and answer[0]:
                return 1, "", "fixture unavailable"
            raise AssertionError(f"Unexpected probe in fixture: {argv}")

        pmset = {"sysload": {"thermal_healthy": True, "thermal": "Great"},
                 "power": {"battery_healthy": True, "battery_pct": 80, "low_power_mode": 0}}
        with (mock.patch.object(telemetry, "run_cmd", side_effect=command) as probes,
              mock.patch.object(telemetry, "_collect_vm_stat", return_value={"bytes": {}}),
              mock.patch.object(telemetry, "_collect_disk", return_value={"critical": False}),
              mock.patch.object(telemetry, "collect_disk_io", return_value={}),
              mock.patch.object(telemetry, "_collect_pmset_fast", return_value=pmset),
              mock.patch.object(telemetry, "get_host_cpu_ticks", return_value={}),
              mock.patch.object(telemetry, "get_per_core_cpu_ticks", return_value=[]),
              mock.patch.object(telemetry, "read_epoch", return_value=0)):
            tel = telemetry.collect_fast_telemetry({"HEAVY_INTERVAL": 600})

        expected = [LOAD_ARGV]
        if answer[0]:
            expected.append(["memory_pressure", "-Q"])
        self.assertEqual([call.args[0] for call in probes.call_args_list], expected)
        return tel

    def run_performance(self, tel, *, json_mode):
        snap = fixture_snap()
        snap["telemetry"] = tel
        args = ["--performance"] + (["--json"] if json_mode else [])
        stdout, stderr = io.StringIO(), io.StringIO()
        with (mock.patch.object(cli, "load_config", return_value={}),
              mock.patch.object(cli, "open_readonly_db", return_value=None),
              mock.patch.object(cli, "build_snapshot", return_value=snap) as build,
              redirect_stdout(stdout), redirect_stderr(stderr)):
            rc = cli.main(args)
        self.assertEqual((rc, stderr.getvalue()), (0, ""))
        self.assertIs(build.call_args.kwargs["read_only"], True)
        return stdout.getvalue()

    def assert_reporting(self, tel, *, shown, values):
        before = json.dumps(tel)
        text = self.run_performance(tel, json_mode=False)
        self.assertIn(f"Load Avg  : {shown} (", text.splitlines()[2])

        def reject(token):
            self.fail(f"nonstandard JSON constant: {token}")

        result = json.loads(self.run_performance(tel, json_mode=True), parse_constant=reject)
        self.assertEqual(tuple(result["telemetry"]["cpu"][key] for key in FIELDS), values)
        self.assertEqual(json.dumps(tel), before)

    def assert_unavailable(self, tel):
        self.assert_reporting(tel, shown="unavailable, unavailable, unavailable", values=(None,) * 3)

    def test_missing_row_does_not_expose_the_legacy_default_as_measured_zero(self):
        tel = self.collect((0, sample(""), ""))
        self.assertEqual(tuple(tel["cpu"][key] for key in FIELDS), (0.0, 0.0, 0.0))
        self.assertFalse(tel["governor_inputs"]["cpu"])
        self.assert_unavailable(tel)

    def test_denied_warned_or_misaligned_command_cannot_claim_measurement(self):
        for answer in ((1, sample(), "Permission denied"),
                       (0, sample(), "fixture partial read"),
                       (0, sample(truncated=True), "")):
            with self.subTest(rc=answer[0], stderr=answer[2]):
                tel = self.collect(answer)
                self.assertFalse(tel["governor_inputs"]["cpu"])
                self.assert_unavailable(tel)

    def test_incomplete_or_nonstandard_load_tuple_is_not_an_observation(self):
        for row in ("{ 0.00 1.00 }", "{ 0.00 -1.50 2.00 }", "{ 0.00 1.00 2.00",
                    "{ 0.٢٥ 1.50 2.00 }", "{ 0.00 1.00 2.00 } extra"):
            with self.subTest(row=row):
                self.assert_unavailable(self.collect((0, sample(row), "")))

    def test_measured_zero_is_preserved_with_or_without_valid_core_count(self):
        for ncpu, may_authorize in (("8", True), ("unknown", False)):
            with self.subTest(ncpu=ncpu):
                tel = self.collect((0, sample(ncpu=ncpu), ""))
                self.assertIs(tel["governor_inputs"]["cpu"], may_authorize)
                self.assert_reporting(tel, shown="0.00, 2.50, 3.75", values=(0.0, 2.5, 3.75))

    def test_nonfinite_field_cannot_mask_other_valid_values_from_the_triplet(self):
        tel = self.collect((0, sample("{ 0.00 " + "9" * 320 + " 3.75 }"), ""))
        self.assertEqual(tel["cpu"]["load_5m"], float("inf"))
        self.assert_reporting(tel, shown="0.00, unavailable, 3.75", values=(0.0, None, 3.75))


if __name__ == "__main__":
    unittest.main()
