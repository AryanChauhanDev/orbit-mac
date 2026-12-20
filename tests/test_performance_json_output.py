"""End-to-end read-only CLI output on synthetic snapshots; no system probes."""
import contextlib
import copy
import io
import json
from pathlib import Path
import sys
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from sys_optimizer import cli


def strict_parse(payload):
    def reject(token):
        raise ValueError(token)
    return json.loads(payload, parse_constant=reject)


class PerformanceJsonTest(unittest.TestCase):
    def run_cli(self, snap, args=("--performance", "--json")):
        stdout, stderr = io.StringIO(), io.StringIO()
        db = mock.Mock()
        with (mock.patch.object(cli, "load_config", return_value={}),
              mock.patch.object(cli, "open_readonly_db", return_value=db),
              mock.patch.object(cli, "build_snapshot", return_value=snap) as collect,
              contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr)):
            status = cli.main(list(args))
        self.assertEqual(collect.call_count, 1)
        self.assertIs(collect.call_args.kwargs["ro_conn"], db)
        self.assertIs(collect.call_args.kwargs["read_only"], True)
        db.close.assert_called_once_with()
        return status, stdout.getvalue(), stderr.getvalue()

    def test_nonfinite_display_samples_are_null_without_mutating_the_snapshot(self):
        for invalid in (float("nan"), float("inf"), float("-inf")):
            with self.subTest(invalid=invalid):
                samples = [{"cpu_pct": 147.5}, {"cpu_pct": invalid}, {"cpu_pct": 0.0}]
                cores = ({"core": 0, "busy_pct": 0.0}, {"core": 1, "busy_pct": invalid}, {"core": 2})
                snap = {"cpu_usage": {"busy_pct": invalid, "idle_pct": 0.0, "cores": cores},
                        "telemetry": {"cpu": {"load_1m": 0.0, "load_5m": invalid, "load_15m": 3.0}},
                        "processes": {"top_apps": samples}, "top_apps": samples}
                before = json.dumps(snap)
                rc, out, err = self.run_cli(snap)
                self.assertEqual((rc, err), (0, ""))
                result = strict_parse(out)
                self.assertIsNone(result["cpu_usage"]["busy_pct"])
                self.assertEqual(result["cpu_usage"]["cores"],
                                 [{"core": 0, "busy_pct": 0.0}, {"core": 1, "busy_pct": None}, {"core": 2}])
                self.assertEqual(result["cpu_usage"]["idle_pct"], 0.0)
                self.assertEqual(result["telemetry"]["cpu"], {"load_1m": 0.0, "load_5m": None, "load_15m": 3.0})
                expected = [{"cpu_pct": 147.5}, {"cpu_pct": None}, {"cpu_pct": 0.0}]
                self.assertEqual(result["processes"]["top_apps"], expected)
                self.assertEqual(result["top_apps"], expected)
                self.assertEqual(json.dumps(snap), before)
                self.assertIs(snap["cpu_usage"]["cores"], cores)
                self.assertIs(snap["processes"]["top_apps"], snap["top_apps"])

    def test_all_three_load_averages_are_display_fields_but_raw_counters_are_not(self):
        loads = {k: float("inf") for k in ("load_1m", "load_5m", "load_15m")}
        rc, out, err = self.run_cli({"telemetry": {"cpu": loads}})
        self.assertEqual((rc, err), (0, ""))
        self.assertEqual(strict_parse(out), {"telemetry": {"cpu": dict.fromkeys(loads)}})
        for raw in ({"host_ticks": {"user": float("inf")}}, {"per_core_ticks": [{"idle": float("nan")}]},
                    {"unrelated": {"load_1m": float("-inf")}}):
            with self.subTest(raw=raw):
                rc, out, err = self.run_cli({"telemetry": {"cpu": {**loads, **raw}}})
                self.assertEqual((rc, out), (2, ""))
                self.assertTrue(err)

    def test_unrelated_bad_payload_is_an_error_without_stdout_or_payload_disclosure(self):
        marker = "fixture-private-value"
        for bad in ({"cpu_pct": float("nan")}, {"load_1m": float("inf")}, object()):
            with self.subTest(type=type(bad)):
                rc, out, err = self.run_cli({"cpu_usage": {"busy_pct": float("nan")},
                                             "late_unrelated_field": {marker: bad}})
                self.assertEqual((rc, out), (2, ""))
                self.assertIn("JSON", err)
                self.assertNotIn(marker, err)
                self.assertNotIn("object at", err)

    def test_finite_snapshot_output_remains_byte_for_byte_unchanged(self):
        snap = {"cpu_usage": {"idle_pct": 0, "busy_pct": 42.25}, "telemetry": {"cpu": {}},
                "extra": [{"note": "A & B"}, None], "top_apps": [{"cpu_pct": 152.0}]}
        before = copy.deepcopy(snap)
        for args in (("--performance", "--json"), ("--json", "--performance"), ("--status", "--json")):
            with self.subTest(args=args):
                rc, out, err = self.run_cli(snap, args)
                self.assertEqual((rc, out, err), (0, json.dumps(before, indent=2) + "\n", ""))
                self.assertEqual(snap, before)


if __name__ == "__main__":
    unittest.main()
