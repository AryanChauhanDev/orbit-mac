"""UI honesty regressions: no placeholder/fake metrics, no dead buttons.

Covers the dashboard + orbit-ui audit: missing data must render as
unavailable (never invented NORMAL/0/OFF/balanced values), history
charts must show the LATEST samples, cleanup totals must cover all
recorded events, and stale DB network values must be labelled stale.
"""
import os
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(REPO_ROOT, "src"))
sys.path.insert(0, os.path.join(REPO_ROOT, "src", "orbit_ui"))
from sys_optimizer import core, dashboard  # noqa: E402
import server  # noqa: E402


def _read(rel):
    with open(os.path.join(REPO_ROOT, rel), encoding="utf-8") as fh:
        return fh.read()


class AgentIdentityTests(unittest.TestCase):
    def test_preview_ignores_unrelated_or_missing_service_path(self):
        for program in ("", "program = /other/.local/bin/sys-auto-optimize", "program = relative"):
            output = program + "\nruns = 42\nlast exit code = 0\nrun interval = 300 seconds"
            with self.subTest(program=program), patch.object(server, "_run_cmd", return_value=(0, output, "")):
                result = server.get_launchagent_info()
                self.assertFalse(result["loaded"])
                self.assertEqual(result["state"], "unverified_installation")
                for key in ("runs", "last_exit_code", "interval_sec"):
                    self.assertIsNone(result[key])

    def test_matching_service_keeps_measured_fields(self):
        output = ("program = /test home/.local/bin/sys-auto-optimize\n"
                  "runs = 42\nlast exit code = 0\nrun interval = 300 seconds")
        with patch.object(server, "HOME", "/test home"), patch.object(server, "_run_cmd", return_value=(0, output, "")):
            result = server.get_launchagent_info()
        self.assertTrue(result["loaded"])
        self.assertEqual((result["runs"], result["last_exit_code"], result["interval_sec"]), (42, 0, 300))


class TestServerHonesty(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.mkdtemp(prefix="orbit_ui_honesty_")
        self.db = os.path.join(self.td, "history.db")
        c = core.open_writer_db(self.db)
        # 600 telemetry rows: chart must keep the latest 500, not oldest.
        for i in range(600):
            c.execute(
                "INSERT INTO telemetry_samples(epoch, ts_iso, free_pct, vm_pressure)"
                " VALUES(?, 't', ?, 1)", (1_800_000_000 + i * 60, i % 100))
        # 60 housekeeping deletions: totals must not stop at latest 50.
        for i in range(60):
            c.execute(
                "INSERT INTO cleanup_events(epoch, ts_iso, source, rule_id,"
                " action, target, bytes_reclaimed, status)"
                " VALUES(?, 't', 'test', 'orbit_housekeeping', 'delete',"
                " '/tmp/x', 100, 'ok')", (1_800_000_000 + i,))
        # A non-housekeeping row must not inflate reclaimed bytes.
        c.execute(
            "INSERT INTO cleanup_events(epoch, ts_iso, source, rule_id,"
            " action, target, bytes_reclaimed, status)"
            " VALUES(?, 't', 'test', 'snapshot', 'keep', '/tmp/y', 999999, 'ok')",
            (1_800_001_000,))
        c.execute(
            "INSERT INTO network_samples(epoch, iface, rx_bytes, tx_bytes,"
            " rx_errs, tx_errs, active_flows, dns_latency_ms,"
            " gateway_rtt_ms, vpn_active)"
            " VALUES(1800000000, 'en0', 1, 1, 0, 0, 1, 3.5, 4.2, 0)")
        core.close_writer_db(c)

    def tearDown(self):
        import shutil
        shutil.rmtree(self.td, ignore_errors=True)

    def test_history_returns_latest_500_chronological(self):
        hist = server.query_history_data(db_path=self.db, range_key="all")
        epochs = [r["epoch"] for r in hist["telemetry"]]
        self.assertEqual(len(epochs), 500)
        self.assertEqual(epochs, sorted(epochs))
        self.assertEqual(epochs[-1], 1_800_000_000 + 599 * 60)

    def test_cleanup_totals_cover_all_housekeeping_events(self):
        summ = server.query_db_summary(db_path=self.db)
        self.assertEqual(summ["cleanup_real_bytes_reclaimed"], 60 * 100)
        self.assertEqual(summ["cleanup_real_deletion_events"], 60)

    def test_only_applied_file_work_counts_not_estimates_or_staging(self):
        conn = sqlite3.connect(self.db)
        for rule, action, amount, status in (
                ("orbit_housekeeping", "unlink_allowlisted", 9999, "preview"),
                ("orbit_housekeeping", "trash", 9999, "applied"),
                ("heavy_cleanup", "dup_plan:exact:2files:9999bytes", 9999, "applied"),
                ("heavy_cleanup", "logs_2_items,pm_prune_1", 5, "applied"),
                ("orbit_micro_housekeeping", "unlink_allowlisted", 7, "partial"),
                ("orbit_deep_housekeeping", "unlink_allowlisted", 41, "skipped")):
            conn.execute("INSERT INTO cleanup_events(epoch,ts_iso,source,rule_id,action,target,bytes_reclaimed,status)"
                         " VALUES (1,'t','auto',?,?,'fixture',?,?)", (rule, action, amount, status))
        conn.commit()
        conn.close()
        out = server.query_db_summary(db_path=self.db)
        self.assertEqual(out["cleanup_real_bytes_reclaimed"], 60 * 100 + 12)
        self.assertEqual(out["cleanup_real_deletion_events"], 62)

    def test_circuit_breaker_unavailable_without_record(self):
        summ = server.query_db_summary(db_path=self.db)
        self.assertEqual(summ["circuit_breaker"], "unavailable")
        self.assertEqual(summ["latest_network_sample"]["epoch"], 1800000000)


class TestStaticHonesty(unittest.TestCase):
    def test_orbit_ui_no_invented_defaults(self):
        html = _read("src/orbit_ui/index.html")
        for bad in ('gov.state || "NORMAL"', '"Scheduled (24h)"',
                    '"LOCKED"', "Verified Backup Snapshots",
                    "SQLite V4", "ORBIT 2.0", "0 MB RAM",
                    "deferred under LOW_POWER"):
            self.assertNotIn(bad, html, bad)
        # Buttons are wired or disabled-with-visible-reason.
        self.assertIn("disabled_reason", html)
        self.assertIn("Copy failed", html)
        self.assertIn("may be stale", html)

    def test_dashboard_no_invented_defaults(self):
        src = _read("src/sys_optimizer/dashboard.py")
        for bad in ('s.version || "3.0.0"', '|| "balanced"',
                    '"smooth_daily"', "confidence: 0.85",
                    "free_pct ?? 35", "total_gib || 16",
                    'pgCl.version || "19"', "dir_safe ?? true",
                    "smoothness_first=${gm3.smoothness_first ?? true}"):
            self.assertNotIn(bad, src, bad)
        # Grid classes actually used by panels must be defined.
        self.assertIn(".col-5 { grid-column: span 5; }", src)
        self.assertIn(".col-7 { grid-column: span 7; }", src)
        self.assertIn("Stale — live update failed", src)
        self.assertIn("Unknown/custom scenario unavailable offline", src)

    def test_dashboard_empty_snapshot_renders_unavailable(self):
        html = dashboard.generate_dashboard_html(
            {"health_score": {"total": 85, "grade": "A", "categories": {}},
             "telemetry": {"memory": {}, "disk": {}, "cpu": {},
                           "power": {}, "sysload": {}}},
            history_data={"telemetry": [], "cleanup_events": []})
        self.assertIn("unavailable", html)
        self.assertNotIn("__VERSION__", html)
        self.assertNotIn("__EMBEDDED_JSON__", html)


if __name__ == "__main__":
    unittest.main()
