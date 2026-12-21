import importlib.machinery
import importlib.util
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(REPO_ROOT, "src"))
sys.path.insert(0, os.path.join(REPO_ROOT, "src", "orbit_ui"))
from sys_optimizer import core
import server


class TestOrbitUIAndGates(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.mkdtemp(prefix="orbit_ui_test_")
        self.em_file = os.path.join(self.td, "emergency-disable")
        self.db_path = os.path.join(self.td, "history.db")
        c = core.open_writer_db(self.db_path)
        c.execute(
            "INSERT INTO telemetry_samples(epoch, ts_iso, free_pct, vm_pressure) VALUES(1797146000, '2026-12-13T07:00:00Z', 50, 1)"
        )
        c.execute(
            "INSERT INTO network_samples(epoch, iface, rx_bytes, tx_bytes, rx_errs, tx_errs, active_flows, dns_latency_ms, gateway_rtt_ms, vpn_active) "
            "VALUES(1797146000, 'en0', 1000, 1000, 0, 0, 5, 3.5, 4.2, 0)"
        )
        core.close_writer_db(c)
        self.srv, self.token = server.create_server(
            host="127.0.0.1",
            port=0,
            db_path=self.db_path,
            emergency_file=self.em_file,
            index_html_path=os.path.join(REPO_ROOT, "src", "orbit_ui", "index.html"),
        )
        self.port = self.srv.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"
        self.th = threading.Thread(target=self.srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self.th.start()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        self.th.join(timeout=3.0)
        shutil.rmtree(self.td, ignore_errors=True)

    def test_missing_history_preserves_live_snapshot_without_inventing_counts(self):
        os.unlink(self.db_path)
        with urllib.request.urlopen(self.base + "/api/snapshot?force=1", timeout=25) as response:
            snap = json.load(response)
        self.assertEqual(snap["db"], {"availability": "unavailable"})
        self.assertIn("governor", snap)
        with self.assertRaises(urllib.error.HTTPError) as err:
            urllib.request.urlopen(self.base + "/api/history", timeout=10)
        self.assertEqual(err.exception.code, 503)
        self.assertFalse(os.path.exists(self.db_path))
        core.close_writer_db(core.open_writer_db(self.db_path))
        with urllib.request.urlopen(self.base + "/api/history", timeout=10) as response:
            self.assertEqual(json.load(response)["telemetry"], [])

    def test_01_readonly_sqlite_enforcement(self):
        conn = server.open_ro_db(self.db_path)
        try:
            with self.assertRaises(sqlite3.OperationalError):
                conn.execute("DELETE FROM kv_cache WHERE key = '__nonexistent__'")
        finally:
            conn.close()

    def test_02_get_endpoints_return_200_and_real_data(self):
        with urllib.request.urlopen(self.base + "/", timeout=5) as r:
            self.assertEqual(r.status, 200)
            html = r.read().decode("utf-8")
            self.assertIn("ORBIT", html)
            self.assertNotIn("ORBIT 2.0", html)
            self.assertIn(self.token, html)

        with urllib.request.urlopen(self.base + "/api/snapshot", timeout=20) as r:
            self.assertEqual(r.status, 200)
            snap = json.loads(r.read().decode("utf-8"))
            self.assertEqual(snap["db"]["schema_version"], "4")
            self.assertIn("governor", snap)
            self.assertIn("network", snap)
            self.assertIn("app_policies", snap)

        with urllib.request.urlopen(self.base + "/api/history?range=24h", timeout=10) as r:
            self.assertEqual(r.status, 200)
            hist = json.loads(r.read().decode("utf-8"))
            self.assertIn("telemetry", hist)
            self.assertIn("network", hist)
            self.assertIn("events", hist)

    def test_03_post_rejects_missing_or_wrong_csrf_token(self):
        req_no = urllib.request.Request(self.base + "/api/action/emergency-pause", method="POST")
        with self.assertRaises(urllib.error.HTTPError) as ctx1:
            urllib.request.urlopen(req_no, timeout=5)
        self.assertEqual(ctx1.exception.code, 403)

        req_bad = urllib.request.Request(
            self.base + "/api/action/emergency-pause",
            method="POST",
            headers={"X-Orbit-Token": "wrong-token"},
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx2:
            urllib.request.urlopen(req_bad, timeout=5)
        self.assertEqual(ctx2.exception.code, 403)

    def test_04_emergency_pause_toggle_in_isolated_temp_path(self):
        req = urllib.request.Request(
            self.base + "/api/action/emergency-pause",
            method="POST",
            headers={"X-Orbit-Token": self.token},
        )
        with urllib.request.urlopen(req, timeout=5) as r1:
            d1 = json.loads(r1.read().decode("utf-8"))
            self.assertTrue(d1["emergency_paused"])
            self.assertTrue(os.path.exists(self.em_file))
        with urllib.request.urlopen(req, timeout=5) as r2:
            d2 = json.loads(r2.read().decode("utf-8"))
            self.assertFalse(d2["emergency_paused"])
            self.assertFalse(os.path.exists(self.em_file))
        # Ensure production emergency-disable file was NOT created
        self.assertFalse(os.path.exists(server.EMERGENCY_FILE))

    def test_05_orbit_verify_gates_isolated_checks(self):
        gates_path = os.path.join(REPO_ROOT, "bin", "orbit-verify-gates")
        loader = importlib.machinery.SourceFileLoader("orbit_verify_gates", gates_path)
        spec = importlib.util.spec_from_loader(loader.name, loader)
        mod = importlib.util.module_from_spec(spec)
        loader.exec_module(mod)
        mod.DB_PATH = self.db_path
        tmp_base = os.path.join(self.td, "rb.json")
        self.assertEqual(mod.cmd_pre_reboot(baseline_path=tmp_base, db_path=self.db_path), 0)
        self.assertTrue(os.path.isfile(tmp_base))
        # Post-reboot must refuse PASS (return 1) since Mac did not reboot
        self.assertEqual(mod.cmd_post_reboot(baseline_path=tmp_base, db_path=self.db_path), 1)
        # Burn-in runs cleanly without crashing (0, 1, or 2 depending on fresh CI DB)
        rc_b = mod.cmd_burnin(db_path=self.db_path)
        self.assertIn(rc_b, (0, 1, 2))

    def test_06_swr_warm_cache_latency_and_gzip(self):
        import gzip as _gzip
        import time as _time

        # Warm the SWR cache once
        with urllib.request.urlopen(self.base + "/api/snapshot", timeout=15) as r0:
            self.assertEqual(r0.status, 200)
            _ = r0.read()

        # Second request must hit SWR cache in < 50 ms and support gzip
        req = urllib.request.Request(
            self.base + "/api/snapshot",
            headers={"Accept-Encoding": "gzip"},
        )
        t0 = _time.monotonic()
        with urllib.request.urlopen(req, timeout=5) as r1:
            dt_ms = (_time.monotonic() - t0) * 1000.0
            self.assertEqual(r1.status, 200)
            self.assertEqual(r1.headers.get("Content-Encoding"), "gzip")
            raw = _gzip.decompress(r1.read())
            data = json.loads(raw.decode("utf-8"))
        self.assertLess(dt_ms, 50.0, f"Expected warm SWR < 50ms, got {dt_ms:.2f}ms")
        self.assertEqual(data.get("cache_status"), "hit")
        self.assertIn("api_latency_ms", data)


if __name__ == "__main__":
    unittest.main()
