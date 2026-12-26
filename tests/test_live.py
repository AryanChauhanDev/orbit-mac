import json
import os
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from orbit_ui import server
from sys_optimizer import live


class LiveTests(unittest.TestCase):
    def test_rates_do_not_bridge_reboot_sleep_or_counter_reset(self):
        for seconds in (0, -1, 4, 900):
            self.assertIsNone(live.rate(16, 10, seconds))
        self.assertIsNone(live.rate(1, 2, 1))
        self.assertIsNone(live.rate(1, None, 1))
        self.assertEqual(live.rate(16, 10, 2), 3)

    def trial(self):
        policy = live.ProbePolicy()
        for t in range(60):
            policy.observe(t, 1.2, 0.5)
        self.assertEqual(policy.interval, 5)
        self.assertEqual(policy.history[-1]["result"], "trial")
        return policy

    def test_requires_both_lower_total_and_lower_probe_cost(self):
        for cpu, helper in ((1.5, 0.1), (0.9, 0.5)):
            policy = self.trial()
            for t in range(60, 120):
                policy.observe(t, cpu, helper)
            self.assertEqual(policy.interval, 1)
            self.assertEqual(policy.history[-1]["result"], "rolled back")
            for t in range(120, 420):
                policy.observe(t, 2, 1)
            self.assertEqual(len(policy.history), 2)

    def test_pause_and_wake_cancel_trial(self):
        policy = self.trial()
        policy.observe(60, 1, 1, blocked=True)
        self.assertEqual(policy.interval, 1)
        self.assertFalse(policy.window)
        self.assertIsNone(policy.before)

    def test_verified_reduction(self):
        policy = self.trial()
        for t in range(60, 120):
            policy.observe(t, 0.8, 0.1)
        self.assertEqual(policy.interval, 5)
        self.assertEqual(policy.history[-1]["result"], "kept")
        self.assertAlmostEqual(policy.history[-1]["cpu_after"], 0.8)

    def test_unavailable_and_stale(self):
        with tempfile.TemporaryDirectory() as home, patch.object(server, "HOME", home):
            self.assertFalse(server.read_live_sample()["available"])
            root = Path(home)/".orbit-live"
            root.mkdir()
            with socket.socket(socket.AF_UNIX) as listener:
                listener.bind(str(root/"metrics.sock"))
                listener.listen(1)
                def reply():
                    conn, _ = listener.accept()
                    with conn:
                        conn.sendall(json.dumps({"at":1,"available":True}).encode())
                thread = threading.Thread(target=reply, daemon=True)
                thread.start()
                self.assertFalse(server.read_live_sample()["available"])
                thread.join(1)
                self.assertFalse(thread.is_alive())

    def test_private_history_survives_relaunch_and_rejects_corruption(self):
        with tempfile.TemporaryDirectory() as home:
            path = Path(home)/"schedule.json"
            live.save_history(path, [{"at": n, "result": "rolled back"} for n in range(30)])
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(len(live.load_history(path)), 24)
            path.write_text("{")
            self.assertEqual(live.load_history(path), [])

    def test_long_home_uses_private_alias_and_preserves_socket_on_ui_close(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / ("長" * 40)
            root = home / ".orbit-live"
            root.mkdir(parents=True, mode=0o700)
            endpoint = root / "metrics.sock"
            self.assertGreater(len(os.fsencode(endpoint)), 103)
            with socket.socket(socket.AF_UNIX) as listener, patch.object(server, "HOME", str(home)):
                live.bind_monitor(listener, endpoint)
                self.assertTrue(endpoint.is_socket())
                listener.listen(1)
                listener.settimeout(2)
                httpd, _ = server.create_server(port=0)
                with httpd:
                    alias = Path(httpd.live_endpoint)
                    self.assertLess(len(os.fsencode(alias)), 104)
                    self.assertEqual(alias.parent.parent.stat().st_mode & 0o777, 0o700)
                    self.assertTrue(alias.samefile(endpoint))
                    def reply():
                        conn, _ = listener.accept()
                        with conn:
                            conn.sendall(json.dumps(dict(at=time.time(), available=True)).encode())
                    thread = threading.Thread(target=reply, daemon=True)
                    thread.start()
                    self.assertTrue(server.read_live_sample(str(alias))["available"])
                    thread.join(2)
                    self.assertFalse(thread.is_alive())
                self.assertFalse(alias.parent.parent.exists())
                self.assertTrue(endpoint.is_socket())

    def test_sensor_values_do_not_fill_missing_drivers_with_zero(self):
        from sys_optimizer import live_devices
        with patch.object(live_devices, "registry") as registry:
            registry.return_value.rows.side_effect = [
                [{"gpu":101}], [{"battery":88,"external":False,"mw":5400}],
                [{"read":123,"write":88},{"read":None,"write":10}]]
            observed = live_devices.sample()
        self.assertNotIn("gpu", observed)
        self.assertNotIn("read", observed)
        self.assertEqual(observed["write"], 98)
        self.assertEqual(observed["system_w"], 5.4)

    def test_darwin_binding_failure_is_unavailable(self):
        with patch.object(live.live_devices, "sample", side_effect=OSError), \
             patch.object(live.mach, "get_nsprocessinfo_state", return_value=None):
            self.assertEqual(set(live.expensive()), {"at", "cost"})

    def test_live_samples_do_not_import_database_or_cli_core(self):
        import subprocess
        import sys
        code = ("import sys; from sys_optimizer import live; "
                "print('sqlite3' in sys.modules, 'sys_optimizer.core' in sys.modules)")
        env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[1]/"src"))
        self.assertEqual(subprocess.check_output([sys.executable, "-B", "-c", code],
                                                text=True, env=env).strip(), "False False")

    def test_zero_gpu_reading_is_valid_and_snapshot_is_separate(self):
        from sys_optimizer import dashboard, live_devices
        with patch.object(live_devices, "registry") as registry:
            registry.return_value.rows.side_effect = [[{"gpu": 0}], [], []]
            self.assertEqual(live_devices.sample()["gpu"], 0)
        snapshot = dashboard.build_health_summary({})["gpu_utilisation"]
        self.assertEqual(snapshot["kind"], "unavailable")
        self.assertIn("snapshot", snapshot["reason"])
        page = (Path(server.__file__).parent / "index.html").read_text(encoding="utf-8")
        self.assertNotIn("no public macOS API without entitlements", page)
        self.assertIn('fmt(s.gpu,"%")', page)
