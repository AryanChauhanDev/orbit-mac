"""Adaptive intelligence + UI data builder tests (synthetic data only)."""
import json
import os
import sys
import tempfile
import unittest
from unittest.mock import patch

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(REPO_ROOT, "src"))
sys.path.insert(0, os.path.join(REPO_ROOT, "src", "orbit_ui"))
from sys_optimizer import dashboard, network, intelligence as intel  # noqa: E402
import server as orbit_server  # noqa: E402

H = 3600


class PercentileBaselineTest(unittest.TestCase):
    def test_percentile_interpolation_and_empty(self):
        self.assertIsNone(intel.percentile([], 50))
        self.assertEqual(intel.percentile([5], 90), 5)
        self.assertAlmostEqual(intel.percentile([0, 10], 50), 5.0)
        self.assertAlmostEqual(intel.percentile(list(range(101)), 90), 90.0)
        self.assertEqual(intel.percentile([1, 2, 3], 500), 3)  # clamped q

    def test_baseline_stats_and_confidence(self):
        samples = [(i * H, 10 + i) for i in range(60)]  # 60 samples, 59h
        b = intel.learned_baseline(samples)
        self.assertEqual(b["kind"], "observed")
        self.assertEqual(b["count"], 60)
        self.assertEqual(b["confidence"], "high")
        self.assertAlmostEqual(b["median"], 39.5)
        self.assertEqual(b["min"], 10)
        self.assertEqual(b["max"], 69)

    def test_baseline_window_is_rolling(self):
        samples = [(i * H, 100) for i in range(10)] + \
                  [(100 * H + i * H, 10) for i in range(5)]
        b = intel.learned_baseline(samples, window_sec=6 * H,
                                   now=104 * H)
        self.assertEqual(b["count"], 5)
        self.assertEqual(b["median"], 10)

    def test_baseline_unavailable_and_junk_dropped(self):
        b = intel.learned_baseline([(0, None), ("x", 1), None])
        self.assertEqual(b["kind"], "unavailable")
        self.assertIsNone(b["median"])
        self.assertEqual(intel.learned_baseline(None)["count"], 0)

    def test_deviation_statuses(self):
        base = intel.learned_baseline([(i * H, 50 + (i % 3))
                                       for i in range(30)])
        self.assertEqual(intel.baseline_deviation(51, base)["status"],
                         "normal")
        self.assertEqual(intel.baseline_deviation(90, base)["status"],
                         "high")
        self.assertEqual(intel.baseline_deviation(None, base)["status"],
                         "unavailable")
        self.assertEqual(
            intel.baseline_deviation(10, {"kind": "unavailable"})["kind"],
            "unavailable")


class AdaptiveThresholdTest(unittest.TestCase):
    def _base(self, p90):
        return {"kind": "observed", "p90": p90, "count": 30}

    def test_baseline_relative(self):
        t = intel.adaptive_threshold(self._base(40), factor=1.5)
        self.assertEqual(t["threshold"], 60.0)
        self.assertFalse(t["clamped"])
        self.assertEqual(t["kind"], "estimated")

    def test_hard_floor_and_ceiling_clamp(self):
        low = intel.adaptive_threshold(self._base(10), factor=1.5,
                                       floor=50, ceiling=98)
        self.assertEqual(low["threshold"], 50.0)
        self.assertTrue(low["clamped"])
        high = intel.adaptive_threshold(self._base(90), factor=1.5,
                                        floor=50, ceiling=98)
        self.assertEqual(high["threshold"], 98.0)
        self.assertTrue(high["clamped"])

    def test_no_baseline_uses_floor_or_unavailable(self):
        t = intel.adaptive_threshold({"kind": "unavailable"}, floor=50)
        self.assertEqual(t["threshold"], 50.0)
        self.assertEqual(t["basis"], "safety_floor_only")
        t2 = intel.adaptive_threshold(None)
        self.assertEqual(t2["kind"], "unavailable")
        self.assertIsNone(t2["threshold"])

    def test_floor_above_ceiling_rejected(self):
        with self.assertRaises(ValueError):
            intel.adaptive_threshold(self._base(1), floor=10, ceiling=5)


class WorkloadTest(unittest.TestCase):
    def test_no_signals_unknown_unavailable(self):
        r = intel.classify_workload(None)
        self.assertEqual(r["workload"], "unknown")
        self.assertEqual(r["kind"], "unavailable")

    def test_dev_workload(self):
        r = intel.classify_workload({
            "processes": [
                {"name": "Xcode", "category": "ide", "cpu_pct": 60,
                 "phys_footprint_mb": 2000},
                {"name": "Docker", "category": "vm_container",
                 "cpu_pct": 30, "phys_footprint_mb": 1500}],
            "cpu_busy_pct": 45, "load_1m": 4, "ncpu": 8})
        self.assertEqual(r["workload"], "dev")
        self.assertTrue(r["evidence"])

    def test_media_workload(self):
        r = intel.classify_workload({
            "top_apps": [{"name": "ffmpeg", "category": "media",
                          "cpu_pct": 80, "phys_footprint_mb": 900}],
            "cpu_busy_pct": 40})
        self.assertEqual(r["workload"], "media")

    def test_idle_workload(self):
        r = intel.classify_workload({"idle_seconds": 900,
                                     "cpu_busy_pct": 3})
        self.assertEqual(r["workload"], "idle")

    def test_heavy_workload(self):
        r = intel.classify_workload({"cpu_busy_pct": 92, "load_1m": 14,
                                     "ncpu": 8, "vm_pressure": 4})
        self.assertEqual(r["workload"], "heavy")

    def test_mixed_dev_media(self):
        r = intel.classify_workload({
            "processes": [
                {"name": "Xcode", "category": "ide", "cpu_pct": 50,
                 "phys_footprint_mb": 2000},
                {"name": "ffmpeg", "category": "media", "cpu_pct": 50,
                 "phys_footprint_mb": 900}],
            "cpu_busy_pct": 50})
        self.assertEqual(r["workload"], "mixed")


class PredictionTest(unittest.TestCase):
    def test_predict_trend_slope_eta_confidence(self):
        samples = [(i * H, 100 + i * 10) for i in range(24)]
        p = intel.predict_trend(samples, unit="MB", horizon_hours=10,
                                target=400)
        self.assertEqual(p["kind"], "estimated")
        self.assertAlmostEqual(p["slope_per_hour"], 10.0, places=3)
        self.assertEqual(p["current"], 330)
        self.assertEqual(p["current_kind"], "observed")
        self.assertAlmostEqual(p["eta_hours_to_target"], 7.0, places=2)
        self.assertIn(p["confidence"], ("medium", "high"))

    def test_predict_unavailable_cases(self):
        self.assertEqual(intel.predict_trend([(0, 1), (H, 2)])["kind"],
                         "unavailable")
        short = [(i * 60, i) for i in range(5)]  # 4-minute span
        p = intel.predict_trend(short)
        self.assertEqual(p["kind"], "unavailable")
        self.assertIn("10 minutes", p["reason"])

    def test_predict_ram_pressure_risk(self):
        samples = [(i * H, 8000 + i * 300) for i in range(12)]
        p = intel.predict_ram(samples, capacity_mb=16384)
        self.assertEqual(p["metric"], "ram_used")
        self.assertIsNotNone(p["eta_hours_to_target"])
        self.assertTrue(p["pressure_risk"])

    def test_predict_storage_days_until_full(self):
        samples = [(i * 24 * H, 200 + i * 2) for i in range(10)]
        p = intel.predict_storage(samples, free_gb_now=20)
        self.assertAlmostEqual(p["growth_gb_per_day"], 2.0, places=2)
        self.assertAlmostEqual(p["days_until_full"], 10.0, delta=0.5)

    def test_predict_battery_drain_and_ac_unavailable(self):
        samples = [(i * H, 100 - i * 10) for i in range(6)]
        p = intel.predict_battery(samples, on_battery=True)
        self.assertAlmostEqual(p["drain_pct_per_hour"], 10.0, places=2)
        self.assertAlmostEqual(p["eta_hours_to_20pct"], 3.0, places=2)
        ac = intel.predict_battery(samples, on_battery=False)
        self.assertEqual(ac["kind"], "unavailable")
        self.assertIn("AC power", ac["reason"])

    def test_adaptive_snapshot_bundle_and_unavailable(self):
        hist = {"ram_free_pct": [(i * H, 40) for i in range(30)],
                "battery_pct": [(i * H, 90 - i) for i in range(10)],
                "disk_used_gb": [(i * 24 * H, 200 + i) for i in range(8)]}
        out = intel.adaptive_snapshot(
            signals={"cpu_busy_pct": 20}, history=hist,
            current={"ram_free_pct": 38, "on_battery": True,
                     "disk_free_gb": 100})
        self.assertIn("ram_free_pct", out["baselines"])
        self.assertIn("battery", out["predictions"])
        self.assertIn("gpu_utilisation", out["unavailable"])
        self.assertIn("per_app_bandwidth", out["unavailable"])
        # safety ceiling respected even though baseline is flat 40
        self.assertLessEqual(out["thresholds"]["ram_free_pct"]
                             ["threshold"], 60.0)


def _snapshot():
    return {
        "version": "2.3.0",
        "health_score": {"total": 85, "grade": "A", "categories": {
            "resources": {"score": 20, "max": 25}}},
        "telemetry": {
            "memory": {"free_pct": 40, "total_gib": 16,
                       "vm_pressure_label": "normal", "vm_pressure": 1},
            "cpu": {"load_1m": 2.0, "hw_ncpu": 8},
            "disk": {"avail_gib": 300, "capacity_pct": 40,
                     "mount": "/"},
            "power": {"battery_pct": 80, "on_battery": True}},
        "cpu_usage": {"busy_pct": 25},
        "processes": {"top_coalitions": [
            {"name": "Xcode", "category": "ide", "procs": 5,
             "phys_footprint_mb": 2000, "rss_mb": 1800, "cpu_pct": 60},
            {"name": "Safari", "category": "browser", "procs": 9,
             "phys_footprint_mb": 900, "rss_mb": 800, "cpu_pct": 20}]},
        "security": {"posture": {"sip_enabled": True,
                                 "gatekeeper_enabled": True,
                                 "firewall_enabled": False,
                                 "filevault_enabled": True},
                     "network": {"total_listeners": 3,
                                 "wildcard_count": 0},
                     "integrity": {"drift_count": 0}},
        "governor": {"state": "NORMAL"},
        "alerts": [{"status": "open", "title": "x"}],
        "config": {"PERF_PLUS_DUP_CLEAN": "report",
                   "PERF_PLUS_SECURITY": "notify"},
    }


def _history():
    tel = []
    for i in range(30):
        tel.append({"epoch": 1000000 + i * H, "free_pct": 40 - i * 0.1,
                    "cpu_user_pct": 10, "cpu_sys_pct": 5,
                    "load_1m": 2.0,
                    "disk_avail_bytes": 300 * 1024 ** 3,
                    "disk_used_bytes": (200 + i) * 1024 ** 3,
                    "disk_cap_pct": 40, "battery_pct": 90 - i,
                    "health_score": 85})
    net = [{"iface": "en0", "quality_source": network.COUNTER_SOURCE, "epoch": 1000000 + i * 300, "dns_latency_ms": 5,
            "gateway_rtt_ms": 3, "rx_bytes": i * 300000,
            "tx_bytes": i * 150000} for i in range(30)]
    return {"telemetry": tel, "network": net, "cleanup_events": []}


class DashboardBuilderTest(unittest.TestCase):
    def test_health_summary_labels(self):
        h = dashboard.build_health_summary(_snapshot())
        self.assertEqual(h["health_score"]["value"], 85)
        self.assertEqual(h["health_score"]["kind"], "observed")
        self.assertEqual(h["ram_used_pct"]["value"], 60.0)
        self.assertEqual(h["ram_used_pct"]["kind"], "estimated")
        self.assertEqual(h["gpu_utilisation"]["kind"], "unavailable")
        empty = dashboard.build_health_summary({})
        self.assertEqual(empty["health_score"]["kind"], "unavailable")
        self.assertIsNone(empty["cpu_busy_pct"]["value"])

    def test_history_graphs_series_and_rates(self):
        g = dashboard.build_history_graphs(_history())
        self.assertEqual(g["ram_free_pct"]["kind"], "observed")
        self.assertEqual(g["ram_free_pct"]["sample_count"], 30)
        self.assertEqual(g["ram_used_pct"]["kind"], "estimated")
        self.assertEqual(g["cpu_busy_pct"]["latest"], 15.0)
        self.assertAlmostEqual(g["ssd_free_gib"]["latest"], 300.0)
        self.assertAlmostEqual(
            g["network_rx_bytes_per_sec"]["latest"], 1000.0)
        self.assertEqual(g["network_dns_ms"]["latest"], 5)
        empty = dashboard.build_history_graphs({})
        self.assertEqual(empty["ram_free_pct"]["kind"], "unavailable")
        self.assertEqual(empty["ram_free_pct"]["points"], [])

    def test_history_graphs_counter_reset_skipped(self):
        hist = {"network": [
            {"epoch": 0, "rx_bytes": 1000, "tx_bytes": 0},
            {"epoch": 10, "rx_bytes": 2000, "tx_bytes": 0},
            {"epoch": 20, "rx_bytes": 500, "tx_bytes": 0}]}  # reset
        for row in hist["network"]:
            row.update(iface="en0", quality_source=network.COUNTER_SOURCE)
        g = dashboard.build_history_graphs(hist)
        self.assertEqual(len(g["network_rx_bytes_per_sec"]["points"]), 1)

    def test_process_rankings(self):
        r = dashboard.build_process_rankings(_snapshot())
        self.assertEqual(r["by_footprint"][0]["name"], "Xcode")
        self.assertEqual(r["by_cpu"][0]["name"], "Xcode")
        self.assertEqual(dashboard.build_process_rankings({})["kind"],
                         "unavailable")

    def test_protection_status(self):
        p = dashboard.build_protection_status(_snapshot(),
                                              emergency_paused=False)
        self.assertTrue(p["items"]["sip_enabled"]["value"])
        self.assertFalse(p["items"]["firewall_enabled"]["value"])
        self.assertEqual(p["governor_state"]["value"], "NORMAL")
        p2 = dashboard.build_protection_status({})
        self.assertEqual(p2["items"]["sip_enabled"]["kind"],
                         "unavailable")

    def test_security_alerts(self):
        a = dashboard.build_security_alerts(
            {"security_alerts": [{"title": "t", "status": "open"},
                                 {"title": "u", "status": "closed"}]})
        self.assertEqual(a["open_count"], 1)
        self.assertEqual(dashboard.build_security_alerts({})["kind"],
                         "unavailable")

    def test_duplicate_results(self):
        d = dashboard.build_duplicate_results(
            {"duplicate_results": {"groups": 3,
                                   "reclaimable_bytes": 1234}})
        self.assertEqual(d["groups"], 3)
        self.assertEqual(dashboard.build_duplicate_results({})["kind"],
                         "unavailable")

    def test_undo_center_with_and_without_exists_fn(self):
        manifests = [{"epoch": 200, "moved": [
            {"from": "/a", "to": "/Trash/a", "size_bytes": 100},
            {"from": "/b", "to": "/Trash/b", "size_bytes": 50}]}]
        u = dashboard.build_undo_center(
            manifests, exists_fn=lambda p: p.endswith("/a"))
        self.assertEqual(u["total_items"], 2)
        self.assertEqual(u["total_bytes"], 150)
        self.assertEqual(u["restorable_items"], 1)
        u2 = dashboard.build_undo_center(manifests)
        self.assertIsNone(u2["restorable_items"])
        self.assertEqual(u2["restorable_kind"], "unavailable")
        self.assertEqual(dashboard.build_undo_center(None)["kind"],
                         "unavailable")

    def test_action_explanations(self):
        e = dashboard.build_action_explanations(
            ["ram_leak_suspect:Xcode", "something_new"])
        self.assertIn("notified only", e["actions"][0]["explanation"])
        self.assertIn("no explanation template",
                      e["actions"][1]["explanation"])
        self.assertEqual(dashboard.build_action_explanations(None)
                         ["kind"], "unavailable")
        exact = dashboard.explain_action("dup_staged:exact:1files:123bytes")
        self.assertIn("recorded undo batch is historical", exact)
        self.assertIn("restore readiness", exact.lower())
        self.assertIn("were not verified", exact)

    def test_module_toggles_states_and_disabled_reason(self):
        m = dashboard.build_module_toggles(_snapshot()["config"])
        by_key = {x["key"]: x for x in m["modules"]}
        self.assertEqual(by_key["dup_clean"]["state"], "report_only")
        self.assertEqual(by_key["dup_clean"]["kind"], "observed")
        for raw, label in (({"PERF_PLUS_DUP_CLEAN":"1"}, "Configured on"), ({}, "Built-in default on")):
            modules = dashboard.build_module_toggles(raw)["modules"]
            dup = next(row for row in modules if row["key"] == "dup_clean")
            self.assertEqual(dup["state"], "on")  # configured state only, no scheduled receipt
            self.assertIn(label + "; effective policy unverified.", dup["disabled_reason"])
        self.assertEqual(by_key["security_guard"]["state"], "notify_only")
        # absent key with cfg present -> built-in default, estimated
        self.assertEqual(by_key["governor"]["state"], "on")
        self.assertEqual(by_key["governor"]["kind"], "estimated")
        for mod in m["modules"]:
            self.assertFalse(mod["toggleable"])
            self.assertIn("Read-only UI", mod["disabled_reason"])
        none_m = dashboard.build_module_toggles(None)
        self.assertEqual(none_m["kind"], "unavailable")
        self.assertTrue(all(x["state"] == "unknown"
                            for x in none_m["modules"]))

    def test_build_adaptive_ui_data_full_and_empty(self):
        state = {"security_alerts": [{"title": "t", "status": "open"}],
                 "duplicate_results": {"groups": 2},
                 "recent_actions": ["auto_clean:5MB"],
                 "undo_manifests": [{"epoch": 1, "moved": [
                     {"from": "/a", "to": "/Trash/a",
                      "size_bytes": 10}]}]}
        a = dashboard.build_adaptive_ui_data(
            _snapshot(), _history(), state=state,
            exists_fn=lambda p: True)
        self.assertEqual(a["workload"]["workload"], "dev")
        self.assertEqual(a["health"]["health_score"]["value"], 85)
        self.assertEqual(a["graphs"]["ram_free_pct"]["sample_count"], 30)
        self.assertEqual(a["security_alerts"]["open_count"], 1)
        self.assertEqual(a["duplicates"]["groups"], 2)
        self.assertEqual(a["undo_center"]["restorable_items"], 1)
        self.assertIn("storage", a["predictions"])
        self.assertIn("battery", a["predictions"])
        empty = dashboard.build_adaptive_ui_data({}, {})
        self.assertEqual(empty["workload"]["kind"], "unavailable")
        self.assertEqual(empty["duplicates"]["kind"], "unavailable")
        self.assertEqual(empty["modules"]["kind"], "unavailable")

    def test_generate_html_embeds_adaptive_and_theme(self):
        html = dashboard.generate_dashboard_html(_snapshot(), _history())
        self.assertIn("Adaptive Intelligence", html)
        self.assertIn("ov-adaptive", html)
        self.assertIn('data-theme="dark"', html)
        self.assertIn("[data-theme=\"light\"]", html)
        self.assertIn("theme-btn", html)
        self.assertIn('"adaptive"', html)
        # no fabricated machine/test claims
        self.assertNotIn("59/59", html)

    def test_section_mapping_adaptive_slug(self):
        mapping = dashboard._build_section_mapping(
            _snapshot(), lambda: _history())
        self.assertIn("adaptive", mapping)
        self.assertIn("adaptive", dashboard._ALLOWED_SECTION_SLUGS)
        self.assertEqual(mapping["adaptive"]["workload"]["workload"],
                         "dev")


class OrbitUiServerAdaptiveTest(unittest.TestCase):
    def test_read_config_and_undo_manifests(self):
        with tempfile.TemporaryDirectory() as d:
            cfg_path = os.path.join(d, "sys-optimizer.conf")
            with open(cfg_path, "w") as fh:
                fh.write("# comment\nPERF_PLUS_DUP_CLEAN=report\n"
                         "ORBIT_GOVERNOR_ENABLED=1\n")
            cfg = orbit_server.read_config_file(cfg_path)
            self.assertEqual(cfg["PERF_PLUS_DUP_CLEAN"], "report")
            self.assertIsNone(orbit_server.read_config_file(
                os.path.join(d, "missing.conf")))

            undo_dir = os.path.join(d, "dev-cache-undo")
            os.makedirs(undo_dir)
            with open(os.path.join(undo_dir, "undo-1.json"), "w") as fh:
                json.dump({"epoch": 5, "moved": []}, fh)
            with open(os.path.join(undo_dir, "broken.json"), "w") as fh:
                fh.write("{nope")
            manifests = orbit_server.load_undo_manifests(undo_dir)
            self.assertEqual(len(manifests), 1)
            self.assertEqual(manifests[0]["epoch"], 5)
            self.assertEqual(orbit_server.load_undo_manifests(
                os.path.join(d, "nope")), [])

    def test_build_adaptive_section_from_state_dir(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "intelligence_state.json"),
                      "w") as fh:
                json.dump({"security_alerts": [{"title": "t", "status": "open"}],
                           "undo_manifests": [{"epoch": 1, "moved": [
                               {"from": "/stale-original", "to": "/stale-destination",
                                "size_bytes": 123}]}]}, fh)
            undo_dir = os.path.join(d, "dev-cache-undo")
            os.makedirs(undo_dir)
            trash = os.path.join(d, "trashed-file")
            with open(trash, "w") as fh:
                fh.write("x")
            with open(os.path.join(undo_dir, "undo-1.json"), "w") as fh:
                json.dump({"epoch": 5, "moved": [
                    {"from": "/orig", "to": trash,
                     "size_bytes": 10}]}, fh)
            section = orbit_server.build_adaptive_section(
                _snapshot(), _history(), state_dir=d,
                config_path=os.path.join(d, "missing.conf"))
            self.assertEqual(section["security_alerts"]["open_count"], 1)
            self.assertEqual(section["undo_center"]["restorable_items"],
                             1)
            self.assertEqual(section["workload"]["workload"], "dev")

            def build():
                return orbit_server.build_adaptive_section(
                    _snapshot(), _history(), state_dir=d,
                    config_path=os.path.join(d, "missing.conf"))

            for err in (PermissionError("private fixture"), FileNotFoundError("private fixture")):
                with self.subTest(err=err), patch.object(orbit_server.os, "listdir", side_effect=err):
                    self.assertEqual(orbit_server.load_undo_manifests(undo_dir), [])
                    unavailable = build()
                    view = unavailable["undo_center"]
                    self.assertEqual(unavailable["security_alerts"]["open_count"], 1)
                    self.assertEqual(view["kind"], "unavailable")
                    self.assertIsNone(view["total_items"])
                    self.assertIsNone(view["total_bytes"])
                    self.assertIsNone(view.get("restorable_items"))
                    self.assertEqual(view["manifests"], [])
                    self.assertEqual(view["reason"], "undo manifest directory could not be listed")

            with patch.object(orbit_server.os, "listdir", return_value=[]):
                self.assertEqual(orbit_server.load_undo_manifests(undo_dir), [])
                empty = build()["undo_center"]
                self.assertEqual((empty["kind"], empty["total_items"], empty["total_bytes"]),
                                 ("observed", 0, 0))

    def test_index_html_adaptive_theme_no_fabrication(self):
        with open(os.path.join(REPO_ROOT, "src", "orbit_ui",
                               "index.html")) as fh:
            html = fh.read()
        self.assertIn("adaptive-main", html)
        self.assertIn("renderAdaptive", html)
        self.assertIn('[data-theme="light"]', html)
        self.assertIn("btn-theme", html)
        self.assertIn("disabled title=", html)  # module toggles
        self.assertNotIn("59/59", html)
        self.assertNotIn("MacBook Air M3", html)
        self.assertNotIn("16384", html)


if __name__ == "__main__":
    unittest.main()
