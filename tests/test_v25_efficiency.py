"""v2.5 efficiency tests: memory lazy-imports, bounded logs, power
charging/sleep/health parsers, report-only similarity, install/rollback
and uninstall in a synthetic HOME. Synthetic data only."""
import os
import struct
import subprocess
import sys
import tempfile
import unittest
import wave

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from sys_optimizer import core  # noqa: E402
from sys_optimizer import intelligence as intel  # noqa: E402
from sys_optimizer import power  # noqa: E402
from sys_optimizer import similarity as sim  # noqa: E402

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


def run_fresh(code):
    env = dict(os.environ, PYTHONPATH=os.path.join(REPO, "src"))
    return subprocess.run([sys.executable, "-c", code], capture_output=True,
                          text=True, env=env, timeout=60)


class LazyImportTest(unittest.TestCase):
    def test_core_import_does_not_load_urllib_request(self):
        r = run_fresh("import sys; import sys_optimizer.core; "
                      "print('urllib.request' in sys.modules, "
                      "'ssl' in sys.modules)")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), "False False")

    def test_intelligence_import_does_not_load_sqlite_or_statistics(self):
        r = run_fresh("import sys; import sys_optimizer.intelligence; "
                      "print('sqlite3' in sys.modules, "
                      "'statistics' in sys.modules)")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), "False False")

    def test_open_readonly_db_quotes_special_chars(self):
        with tempfile.TemporaryDirectory() as d:
            weird = os.path.join(d, "a b?c#d.db")
            import sqlite3
            conn = sqlite3.connect(weird)
            conn.execute("CREATE TABLE t (x INTEGER)")
            conn.commit()
            conn.close()
            ro = core.open_readonly_db(weird)
            self.assertIsNotNone(ro)
            ro.close()

    def test_fmean_and_db_integrity_still_work(self):
        self.assertEqual(intel._fmean([1, 2, 3]), 2.0)
        samples = [(i * 3600, 100 - i * 20) for i in range(4)]
        self.assertEqual(intel.battery_drain_anomaly(samples)["status"],
                         "anomaly")
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(
                intel.db_integrity_check(os.path.join(d, "no.db"))["status"],
                "missing")


class BoundedLogTest(unittest.TestCase):
    def test_read_recent_keeps_last_n(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "log")
            with open(path, "w") as fh:
                fh.write("\n".join("line%d" % i for i in range(10000)) + "\n")
            self.assertEqual(core.read_recent_legacy_logs(3, path),
                             ["line9997", "line9998", "line9999"])
            self.assertEqual(core.read_recent_legacy_logs(1, path),
                             ["line9999"])
            self.assertEqual(len(core.read_recent_legacy_logs(0, path)), 10000)

    def test_append_caps_and_drops_blanks(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "sub", "log")
            os.makedirs(os.path.dirname(path))
            with open(path, "w") as fh:
                fh.write("\n".join("old%d" % i for i in range(500)) + "\n\n\n")
            core.append_legacy_log("new", path, max_lines=5)
            with open(path) as fh:
                lines = fh.read().splitlines()
            self.assertEqual(lines, ["old496", "old497", "old498",
                                     "old499", "new"])

    def test_append_max_lines_one(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "log")
            core.append_legacy_log("a", path, max_lines=1)
            core.append_legacy_log("b", path, max_lines=1)
            with open(path) as fh:
                self.assertEqual(fh.read().splitlines(), ["b"])


PMSET_BATT = ("Now drawing from 'Battery Power'\n"
              " -InternalBattery-0 (id=1234567)\t87%; discharging; "
              "5:12 remaining present: true\n")
PMSET_AC = ("Now drawing from 'AC Power'\n"
            " -InternalBattery-0 (id=1234567)\t64%; charging; "
            "1:05 remaining present: true\n")
PMSET_FULL = ("Now drawing from 'AC Power'\n"
              " -InternalBattery-0 (id=1234567)\t100%; charged; "
              "0:00 remaining present: true\n")
SPPOWER_TEXT = """Power:
    Battery Information:
      Health Information:
        Cycle Count: 321
        Condition: Normal
        Maximum Capacity: 91%
    AC Charger Information:
      Connected: Yes
      Wattage (W): 70
      Charging: Yes
"""
SPPOWER_JSON = {"SPPowerDataType": [
    {"_name": "spbattery_information",
     "sppower_battery_health_info": {
         "sppower_battery_health": "Normal",
         "sppower_battery_health_maximum_capacity": "88%",
         "sppower_battery_cycle_count": 400}},
    {"_name": "sppower_ac_charger_information",
     "sppower_battery_charger_connected": "TRUE",
     "sppower_battery_charger_watts": "96"},
]}


class PowerParserTest(unittest.TestCase):
    def test_pmset_battery(self):
        r = power.parse_pmset_battery(PMSET_BATT)
        self.assertTrue(r["available"] and r["on_battery"])
        self.assertEqual(r["battery_pct"], 87)
        self.assertEqual(r["state"], "discharging")
        self.assertEqual(r["time_remaining_min"], 312)
        self.assertFalse(r["is_charging"])

    def test_pmset_charging_and_full(self):
        r = power.parse_pmset_battery(PMSET_AC)
        self.assertTrue(r["is_charging"])
        self.assertFalse(r["on_battery"])
        r = power.parse_pmset_battery(PMSET_FULL)
        self.assertTrue(r["fully_charged"])
        self.assertEqual(r["battery_pct"], 100)

    def test_pmset_unavailable_honest(self):
        for bad in (None, "", "garbage"):
            r = power.parse_pmset_battery(bad)
            self.assertFalse(r["available"])
            self.assertEqual(r["kind"], "unavailable")

    def test_collect_pmset_injectable_runner(self):
        r = power.collect_pmset_battery(runner=lambda cmd: (0, PMSET_BATT, ""))
        self.assertEqual(r["battery_pct"], 87)
        r = power.collect_pmset_battery(runner=lambda cmd: (1, "", "err"))
        self.assertFalse(r["available"])

    def test_system_profiler_text_and_json(self):
        r = power.parse_system_profiler_power(SPPOWER_TEXT)
        self.assertTrue(r["available"])
        self.assertEqual(r["max_capacity_pct"], 91)
        self.assertEqual(r["cycle_count"], 321)
        self.assertEqual(r["condition"], "Normal")
        self.assertTrue(r["charger_connected"] and r["charging"])
        self.assertEqual(r["charger_watts"], 70)
        r = power.parse_system_profiler_power(SPPOWER_JSON)
        self.assertEqual(r["max_capacity_pct"], 88)
        self.assertEqual(r["cycle_count"], 400)
        self.assertEqual(r["charger_watts"], 96)
        self.assertFalse(power.parse_system_profiler_power("nope")["available"])
        self.assertFalse(power.parse_system_profiler_power(None)["available"])

    def test_battery_health_summary_sources(self):
        r = power.battery_health_summary(
            {"raw_health_pct": 85.0, "cycle_count": 10},
            {"calibrated_max_capacity_pct": 88, "health_status": "Normal"})
        self.assertEqual(r["effective_health_pct"], 88)
        self.assertEqual(r["source"], "system_profiler_calibrated")
        self.assertFalse(r["degraded"])
        r = power.battery_health_summary({"raw_health_pct": 76.5}, {})
        self.assertEqual(r["source"], "ioreg_raw")
        self.assertTrue(r["degraded"])
        r = power.battery_health_summary({}, {})
        self.assertFalse(r["available"])
        self.assertEqual(r["kind"], "unavailable")
        self.assertIsNone(r["effective_health_pct"])


class ChargingProfileTest(unittest.TestCase):
    def test_charging_below_80_defers_heavy(self):
        r = power.recommend_charging_profile(
            on_battery=False, is_charging=True, external_connected=True,
            battery_pct=50)
        self.assertEqual(r["profile"], "AC-Charging")
        self.assertEqual(r["heavy_scans"], "defer")
        self.assertEqual(r["action"], "recommendation_only")

    def test_ac_charged_allows(self):
        r = power.recommend_charging_profile(
            on_battery=False, is_charging=False, external_connected=True,
            battery_pct=100, fully_charged=True)
        self.assertEqual(r["profile"], "AC-Performance")
        self.assertEqual(r["heavy_scans"], "allow")

    def test_low_battery_and_lpm_save(self):
        for kw in (dict(on_battery=True, battery_pct=20),
                   dict(on_battery=True, battery_pct=90, low_power_mode=True)):
            r = power.recommend_charging_profile(**kw)
            self.assertEqual(r["profile"], "Battery-Saver")
            self.assertEqual(r["heavy_scans"], "defer")

    def test_unknown_state_conservative_unavailable(self):
        r = power.recommend_charging_profile()
        self.assertEqual(r["kind"], "unavailable")
        self.assertEqual(r["heavy_scans"], "defer")

    def test_thermal_overrides(self):
        r = power.recommend_charging_profile(
            on_battery=False, external_connected=True, battery_pct=100,
            thermal_healthy=False)
        self.assertEqual(r["profile"], "Thermal-Throttle")


class SleepWakeTest(unittest.TestCase):
    def test_normal_cadence_no_wake(self):
        r = power.sleep_wake_status(1000, now=1300)
        self.assertFalse(r["woke"])
        self.assertFalse(r["defer_heavy_scans"])

    def test_wake_gap_defers_then_expires(self):
        r = power.sleep_wake_status(1000, now=1000 + 8 * 3600)
        self.assertTrue(r["woke"])
        self.assertTrue(r["defer_heavy_scans"])
        self.assertGreater(r["missed_intervals"], 0)
        # Same wake, detected 11 min ago with 10 min defer -> expired.
        now = 1000 + 8 * 3600
        r = power.sleep_wake_status(1000, now=now, wake_detected_epoch=now - 660)
        self.assertTrue(r["woke"])
        self.assertFalse(r["defer_heavy_scans"])

    def test_first_run_and_clock_skew_labelled(self):
        self.assertEqual(power.sleep_wake_status(None, now=5)["kind"],
                         "unavailable")
        r = power.sleep_wake_status(2000, now=1000)
        self.assertEqual(r["kind"], "anomaly")
        self.assertFalse(r["woke"])

    def test_parse_pmset_sleep_wake_log(self):
        log = ("2026-12-18 01:00:00 +0530 Sleep  Entering Sleep state\n"
               "2026-12-18 07:30:00 +0530 Wake   Wake from Normal Sleep\n"
               "unrelated line\n")
        r = power.parse_pmset_sleep_wake_log(log)
        self.assertTrue(r["available"])
        self.assertEqual(r["event_count"], 2)
        self.assertLess(r["last_sleep_epoch"], r["last_wake_epoch"])
        self.assertFalse(power.parse_pmset_sleep_wake_log("")["available"])

    def test_drain_anomaly_integration_and_unavailable(self):
        r = power.drain_anomaly_status()
        self.assertEqual(r["status"], "unavailable")
        self.assertEqual(r["source"], "intelligence.battery_drain_anomaly")
        samples = [(i * 3600, 100 - i * 20) for i in range(4)]
        r = power.drain_anomaly_status(samples)
        self.assertEqual(r["status"], "anomaly")
        self.assertEqual(r["kind"], "estimated")


def write_wav(path, seconds=1.0, rate=8000, value=1000):
    with wave.open(path, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(rate)
        frames = struct.pack("<h", value) * int(seconds * rate)
        wf.writeframes(frames)


def write_mp4(path, duration_sec=60, timescale=1000, filler=b"\x00" * 5000):
    mvhd_body = b"\x00\x00\x00\x00" + struct.pack(
        ">IIII", 0, 0, timescale, int(duration_sec * timescale)) + b"\x00" * 80
    mvhd = struct.pack(">I", 8 + len(mvhd_body)) + b"mvhd" + mvhd_body
    with open(path, "wb") as fh:
        fh.write(struct.pack(">I", 16) + b"ftypisom\x00\x00\x00\x00")
        fh.write(mvhd)
        fh.write(filler)


class SimilarityTest(unittest.TestCase):
    def test_document_near_duplicates_grouped_report_only(self):
        with tempfile.TemporaryDirectory() as d:
            text = " ".join("word%d" % (i % 50) for i in range(400))
            a, b, c = (os.path.join(d, n) for n in
                       ("report.txt", "report copy.txt", "other.txt"))
            open(a, "w").write(text)
            open(b, "w").write(text.replace("word7", "wordX", 3))
            open(c, "w").write("completely different content " * 40)
            report = sim.find_similar_groups([a, b, c])
            self.assertFalse(report["auto_delete"])
            self.assertEqual(len(report["groups"]), 1)
            paths = {f["path"] for f in report["groups"][0]["files"]}
            self.assertEqual(paths, {a, b})
            self.assertEqual(report["groups"][0]["action"], "report_only")
            # Report-only means nothing was touched.
            for p in (a, b, c):
                self.assertTrue(os.path.isfile(p))

    def test_audio_identical_and_duration(self):
        with tempfile.TemporaryDirectory() as d:
            a, b, c = (os.path.join(d, n) for n in
                       ("song.wav", "song (1).wav", "long.wav"))
            write_wav(a, 1.0)
            write_wav(b, 1.0)
            write_wav(c, 5.0, value=2000)
            meta = sim.file_metadata(a)
            self.assertEqual(meta["duration_source"], "wav_header")
            self.assertAlmostEqual(meta["duration_sec"], 1.0, places=2)
            report = sim.find_similar_groups([a, b, c])
            self.assertEqual(len(report["groups"]), 1)
            paths = {f["path"] for f in report["groups"][0]["files"]}
            self.assertEqual(paths, {a, b})

    def test_video_mvhd_duration_similarity(self):
        with tempfile.TemporaryDirectory() as d:
            a, b, c = (os.path.join(d, n) for n in
                       ("clip.mp4", "clip-final.mp4", "movie.mp4"))
            write_mp4(a, 60, filler=b"\x01" * 5000)
            write_mp4(b, 61, filler=b"\x02" * 5100)
            write_mp4(c, 3600, filler=b"\x03" * 90000)
            self.assertEqual(sim.file_metadata(a)["duration_sec"], 60.0)
            report = sim.find_similar_groups([a, b, c])
            self.assertEqual(len(report["groups"]), 1)
            paths = {f["path"] for f in report["groups"][0]["files"]}
            self.assertEqual(paths, {a, b})

    def test_unknown_duration_never_groups_on_metadata_alone(self):
        with tempfile.TemporaryDirectory() as d:
            a, b = os.path.join(d, "track.mp3"), os.path.join(d, "track2.mp3")
            open(a, "wb").write(b"\xff\xfb" + b"\x00" * 10000)
            open(b, "wb").write(b"\xff\xfb" + b"\x01" * 10050)
            self.assertEqual(sim.file_metadata(a)["duration_source"],
                             "unavailable")
            report = sim.find_similar_groups([a, b])  # default threshold
            self.assertEqual(report["groups"], [])

    def test_scan_directory_bounded_and_skips_other(self):
        with tempfile.TemporaryDirectory() as d:
            open(os.path.join(d, "a.txt"), "w").write("hello world " * 50)
            open(os.path.join(d, "b.txt"), "w").write("hello world " * 50)
            open(os.path.join(d, "c.bin"), "wb").write(b"\x00" * 10)
            report = sim.scan_directory(d, max_files=1)
            self.assertTrue(report["truncated"])
            self.assertEqual(report["scanned"], 1)
            report = sim.scan_directory(d)
            self.assertEqual(len(report["groups"]), 1)


def run_script(script, home, *args):
    env = dict(os.environ, HOME=home)
    return subprocess.run(["bash", os.path.join(REPO, "scripts", script),
                           *args], capture_output=True, text=True,
                          env=env, timeout=180)


class InstallRollbackTest(unittest.TestCase):
    def _seed_old_install(self, home):
        lib = os.path.join(home, ".local/lib/sys_optimizer")
        bin_dir = os.path.join(home, ".local/bin")
        share = os.path.join(home, ".local/share/sys-optimizer")
        conf = os.path.join(home, ".config")
        for p in (lib, bin_dir, share, conf):
            os.makedirs(p, exist_ok=True)
        open(os.path.join(lib, "core.py"), "w").write("# OLD VERSION\n")
        open(os.path.join(bin_dir, "sys-auto-optimize"), "w").write(
            "#!/bin/sh\necho old\n")
        open(os.path.join(share, "history.db"), "w").write("USER DATA")
        open(os.path.join(conf, "sys-optimizer.conf"), "w").write("USER=1\n")

    def test_install_backup_verify_then_rollback_preserves_data(self):
        with tempfile.TemporaryDirectory() as home:
            self._seed_old_install(home)
            r = run_script("install.sh", home, "--no-launchd")
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("2.5.5", r.stdout)
            self.assertIn("hash-verified", r.stdout)
            lib_core = os.path.join(
                home, ".local/lib/sys_optimizer/core.py")
            self.assertNotIn("OLD VERSION", open(lib_core).read())
            # Backup + manifest + previous pointer exist.
            backups = os.path.join(
                home, ".local/share/sys-optimizer/backups")
            previous = os.path.join(backups, "previous-install")
            self.assertTrue(os.path.islink(previous))
            self.assertTrue(os.path.isfile(
                os.path.join(previous, "manifest.sha256")))
            self.assertIn("OLD VERSION", open(os.path.join(
                previous, "lib/core.py")).read())
            version = open(os.path.join(
                home, ".local/share/sys-optimizer/installed-version.txt")
            ).read().strip()
            self.assertEqual(version, "2.5.5")
            # User data/config preserved through install.
            self.assertEqual(open(os.path.join(
                home, ".local/share/sys-optimizer/history.db")).read(),
                "USER DATA")
            self.assertEqual(open(os.path.join(
                home, ".config/sys-optimizer.conf")).read(), "USER=1\n")
            # Corrupt the new install, then roll back to the old one.
            open(lib_core, "w").write("# BROKEN\n")
            r = run_script("install.sh", home, "--rollback", "--no-launchd")
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("OLD VERSION", open(lib_core).read())
            self.assertEqual(open(os.path.join(
                home, ".local/share/sys-optimizer/history.db")).read(),
                "USER DATA")

    def test_rollback_rejects_tampered_backup(self):
        with tempfile.TemporaryDirectory() as home:
            self._seed_old_install(home)
            r = run_script("install.sh", home, "--no-launchd")
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            previous = os.path.realpath(os.path.join(
                home, ".local/share/sys-optimizer/backups/previous-install"))
            open(os.path.join(previous, "lib/core.py"), "w").write("TAMPER")
            r = run_script("install.sh", home, "--rollback", "--no-launchd")
            self.assertNotEqual(r.returncode, 0)
            self.assertIn("verification failed", r.stdout + r.stderr)

    def test_fresh_install_provides_empty_readable_history(self):
        import sqlite3
        from pathlib import Path
        with tempfile.TemporaryDirectory() as home:
            result = run_script("install.sh", home, "--no-launchd")
            self.assertEqual(result.returncode, 0, result.stderr)
            db = Path(home) / ".local/share/sys-optimizer/history.db"
            self.assertEqual(db.stat().st_mode & 0o077, 0)
            conn = sqlite3.connect(db.as_uri() + "?mode=ro", uri=True)
            try:
                self.assertEqual(conn.execute("PRAGMA integrity_check").fetchone(), ("ok",))
                self.assertEqual(conn.execute("SELECT count(*) FROM telemetry_samples").fetchone(), (0,))
            finally:
                conn.close()

    def test_install_dry_run_writes_nothing(self):
        with tempfile.TemporaryDirectory() as home:
            r = run_script("install.sh", home, "--dry-run")
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertEqual(os.listdir(home), [])


class UninstallTest(unittest.TestCase):
    def _seed(self, home):
        paths = [
            ".local/bin/sys-auto-optimize", ".local/bin/orbit-ui",
            ".local/bin/orbit-verify-gates", ".local/bin/my-tool",
            ".local/lib/sys_optimizer/core.py",
            ".local/share/orbit-ui/server.py",
            ".local/share/sys-optimizer/history.db",
            ".config/sys-optimizer.conf",
            "Library/LaunchAgents/com.user.sys-optimizer.plist",
            "Library/LaunchAgents/com.user.sys-optimizer.watchdog.plist",
            "Library/LaunchAgents/com.example.other.plist",
            "keep.txt",
        ]
        for rel in paths:
            full = os.path.join(home, rel)
            os.makedirs(os.path.dirname(full), exist_ok=True)
            open(full, "w").write("x")
        os.symlink(os.path.join(home, ".local/bin/sys-auto-optimize"),
                   os.path.join(home, ".local/bin/orbit"))
        os.symlink(os.path.join(home, ".local/bin/my-tool"),
                   os.path.join(home, ".local/bin/sysopt"))

    def test_uninstall_only_orbit_preserves_user_data(self):
        with tempfile.TemporaryDirectory() as home:
            self._seed(home)
            r = run_script("uninstall.sh", home, "--dry-run", "--no-launchd")
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertTrue(os.path.exists(
                os.path.join(home, ".local/bin/sys-auto-optimize")))
            r = run_script("uninstall.sh", home, "--no-launchd")
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("2.5.5", r.stdout)
            gone = [".local/bin/sys-auto-optimize", ".local/bin/orbit-ui",
                    ".local/bin/orbit", ".local/lib/sys_optimizer",
                    ".local/share/orbit-ui",
                    "Library/LaunchAgents/com.user.sys-optimizer.plist",
                    "Library/LaunchAgents/com.user.sys-optimizer.watchdog.plist"]
            for rel in gone:
                self.assertFalse(os.path.exists(os.path.join(home, rel)), rel)
            kept = [".local/bin/my-tool", ".local/bin/sysopt",
                    ".local/share/sys-optimizer/history.db",
                    ".config/sys-optimizer.conf",
                    "Library/LaunchAgents/com.example.other.plist",
                    "keep.txt"]
            for rel in kept:
                self.assertTrue(os.path.exists(os.path.join(home, rel)), rel)

    def test_uninstall_purge_removes_data_only(self):
        with tempfile.TemporaryDirectory() as home:
            self._seed(home)
            r = run_script("uninstall.sh", home, "--no-launchd", "--purge")
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertFalse(os.path.exists(os.path.join(
                home, ".local/share/sys-optimizer")))
            self.assertFalse(os.path.exists(os.path.join(
                home, ".config/sys-optimizer.conf")))
            self.assertTrue(os.path.exists(os.path.join(home, "keep.txt")))
            self.assertTrue(os.path.exists(os.path.join(
                home, "Library/LaunchAgents/com.example.other.plist")))


if __name__ == "__main__":
    unittest.main()
