"""Synthetic, report-only duplicate discovery. No user files or cleanup actions."""
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from sys_optimizer import core, dashboard, duplicate_evidence as evidence, perf_plus as pp


class DuplicateScanCoverage(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.home = self.base / "fixture-private-home"
        self.home.mkdir()
        self.state = self.base / "state"
        self.now = int(time.time()) - 1

    def observe(self, **kwargs):
        with (patch.object(pp, "_stage_exact_candidates", side_effect=AssertionError("no staging")),
              patch.object(pp, "_destructive_blocked", return_value=None)):
            result = pp.dup_clean_cycle(now=self.now, home=str(self.home), state_path=str(self.state),
                                        cfg={"PERF_PLUS_DUP_CLEAN": "report"}, **kwargs)
        receipt = evidence.from_scheduled_cycle(result, self.now)
        self.assertIsNotNone(receipt)
        self.assertIsNone(receipt["capacity_gained_bytes"])
        self.assertFalse((self.home / ".Trash").exists())
        self.assertNotIn(str(self.base), json.dumps(receipt))
        self.assertNotIn("fixture-private", json.dumps(receipt))
        self.assertEqual(result["actions"], [] if not receipt["planned_files"] else
                         [f"dup_plan:exact:{receipt['planned_files']}files:{receipt['planned_bytes']}bytes"])
        return receipt

    def test_unreadable_home_is_not_a_finished_walk_and_keeps_weekly_cadence(self):
        with patch.object(os, "listdir", side_effect=PermissionError(str(self.home))):
            receipt = self.observe()
        self.assertEqual((receipt["scan_observations"], receipt["planned_files"]), (["home_list_unavailable"], 0))
        self.assertEqual(json.loads(self.state.read_text())["last_dup_clean_epoch"], self.now)
        later = pp.dup_clean_cycle(now=self.now + 1, home=str(self.home), state_path=str(self.state))
        self.assertEqual(later["reason"], "not_due")

    def test_bounded_empty_walk_not_whole_disk_or_top_level_files(self):
        for name in ("top-level-one.bin", "top-level-two.bin"):
            (self.home / name).write_bytes(b"abc")
        (self.home / ".hidden").mkdir()
        (self.home / ".hidden" / "hidden.bin").write_bytes(b"abc")
        receipt = self.observe()
        self.assertEqual((receipt["scan_observations"], receipt["planned_files"]), (["walk_returned"], 0))

    def test_expired_budget_marks_partial_without_restarting_or_inventing_a_plan(self):
        for name in ("Documents", "Downloads"):
            (self.home / name).mkdir()
            (self.home / name / "same.bin").write_bytes(b"abc")
        with patch.object(pp.time, "monotonic", side_effect=[100, 100 + pp.DUP_SCAN_BUDGET_SEC + 1]):
            receipt = self.observe()
        self.assertEqual((receipt["scan_observations"], receipt["planned_files"]), (["walk_deadline"], 0))
        self.assertEqual(json.loads(self.state.read_text())["last_dup_clean_epoch"], self.now)

    def test_walk_error_retains_independent_known_plan_and_suppresses_error_paths(self):
        for name in ("Documents", "Downloads", "fixture-private-subtree"):
            (self.home / name).mkdir()
            (self.home / name / "fixture-private-content.bin").write_bytes(b"abc")
        orig = os.scandir
        def scan(path):
            if path == str(self.home / "fixture-private-subtree"):
                raise PermissionError(path)
            return orig(path)
        with patch.object(os, "scandir", side_effect=scan):
            receipt = self.observe()
        self.assertEqual(receipt["scan_observations"], ["read_error_seen", "walk_returned"])
        self.assertEqual((receipt["outcome"], receipt["planned_files"], receipt["planned_bytes"]), ("planned", 1, 3))

    def test_unreadable_top_level_type_is_not_reported_as_clean(self):
        d = self.home / "fixture-private-top"
        d.mkdir()
        orig = os.stat
        def stat_(path, *args, **kwargs):
            if path == str(d):
                raise PermissionError(path)
            return orig(path, *args, **kwargs)
        with patch.object(os, "stat", side_effect=stat_):
            receipt = self.observe()
        self.assertEqual((receipt["scan_observations"], receipt["planned_files"]),
                         (["read_error_seen", "walk_returned"], 0))

    def test_unreadable_project_check_stays_excluded_not_reported_as_empty(self):
        (self.home / "Downloads" / "private-project").mkdir(parents=True)
        for name in ("one", "two"):
            (self.home / "Downloads" / "private-project" / name).write_bytes(b"abc")
        orig = os.listdir
        def listing(path):
            if path == str(self.home / "Downloads" / "private-project"):
                raise PermissionError(path)
            return orig(path)
        with patch.object(os, "listdir", side_effect=listing):
            receipt = self.observe()
        self.assertEqual((receipt["scan_observations"], receipt["planned_files"]),
                         (["read_error_seen", "walk_returned"], 0))

    def test_failed_file_stat_and_unavailable_hash_are_path_free(self):
        d = self.home / "Downloads"
        d.mkdir()
        for name in ("one", "two", "vanished"):
            (d / name).write_bytes(b"abc")
        orig = os.lstat
        def lstat(path):
            if path == str(d / "vanished"):
                raise FileNotFoundError(path)
            return orig(path)
        with patch.object(os, "lstat", side_effect=lstat):
            receipt = self.observe(hash_fn=lambda path: None)
        self.assertEqual(receipt["scan_observations"], ["hash_unavailable", "read_error_seen", "walk_returned"])
        self.assertEqual(receipt["planned_files"], 0)

    def test_injected_walk_never_certifies_coverage(self):
        receipt = self.observe(scan_fn=lambda **kwargs: [])
        self.assertEqual(receipt["scan_observations"], ["walk_not_recorded"])

    def test_legacy_rows_still_return_without_fabricating_scan_evidence(self):
        receipt = self.observe()
        old = {k:v for k,v in receipt.items() if k != "scan_observations"}
        old["schema"] = 1
        conn = core.open_writer_db(str(self.base / "fixture.sqlite"))
        self.addCleanup(conn.close)
        for valid in (old, receipt):
            with self.subTest(schema=valid["schema"]):
                evidence.store_locked(conn, valid)
                self.assertEqual(evidence.read_retained(conn, now=self.now)["receipt"], valid)

    def test_raw_embedded_snapshot_cannot_disclose_a_malformed_coverage_field(self):
        receipt = self.observe()
        invalid = {**receipt, "scan_observations": [str(self.base / "private-fixture")]}
        html = dashboard.generate_dashboard_html(
            {"duplicate_stage_evidence": {"origin": "current_cycle", "receipt": invalid}},
            history_data={"telemetry": [], "cleanup_events": []})
        self.assertNotIn("private-fixture", html)
        self.assertNotIn(str(self.base), html)

    def test_malformed_notes_are_never_shown_or_smuggled_out(self):
        receipt = self.observe()
        for notes in (None, [], {"walk_returned": True}, ["walk_returned", str(self.home)], [False],
                      ["walk_returned", "walk_returned"], ["walk_deadline", "walk_returned"],
                      ["read_error_seen", "walk_not_recorded"], ["hash_unavailable","home_list_unavailable"]):
            with self.subTest(notes=notes):
                self.assertEqual(evidence.public_view({"origin": "local_readback", "receipt":
                                 {**receipt, "scan_observations": notes}}, now=self.now),
                                 {"kind":"unavailable"})
