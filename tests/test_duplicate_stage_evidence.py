"""Only temporary exact-copy fixture data; no native app, user or network actions."""
import errno
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from sys_optimizer import cli, core, dashboard, duplicate_evidence as evidence, perf_plus as pp
import test_integration_wiring as integration


def html_payload(path):
    raw = path.read_text(encoding="utf-8")
    return json.loads(re.search(
        r'<script id="sysopt-data" type="application/json">(.*?)</script>', raw, re.S)[1])


class DuplicateStageEvidence(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.home = self.base / "fixture-home"
        self.src = self.home / "Downloads" / "private-fixture-source"
        self.keeper = self.home / "Documents" / "private-fixture-keeper"
        self.trash = self.home / ".Trash"
        self.undo = self.home / ".local/share/sys-optimizer/dev-cache-undo"
        self.state = self.base / "fixture-state.json"
        self.db_path = str(self.base / "fixture-history.db")
        self.now = int(time.time()) - 2
        self.seed()
        self.payload = b"this is one generated copy"
        for p in (self.src, self.keeper):
            p.parent.mkdir(parents=True)
            p.write_bytes(self.payload)
            os.utime(p, (self.now - 86400,) * 2)
        native = mock.patch.object(subprocess, "run",
                                   side_effect=AssertionError("no real probe or program"))
        native.start()
        self.addCleanup(native.stop)

    def seed(self, data=None):
        self.state.write_text(json.dumps({"dup_crosscheck_v1": 1} if data is None else data))

    def rw(self):
        conn = core.open_writer_db(self.db_path)
        self.addCleanup(conn.close)
        return conn

    def read_disk(self, now=None):
        ro = core.open_readonly_db(self.db_path)
        try:
            return evidence.read_retained(ro, self.now + 1 if now is None else now)
        finally:
            if ro is not None:
                ro.close()

    def run_stage(self, *, opened=False, paused=None, cfg=None, dry=False):
        with (mock.patch.object(pp, "_file_open_by_process", return_value=opened),
              mock.patch.object(pp, "_destructive_blocked", return_value=paused)):
            return pp.dup_clean_cycle(now=self.now, cfg=cfg or {}, home=str(self.home),
                state_path=str(self.state), undo_dir=str(self.undo), trash_dir=str(self.trash), dry_run=dry)

    def project(self, result):
        return evidence.from_scheduled_cycle(result, self.now)

    def assert_no_file_metadata(self, receipt):
        raw = json.dumps(receipt)
        for value in (str(self.base), self.src.name, self.keeper.name, "sha256", "inode", "file_identity"):
            self.assertNotIn(value, raw)
        self.assertIsNone(receipt["capacity_gained_bytes"])

    def test_verified_same_device_stage_writes_one_read_only_path_free_rollup(self):
        before = self.src.stat()
        self.assertNotEqual(before.st_ino, self.keeper.stat().st_ino)
        result = self.run_stage()
        staged = Path(result["moved"][0]["to"])
        self.assertEqual((staged.stat().st_dev, staged.stat().st_ino), (before.st_dev, before.st_ino))
        self.assertEqual(staged.read_bytes(), self.keeper.read_bytes())
        self.assertFalse(self.src.exists())
        self.assertTrue(result["journal_complete"])
        preview = pp.restore_selected_dup_batch(result["undo_batch"], home=str(self.home))
        self.assertEqual(preview["eligible"], 1)
        receipt = self.project({**result, "freed_bytes": 12_000_000})
        self.assertEqual(receipt["outcome"], "staged")
        self.assertEqual((receipt["planned_files"], receipt["committed_files"]), (1, 1))
        self.assertEqual(receipt["committed_bytes"], len(self.payload))
        self.assertEqual(receipt["undo_batch"], result["undo_batch"])
        self.assert_no_file_metadata(receipt)

        conn = self.rw()
        self.assertEqual(evidence.read_retained(conn, self.now), {"kind": "unavailable"})
        evidence.store_locked(conn, receipt)
        self.assertEqual(self.read_disk(), {"kind": "unavailable"})  # transaction not read back
        conn.commit()
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        before = sorted((p.name, p.stat().st_mtime_ns, p.read_bytes()) for p in self.base.glob("fixture-history.db*"))
        readback = self.read_disk()
        self.assertEqual(readback["origin"], "local_readback")
        self.assertEqual(readback["receipt"], receipt)
        self.assertEqual(before, sorted((p.name, p.stat().st_mtime_ns, p.read_bytes()) for p in self.base.glob("fixture-history.db*")))
        self.assertEqual(self.read_disk(self.now + pp.DUP_INTERVAL_SEC)["age"], "historical")
        self.assertEqual(self.read_disk(self.now + 4 * pp.DUP_INTERVAL_SEC + 1), {"kind": "unavailable"})
        self.assertEqual(conn.execute("SELECT count(*) FROM kv_cache").fetchone()[0], 1)

    def test_no_op_dry_and_disabled_do_not_create_new_receipt_or_change_cadence(self):
        result = self.run_stage()
        state = self.state.read_bytes()
        for opts in ({}, {"dry": True}, {"cfg": {"PERF_PLUS_DUP_CLEAN": "0"}}):
            with self.subTest(opts=opts):
                self.assertIsNone(self.project(self.run_stage(**opts)))
                self.assertEqual(self.state.read_bytes(), state)
        self.assertEqual(self.project(result)["outcome"], "staged")
        self.assertEqual(json.loads(state)["last_dup_clean_epoch"], self.now)

    def test_first_report_and_safety_pause_are_distinct_from_open_file_skip(self):
        self.seed({})
        first = self.project(self.run_stage())
        self.assertEqual((first["outcome"], first["reason"]), ("planned", "first_evaluation"))
        self.assertFalse(self.trash.exists())
        self.seed()
        plan = self.project(self.run_stage(cfg={"PERF_PLUS_DUP_CLEAN": "report"}))
        self.assertEqual((plan["outcome"], plan["reason"]), ("planned", "report_only"))
        self.seed()
        paused = self.project(self.run_stage(paused="/private-fixture-reason"))
        self.assertEqual((paused["outcome"], paused["reason"]), ("blocked", "safety_gate"))
        self.assertNotIn("/private-fixture-reason", json.dumps(paused))
        self.assertFalse(self.trash.exists())
        self.seed()
        blocked = self.project(self.run_stage(opened=True))
        self.assertEqual((blocked["outcome"], blocked["reported_skips"]), ("blocked", 1))
        self.assertEqual(blocked["committed_files"], 0)
        self.assertIsNone(blocked["undo_batch"])
        self.assertTrue(self.src.exists())

    def test_zero_plan_is_an_observation_not_a_missing_receipt(self):
        self.src.write_bytes(b"lab file is not an exact copy")
        report = self.project(self.run_stage())
        self.assertEqual((report["outcome"], report["planned_files"]), ("no_plan", 0))
        self.assertIsNone(report["capacity_gained_bytes"])
        self.assertTrue(self.src.is_file())

    def test_failed_final_write_is_pending_not_a_durable_stage(self):
        write = pp._write_cache_undo
        def final_fails(path, data):
            if data.get("stage_status") == "verified":
                raise OSError("fixture final directory unavailable")
            return write(path, data)
        before = self.state.read_bytes()
        with mock.patch.object(pp, "_write_cache_undo", side_effect=final_fails):
            report = self.project(self.run_stage())
        self.assertEqual(report["outcome"], "pending")
        self.assertIsNone(report["committed_files"])
        self.assertIsNone(report["committed_bytes"])
        self.assertIsNone(report["undo_batch"])
        self.assertEqual(report["observed_uncommitted_bytes"], len(self.payload))
        self.assertEqual(self.state.read_bytes(), before)  # old failure cadence unchanged
        self.assertFalse(self.src.exists())
        self.assertTrue(self.keeper.exists())
        self.assertTrue((self.undo / pp.DUP_STAGE_PENDING).is_file())
        self.assert_no_file_metadata(report)

    def test_verified_stage_with_marker_cleanup_pending_has_historical_batch_not_undo_claim(self):
        with mock.patch.object(pp, "_retire_dup_marker", return_value=False):
            result = self.run_stage()
        report = self.project(result)
        self.assertTrue(report["marker_cleanup_pending"])
        self.assertEqual(report["outcome"], "staged")
        self.assertEqual(report["committed_files"], 1)
        self.assertEqual(report["undo_batch"], result["undo_batch"])
        current = pp.restore_selected_dup_batch(report["undo_batch"], home=str(self.home))
        self.assertEqual(current["reason"], "staging_journal_unsettled")
        self.assert_no_file_metadata(report)

    def test_displayed_batch_agrees_with_manifest_and_cannot_be_a_rolled_back_move(self):
        result = self.run_stage()
        self.assertEqual(self.project(result)["outcome"], "staged")
        alternate = "dup-undo-Orbit-dup-other-fixture.json"
        labelled = {"undo_batch": alternate,
                    "actions": [a for a in result["actions"] if not a.startswith("dup_undo_batch:")]
                    + ["dup_undo_batch:" + alternate]}
        self.assertIsNone(self.project({**result, **labelled}))
        self.assertIsNone(self.project({**result, "undo_manifest": result["undo_batch"]}))
        rolled_back = {**result["moved"][0], "postcheck": {"ok": True, "restored": True}}
        self.assertIsNone(self.project({**result, "moved": [rolled_back]}))

    def test_corrupt_counts_ambiguous_epoch_wrong_key_oversize_and_read_denial_are_unavailable(self):
        result = self.run_stage()
        receipt = self.project(result)
        for change in ({"journal_complete": False}, {"staged_bytes": True},
                       {"undo_batch": "/fixture/not-a-batch"}, {"actions": ["dup_staged:image:1files:26bytes"]}):
            with self.subTest(change=change):
                self.assertIsNone(self.project({**result, **change}))
        conn = self.rw()
        conn.execute("INSERT INTO kv_cache(key,updated_ts,ttl_sec,payload_json) VALUES(?,?,?,?)",
                     ("an_unrelated_slot", self.now, 3600, json.dumps(receipt)))
        self.assertEqual(evidence.read_retained(conn, self.now), {"kind": "unavailable"})
        for edited in (dict(receipt, capacity_gained_bytes=1), dict(receipt, committed_files=True),
                       dict(receipt, committed_bytes=0), dict(receipt, observed_uncommitted_bytes=1),
                       dict(receipt, outcome="planned"), dict(receipt, undo_batch="/path"),
                       dict(receipt, hypothetical_field="not part of schema")):
            with self.subTest(edited=edited):
                core.set_cached(conn, evidence._KEY, 3600, edited, now=self.now)
                self.assertEqual(evidence.read_retained(conn, self.now), {"kind": "unavailable"})
        for stamp, raw in ((self.now, "{" + '"schema":2,' + json.dumps(receipt)[1:]),
                           (self.now, json.dumps(receipt) + " " * 4096),
                           (self.now + 1, json.dumps(receipt)),
                           (self.now, "broken")):
            conn.execute("UPDATE kv_cache SET updated_ts=?, payload_json=? WHERE key=?",
                         (stamp, raw, evidence._KEY))
            self.assertEqual(evidence.read_retained(conn, self.now + 2), {"kind": "unavailable"})
        evidence.store_locked(conn, receipt)
        self.assertEqual(evidence.read_retained(conn, self.now - 1), {"kind": "unavailable"})
        denied = mock.Mock()
        denied.execute.side_effect = sqlite3.OperationalError("fixture read denied")
        self.assertEqual(evidence.read_retained(denied, self.now), {"kind": "unavailable"})

    def test_lock_busy_never_reaches_stage_or_receipt_write(self):
        lock = self.base / "controlled.lock"
        with (mock.patch.dict(os.environ, {"SYSOPT_FLOCK_HELD": "0"}),
              mock.patch.object(cli, "SHARE_DIR", str(self.base)),
              mock.patch.object(cli, "LOCK_FILE", str(lock)),
              mock.patch.object(cli, "load_config", return_value={}),
              mock.patch.object(cli.fcntl, "lockf", side_effect=BlockingIOError(errno.EAGAIN, "fixture lock busy")),
              mock.patch.object(cli, "open_writer_db") as writer,
              mock.patch.object(pp, "dup_clean_cycle") as stage,
              mock.patch.object(evidence, "store_locked") as store):
            self.assertEqual(cli.main([]), 0)
            writer.assert_not_called()
            stage.assert_not_called()
            store.assert_not_called()
        self.assertFalse(Path(self.db_path).exists())
        self.assertFalse(self.trash.exists())

    def test_scheduled_cli_snapshot_survives_generated_refresh_then_new_readonly_connection(self):
        self.now = integration.EPOCH
        for p in (self.src, self.keeper):
            os.utime(p, (self.now - 86400,) * 2)
        result = self.run_stage()
        self.assertTrue(result["journal_complete"])
        self.assertEqual(self.project(result)["outcome"], "staged")
        conn = self.rw()
        orchestrator = integration.LoopHarness()
        self.addCleanup(orchestrator.doCleanups)
        fresh_views = []
        def snapshot():
            snap = integration._snapshot()
            fresh_views.append(snap)
            return snap
        with mock.patch.object(cli.time, "time", return_value=self.now + 1):
            orchestrator.run_cycle(writer=conn, snapshot_fn=snapshot,
                                   dup_fn=lambda **kwargs: result)
            self.assertEqual(orchestrator.m["dup"].call_count, 1)
            self.assertGreaterEqual(len(fresh_views), 2)  # scheduled snapshot and regeneration
            html = Path(orchestrator.tmp, "dashboard.html")
            data = html_payload(html)
            rendered = data["adaptive"]["duplicate_stage_evidence"]
            # Rebuilding the GUI must carry both independent cycle receipts.
            policy = data["snapshot"]["automatic_cleanup_policy"]
            self.assertEqual(policy, fresh_views[0]["automatic_cleanup_policy"])
            self.assertEqual(policy["duplicates"]["mode"], "apply")
            self.assertEqual(policy["duplicates"]["observed_epoch"], self.now + 1)
            modules = {m["key"]:m for m in data["adaptive"]["modules"]["modules"]}
            self.assertEqual(modules["dup_clean"]["state"], "eligible")  # existing machine-readable policy
            self.assertIn("Evaluation allowed at that check", modules["dup_clean"]["disabled_reason"])
            self.assertIn("No candidate is verified safe", modules["dup_clean"]["disabled_reason"])
            self.assertEqual(rendered["origin"], "current_cycle")
            self.assertEqual(rendered["receipt"]["committed_bytes"], len(self.payload))
            self.assert_no_file_metadata(rendered["receipt"])
            self.assertEqual(self.read_disk(), {"kind": "unavailable"})
            conn.commit()
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            retained = self.read_disk()
            self.assertEqual(retained["origin"], "local_readback")
            self.assertEqual(retained["receipt"], rendered["receipt"])
            self.assertEqual(conn.execute("SELECT count(*) FROM kv_cache WHERE key = ?",
                             (evidence._KEY,)).fetchone()[0], 1)


if __name__ == "__main__":
    unittest.main()
