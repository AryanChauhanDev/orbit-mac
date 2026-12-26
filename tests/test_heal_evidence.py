"""Exercise self-heal outcomes with isolated SQLite history and inert action adapters."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from sys_optimizer import core, self_heal as heal


class HealEvidence(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.db = core.open_writer_db(str(self.root / "history.db"))
        self.addCleanup(self.db.close)
        self.rule = "gated_temp_log_cache_cleanup"

    def cleanup_attempt(self, actions=(), dry=False):
        response = dict(messages=["Skip (cross-check gate: file open)"], actions=list(actions),
                        bytes_reclaimed=0, bytes_reclaimed_human="0 B", eligible_bytes_human="0 B")
        with patch.object(heal, "perform_heavy_cleanup", return_value=response) as action, \
             patch.object(heal, "run_cmd", return_value=(1, "", "")), \
             patch.object(heal, "capture_effect_metrics", return_value={}):
            r = heal.run_self_heal({}, {"heavy_pass": {"eligible_now": True}}, self.db, dry_run=dry, rule_filter=self.rule)
        return r, action

    def test_refusal_is_not_applied(self):
        r, action = self.cleanup_attempt()
        action.assert_called_once()
        self.assertEqual(r["results"][0]["status"], "skipped")
        self.assertFalse(r["actions"])
        self.assertEqual(heal.collect_effectiveness(self.db)["total_entries"], 0)

    def test_dry_run_needs_no_writer(self):
        self.db.execute("PRAGMA query_only = ON")
        r, action = self.cleanup_attempt(dry=True)
        self.assertTrue(action.call_args.kwargs["dry_run"])
        self.assertEqual(r["results"][0]["status"], "dry_run")

    def test_read_only_history_blocks_mutation(self):
        self.db.execute("PRAGMA query_only = ON")
        r, action = self.cleanup_attempt()
        action.assert_not_called()
        self.assertEqual(r["results"][0]["status"], "history_unavailable")

    def test_history_query_failure_blocks_mutation(self):
        self.db.execute("DROP TABLE cleanup_events")
        r, action = self.cleanup_attempt()
        action.assert_not_called()
        self.assertEqual(r["results"][0]["status"], "history_unavailable")

    def test_missing_effect_table_blocks_mutation(self):
        self.db.execute("DROP TABLE effectiveness_log")
        r, action = self.cleanup_attempt()
        action.assert_not_called()
        self.assertEqual(r["results"][0]["status"], "history_unavailable")

    def test_no_history_no_action(self):
        with patch.object(heal, "perform_colima_idle_check", return_value={"messages": [], "actions": []}) as probe:
            r = heal.run_self_heal({}, {"power": {}}, rule_filter="stale_colima_artifacts")
        probe.assert_not_called()
        self.assertEqual(r["results"][0]["status"], "history_unavailable")

    def test_applied_limit_preserves_actual_action_count(self):
        for _ in range(3):
            r, action = self.cleanup_attempt(["tmp_1_items"])
            action.assert_called_once()
            self.assertEqual(r["results"][0]["status"], "applied")
        r, action = self.cleanup_attempt()
        self.assertEqual(r["results"][0]["status"], "circuit_open")
        action.assert_not_called()
        self.assertEqual(heal.collect_effectiveness(self.db)["total_entries"], 3)

    def test_unconfirmed_stop_is_not_applied(self):
        result = dict(colima={"governor_colima_observation": "unverified"},
                      messages=["Colima stop unconfirmed."], actions=[])
        with patch.object(heal, "perform_colima_idle_check", return_value=result):
            r = heal.run_self_heal({}, {"power": {}}, self.db, rule_filter="stale_colima_artifacts")
        self.assertEqual(r["results"][0]["status"], "unverified")
        self.assertFalse(r["actions"])
        self.assertEqual(r["effectiveness_recorded"], 0)

    def test_partial_quarantine_records_only_verified_moves(self):
        tools = self.root / "bin"
        tools.mkdir()
        for i in range(2):
            (tools / str(i)).symlink_to("missing")
        with patch.multiple(heal, LOCAL_BIN=str(tools), QUARANTINE_DIR=str(self.root / "holding")), \
             patch.object(heal, "capture_effect_metrics", return_value={}), \
             patch("sys_optimizer.storage._crosscheck_postcheck", side_effect=[{"ok": True}, {"ok": False}]):
            r = heal.run_self_heal({}, {}, self.db, rule_filter="broken_local_bin_symlinks")
        self.assertEqual(r["actions"], ["quarantined_1_links"])
        self.assertEqual(heal.collect_effectiveness(self.db)["entries"][0]["action"], "quarantine_1_links")
        self.assertEqual(r["results"][0]["status"], "partial")

    def test_unavailable_samples_do_not_become_zero(self):
        with patch("sys_optimizer.storage.collect_cache_sizes", return_value={}):
            before = heal.capture_effect_metrics({})
        for field in ["swap_used_bytes", "cpu_load", "reclaimable_bytes"]:
            self.assertIsNone(before[field])
        after = heal.capture_effect_metrics({"memory": {"swap_used_bytes": 12}, "cpu": {"load_1m": 2}}, 100)
        heal.record_effectiveness(self.db, "check", "test", before, after, 10)
        summary = heal.collect_effectiveness(self.db)["entries"][0]["delta_summary"]
        for label in ("swap", "load", "reclaimable"):
            self.assertIn(label + ":n/a", summary)

    def test_real_zero_observations_still_count(self):
        before = heal.capture_effect_metrics({"memory": {"swap_used_bytes": 0}, "cpu": {"load_1m": 0}}, 0)
        after = heal.capture_effect_metrics({"memory": {"swap_used_bytes": 12}, "cpu": {"load_1m": 2}}, 100)
        heal.record_effectiveness(self.db, "check", "test", before, after, 10)
        summary = heal.collect_effectiveness(self.db)["entries"][0]["delta_summary"]
        for part in ("swap:+12B", "load:+2.00", "reclaimable:+100B"):
            self.assertIn(part, summary)

    def test_unverified_signal_counts_for_cooldown_only(self):
        result = dict(candidates=[{}], actions=["sigterm_1_orphans"], messages=[], killed=0, signaled=1)
        with patch.object(heal, "perform_orphan_sweep", return_value=result) as sweep:
            for expected in ("unverified", "unverified", "unverified", "circuit_open"):
                r = heal.run_self_heal({}, {}, self.db, rule_filter="orphan_process_sweep", confirm_orphans=True)
                self.assertEqual(r["results"][0]["status"], expected)
                self.assertEqual(r["effectiveness_recorded"], 0)
        self.assertEqual(sweep.call_count, 3)
        self.assertFalse(heal.collect_effectiveness(self.db)["entries"])

    def test_mixed_process_outcomes_are_partial(self):
        result = dict(candidates=[{}, {}], actions=["killed_1_orphans", "sigterm_1_orphans"],
                      messages=[], killed=1, signaled=1)
        with patch.object(heal, "perform_orphan_sweep", return_value=result):
            r = heal.run_self_heal({}, {}, self.db, rule_filter="orphan_process_sweep", confirm_orphans=True)
        self.assertEqual(r["results"][0]["status"], "partial")
        self.assertEqual(r["effectiveness_recorded"], 0)
        row = self.db.execute("SELECT status, action FROM cleanup_events").fetchone()
        self.assertEqual(tuple(row), ("partial", "killed_1_orphans,sigterm_1_orphans"))

    def test_writer_contention_blocks_action(self):
        peer = core.open_writer_db(str(self.root / "history.db"))
        self.addCleanup(peer.close)
        peer.execute("BEGIN IMMEDIATE")
        self.db.execute("PRAGMA busy_timeout = 1")
        r, action = self.cleanup_attempt()
        action.assert_not_called()
        self.assertEqual(r["results"][0]["status"], "history_unavailable")

    def test_legacy_fallbacks_are_not_observations(self):
        effect = heal.capture_effect_metrics({
            "memory": {"swap_used_bytes": 0, "swap_used_acquired": False,
                       "free_pct": -1, "vm_pressure_level": -1},
            "cpu": {"load_1m": 0.0, "load_avg_acquired": False},
        }, 0)
        for key in ("swap_used_bytes", "free_pct", "vm_pressure", "cpu_load"):
            self.assertIsNone(effect[key])

    def test_swap_zero_requires_real_counter(self):
        from sys_optimizer import telemetry
        for line, valid in (("total = 128M used = 0.00M free = 128M", True),
                            ("total = 128M used = unknown", False), ("", False)):
            output = "\n".join(["boot", line, "1024", "8", "4", "4", "{ 1 2 3 }", "44", "1"])
            with patch.object(telemetry, "run_cmd", return_value=(0, output, "")):
                sample = telemetry._collect_sysctl()
            self.assertEqual(sample["swap_used_bytes"], 0)
            self.assertIs(sample["swap_used_acquired"], valid)
