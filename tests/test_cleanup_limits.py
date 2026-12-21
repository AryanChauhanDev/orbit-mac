import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from sys_optimizer import storage


class CleanupLimits(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.now = int(time.time())

    def fixture(self, name, size=64):
        path = self.root / name
        path.write_bytes(b"x" * size)
        old = self.now - 200000
        os.utime(path, (old, old))
        return path

    def test_first_item_obeys_budget(self):
        path = self.fixture("old.tmp")
        result = storage.run_autonomous_housekeeping(
            allowlist=(str(self.root),), cfg={"ORBIT_CLEANUP_MAX_BYTES": 32})
        self.assertEqual(result["files_deleted"], 0)
        self.assertTrue(path.exists())

    def test_recursive_budget_and_partial_scan(self):
        for i in range(5):
            self.fixture(f"{i}.tmp")
        with patch.object(storage, "_batch_open_paths", side_effect=set):
            result = storage.run_autonomous_housekeeping(
                allowlist=(), include_dev_caches=True,
                dev_cache_specs=((str(self.root), 1, "test"),),
                cfg={"ORBIT_CLEANUP_MAX_FILES": 1})
        self.assertEqual(result["files_deleted"], 0)
        self.assertEqual(result["skipped_reasons"].get("in_use"), 5)

    def test_replacement_survives(self):
        path = self.fixture("old.tmp")
        gate = storage._crosscheck_gate

        def replace(*args, **kwargs):
            checked = gate(*args, **kwargs)
            self.assertTrue(checked["ok"], checked)
            self.fixture("new.tmp").replace(path)
            return checked

        with patch.object(storage, "_crosscheck_gate", replace):
            removed, _ = storage._gated_remove(str(path))
        self.assertFalse(removed)
        self.assertTrue(path.exists())

    def test_linked_log_untouched(self):
        file = self.fixture("data", storage._LAUNCHD_STDERR_MAX_BYTES + 1)
        log = self.root / "stderr.log"
        os.link(file, log)
        self.assertFalse(storage._rotate_launchd_stderr_log(str(log))["rotated"])
        self.assertEqual(file.stat().st_size, storage._LAUNCHD_STDERR_MAX_BYTES + 1)

    def test_rotation_respects_budget_and_preserves_exact_tail(self):
        log = self.root / "active.log"
        log.write_bytes(b"0123456789")
        for dry in (True, False):
            result = storage._rotate_owned_log(str(log), 8, 4, dry_run=dry, byte_limit=5)
            self.assertFalse(result.get("eligible") or result["rotated"])
            self.assertEqual(log.read_bytes(), b"0123456789")
        result = storage._rotate_owned_log(str(log), 8, 4, byte_limit=6)
        self.assertTrue(result["rotated"])
        self.assertEqual(log.read_bytes(), b"6789")

    def test_recursive_file_cap(self):
        for i in range(3):
            self.fixture(f"{i}.tmp")
        result = storage.run_autonomous_housekeeping(
            allowlist=(), include_dev_caches=True,
            dev_cache_specs=((str(self.root), 1, "test"),),
            cfg={"ORBIT_CLEANUP_MAX_FILES": 1})
        self.assertEqual(result["files_deleted"], 1)
        self.assertEqual(len(list(self.root.iterdir())), 2)

    def test_receipt_failure_preserves_caller_transaction(self):
        from sys_optimizer import core
        db = core.open_writer_db(str(self.root / "metrics.db"))
        self.addCleanup(db.close)
        db.execute("CREATE TRIGGER reject_event BEFORE INSERT ON cleanup_events "
                   "BEGIN SELECT RAISE(FAIL, 'simulated write failure'); END")
        core.set_cached(db, "caller", 3600, 42)
        result = storage.run_autonomous_housekeeping(allowlist=(), rw_conn=db)
        self.assertFalse(result["ok"])
        self.assertEqual(result["receipt_status"], "failed")
        self.assertTrue(db.in_transaction)
        self.assertEqual(core.get_cached(db, "caller"), 42)
        self.assertIsNone(core.get_cached(db, "orbit_step2_last_cleanup_epoch"))

    def test_lima_cleanup_requires_evidence_for_every_process(self):
        stopped = (1, "", "FATA[0000] colima is not running")
        absent = (1, "", "")
        failed = (124, "", "timeout")
        for replies, expected in (([failed], False), ([stopped, failed], False),
                                  ([stopped, absent, failed], False),
                                  ([stopped, absent, absent], True)):
            with patch.dict(os.environ, {}, clear=True), patch.object(storage, "run_cmd", side_effect=replies):
                self.assertIs(storage._lima_cleanup_allowed(), expected)

    def test_tree_with_linked_file_cannot_be_removed(self):
        tree = self.root / "old"
        tree.mkdir()
        other = self.fixture("unrelated.tmp")
        os.link(other, tree / "hardlink")
        self.assertEqual(storage._gate_tree_reason(str(tree), self.now), "tree_contains_multilink")
        self.assertTrue(other.exists())
