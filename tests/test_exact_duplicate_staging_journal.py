"""Temporary generated files only. Exercise both sides of write-ahead staging."""
import json
import os
from pathlib import Path
import sys
from unittest import mock
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from sys_optimizer import cli, core, hardening, perf_plus as pp
import test_duplicate_similarity_policy as similarity_fixtures


class ExactDuplicateJournal(unittest.TestCase):
    def setUp(self):
        compat = mock.patch.object(hardening, "macos_compatibility", return_value={"supported": True})
        compat.start(); self.addCleanup(compat.stop)  # synthetic supported-platform control
        self.fixture = similarity_fixtures.SimilarityPolicy()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        f = self.fixture
        self.original = f.write("Downloads/dupe.png", similarity_fixtures.solid_rgb_png(90))
        self.keeper = f.write("Documents/keep.png", similarity_fixtures.solid_rgb_png(90))
        self.undo = f.home/".local"/"share"/"sys-optimizer"/"dev-cache-undo"
        self.undo.parent.mkdir(parents=True)
        self.trash = f.home/".Trash"; self.pending = self.undo/pp.DUP_STAGE_PENDING

    def cycle(self):
        return pp.dup_clean_cycle(now=self.fixture.now,cfg={},home=str(self.fixture.home),
            state_path=str(self.fixture.state),trash_dir=str(self.trash),undo_dir=str(self.undo),
            dhash_fn=lambda _:0,dims_fn=lambda _:(32,32))

    def recover(self, dry=False):
        return pp.recover_pending_dup_stage(str(self.undo), str(self.fixture.home), str(self.trash), dry_run=dry)

    def assert_one_verified_fixture_stage(self, result, rename, undo_dir):
        # An OK journal can contain only skips; success here requires a data move.
        self.assertTrue(result["journal_complete"])
        self.assertEqual(len(result.get("moved", [])), 1, result)
        row, = result["moved"]
        batch = result["undo_batch"]
        slot = batch.removeprefix("dup-undo-").removesuffix(".json")
        staged = self.trash / slot / ("0-" + self.original.name)
        expected_paths = (str(self.original), str(staged))
        rename.assert_called_once()
        self.assertEqual(rename.call_args.args, expected_paths)
        self.assertEqual((row["from"], row["to"]), expected_paths)
        self.assertEqual(row["postcheck"], {"ok": True, "restored": False})
        self.assertFalse(self.original.exists())
        self.assertEqual(staged.read_bytes(), self.keeper.read_bytes())
        size = len(self.keeper.read_bytes())
        self.assertEqual((result["staged_bytes"], result["committed_staged_bytes"],
                          result["freed_bytes"]), (size, size, 0))
        manifest = Path(result["undo_manifest"])
        self.assertEqual(manifest, undo_dir / batch)
        receipt = json.loads(manifest.read_text())
        self.assertEqual(receipt["stage_status"], "verified")
        self.assertEqual(receipt["moved"], [row])
        self.assertEqual(receipt["restore_expected"], {"0": row["file_identity"]})
        return manifest, staged

    def fail_at_final(self):
        write = pp._write_cache_undo
        def fail(path, data):
            if data.get("stage_status") == "verified":
                raise OSError("fixture: final journal disk full")
            return write(path, data)
        with mock.patch.object(pp, "_write_cache_undo", side_effect=fail):
            result = self.cycle()
        self.assertFalse(result["ok"]); self.assertEqual(result["reason"], "final_journal_unconfirmed")
        self.assertEqual(result["staged_bytes"], len(self.keeper.read_bytes()))  # observed
        self.assertEqual(result["committed_staged_bytes"], 0)
        self.assertFalse(result["journal_complete"])
        self.assertNotIn("undo_manifest", result)
        self.assertTrue(self.pending.is_file()); self.assertFalse(self.original.exists())
        return json.loads(self.pending.read_text())

    def test_initial_undo_directory_or_first_write_unavailable_moves_nothing(self):
        self.undo.write_text("keep me")
        out = self.cycle()
        self.assertFalse(out["ok"]); self.assertEqual(out["reason"], "stage_journal_prepare_failed")
        self.assertTrue(self.original.is_file()); self.assertEqual(self.undo.read_text(), "keep me")
        self.undo.unlink()
        with mock.patch.object(pp, "_create_dup_intent", side_effect=OSError("disk full")):
            again = self.cycle()
        self.assertFalse(again["ok"]); self.assertTrue(self.original.is_file())
        self.assertFalse(any(p.is_file() for p in self.trash.rglob("*")))

    def test_durable_intent_precedes_move_and_exact_completed_manifest_can_undo(self):
        rename = pp._rename_dup_restore_exclusive
        def observed(src, dst, **kw):
            if src == str(self.original):
                before = json.loads(self.pending.read_text())
                self.assertEqual(before["stage_status"], "prepared")
                first = before["planned"][0]
                self.assertEqual(first["to"], dst); self.assertEqual(first["from"], src)
                self.assertEqual(first["file_identity"], list(pp._path_identity(src)))
                self.assertEqual(first["sha256"], pp._sha256_file(src))
            return rename(src,dst,**kw)
        with mock.patch.object(pp, "_rename_dup_restore_exclusive", side_effect=observed) as forward:
            out = self.cycle()
        self.assertTrue(out["ok"]); self.assertFalse(self.pending.exists())
        self.assertEqual(self.recover()["reason"], "no_pending")
        manifest, staged = self.assert_one_verified_fixture_stage(out, forward, self.undo)
        with mock.patch.object(pp, "_rename_dup_restore_exclusive", wraps=rename) as reverse:
            restored = pp.restore_dup_manifest(str(manifest), home=str(self.fixture.home))
        self.assertTrue(restored["ok"])
        reverse.assert_called_once()
        self.assertEqual(reverse.call_args.args, (str(staged), str(self.original)))
        self.assertEqual(restored["actions"], ["dup_restore:1files"])
        self.assertFalse(staged.exists())
        self.assertEqual(self.original.read_bytes(), self.keeper.read_bytes())
        confirmation = json.loads(manifest.read_text())["selected_undo"]
        self.assertEqual((confirmation["state"], confirmation["confirmed_at_original"]), ("complete", 1))

    def test_final_write_failure_preview_and_recovery_retry_without_overwriting(self):
        initial = self.fail_at_final()
        dest = Path(initial["planned"][0]["to"]); self.assertTrue(dest.is_file())
        self.assertTrue(self.recover(dry=True)["ok"])
        self.assertFalse(self.original.exists()); self.assertTrue(self.pending.exists())
        self.original.write_text("new independent original")
        blocked = self.recover()
        self.assertFalse(blocked["ok"]); self.assertGreater(blocked["unresolved"], 0)
        self.assertEqual(self.original.read_text(), "new independent original")
        self.assertTrue(dest.exists()); self.assertTrue(self.pending.exists())
        self.original.rename(self.fixture.base/"preserved-new-original")
        done = self.recover()
        self.assertTrue(done["ok"]); self.assertEqual(done["changed"], 1)
        self.assertFalse(self.pending.exists()); self.assertFalse(dest.exists())
        self.assertEqual(self.original.read_bytes(), self.keeper.read_bytes())
        self.assertEqual(self.recover()["reason"], "no_pending")

    def test_late_stage_conflict_is_not_overwritten(self):
        rename = pp._rename_dup_restore_exclusive
        def race(src,dst,**kw):
            if src == str(self.original):
                Path(dst).write_text("independent late arrival")
            return rename(src,dst,**kw)
        with mock.patch.object(pp, "_rename_dup_restore_exclusive", side_effect=race):
            out = self.cycle()
        self.assertTrue(out["ok"]); self.assertEqual(out["moved"], [])
        self.assertEqual(out["crosscheck_skips"][0]["reason"], "trash_destination_occupied")
        self.assertEqual(self.original.read_bytes(), self.keeper.read_bytes())
        self.assertEqual(next(p for p in self.trash.rglob("*") if p.is_file()).read_text(),"independent late arrival")

    def test_replaced_staged_file_or_malformed_marker_cannot_be_adopted(self):
        record = self.fail_at_final()
        dest = Path(record["planned"][0]["to"])
        newer = self.fixture.base/"newfile"; newer.write_bytes(self.keeper.read_bytes()); newer.replace(dest)
        self.assertFalse(self.recover()["ok"])
        self.assertFalse(self.original.exists()); self.assertTrue(dest.is_file())
        self.pending.write_text("{}")
        self.assertFalse(self.recover()["ok"]); self.assertTrue(self.pending.exists())

    def test_startup_inactive_journal_preserves_pause_and_default_safe_retry(self):
        self.fail_at_final()
        recover = pp.recover_pending_dup_stage
        def local(dry_run=False, cfg=None):
            return recover(str(self.undo), str(self.fixture.home), str(self.trash), dry_run=dry_run, cfg=cfg)
        with mock.patch.object(hardening, "journal_recover", return_value={"status":"no_journal","recovered":0,"unresolved":0}), \
                mock.patch.object(pp, "recover_pending_dup_stage", side_effect=local), \
                mock.patch.object(core, "destructive_blocked_reason", return_value="emergency_stop"):
            out = cli._startup_journal_recovery({})
        self.assertGreater(out["unresolved"], 0); self.assertFalse(self.original.exists())
        with mock.patch.object(hardening, "journal_recover", return_value={"status":"no_journal","recovered":0,"unresolved":0}), \
                mock.patch.object(pp, "recover_pending_dup_stage", side_effect=local), \
                mock.patch.object(core, "destructive_blocked_reason", return_value=None):
            resolved = cli._startup_journal_recovery({})
        self.assertEqual(resolved["unresolved"],0); self.assertEqual(resolved["recovered"],1)
        self.assertTrue(self.original.is_file())

    def test_pending_recovery_rejects_changed_path_and_fresh_emergency(self):
        record = self.fail_at_final()
        dest = Path(record["planned"][0]["to"])
        with mock.patch.object(pp, "_destructive_blocked", return_value="emergency_stop"):
            self.assertFalse(self.recover()["ok"])
        self.assertTrue(dest.exists()); self.assertFalse(self.original.exists())
        outside = self.fixture.base/"out-of-scope"
        record["planned"][0]["from"] = str(outside)
        self.pending.write_text(json.dumps(record))
        self.assertFalse(self.recover()["ok"]); self.assertTrue(dest.exists()); self.assertFalse(outside.exists())

    def test_final_manifest_keeps_an_occupied_original_retryable(self):
        result = self.cycle(); self.assertTrue(result["journal_complete"])
        self.original.write_text("new independent contents")
        r = pp.restore_dup_manifest(result["undo_manifest"],home=str(self.fixture.home))
        self.assertFalse(r["ok"]); self.assertGreater(r["pending"], 0)
        self.assertEqual(self.original.read_text(), "new independent contents")
        self.original.rename(self.fixture.base/"saved-external-original")
        self.assertTrue(pp.restore_dup_manifest(result["undo_manifest"],home=str(self.fixture.home))["ok"])
        self.assertEqual(self.original.read_bytes(), self.keeper.read_bytes())

    def test_final_publication_barrier_failure_keeps_discoverable_intent_and_reconciles(self):
        sync = pp._fsync_folder
        def fail_when_final_link_exists(folder):
            if str(folder) == str(self.undo) and list(self.undo.glob("dup-undo-Orbit-dup-*.json")):
                raise OSError("fixture: archive entry not durably synced")
            return sync(folder)
        with mock.patch.object(pp, "_fsync_folder", side_effect=fail_when_final_link_exists):
            out = self.cycle()
        self.assertFalse(out["ok"]); self.assertFalse(out["journal_complete"])
        self.assertTrue(self.pending.is_file()); self.assertFalse(self.original.exists())
        final, = self.undo.glob("dup-undo-Orbit-dup-*.json")
        self.assertTrue(os.path.samefile(self.pending, final))
        recovered = self.recover()
        self.assertTrue(recovered["ok"]); self.assertEqual(recovered["reason"], "stage_commit_reconciled")
        self.assertEqual(recovered["changed"], 0); self.assertFalse(self.pending.exists())
        self.assertTrue(final.is_file()); self.assertFalse(self.original.exists())
        self.assertTrue(pp.restore_dup_manifest(str(final),home=str(self.fixture.home))["ok"])
        self.assertEqual(self.original.read_bytes(), self.keeper.read_bytes())

    def test_unsynced_original_or_trash_parent_cannot_publish_and_recovery_must_sync(self):
        sync = pp._fsync_folder
        def fail_source_parent(folder):
            if str(folder) == str(self.original.parent):
                raise OSError("fixture: original parent not durably synced")
            return sync(folder)
        with mock.patch.object(pp, "_fsync_folder", side_effect=fail_source_parent):
            out = self.cycle()
            self.assertFalse(out["ok"]); self.assertFalse(self.original.exists())
            self.assertTrue(self.pending.exists()); self.assertFalse(list(self.undo.glob("dup-undo-*.json")))
            recovery = self.recover()
            self.assertFalse(recovery["ok"]); self.assertTrue(self.original.exists())
            self.assertTrue(self.pending.exists())
        calls = []
        def audit(folder):
            calls.append(str(folder)); return sync(folder)
        with mock.patch.object(pp, "_fsync_folder", side_effect=audit):
            self.assertEqual(self.recover()["reason"], "stage_recovered")
        self.assertIn(str(self.original.parent), calls); self.assertIn(str(self.trash), calls)
        self.assertTrue(any(Path(p).parent == self.trash for p in calls))

    def test_failed_stale_marker_retirement_does_not_reclassify_durable_commit(self):
        unlink = os.unlink
        def block_one(path, *args, **kw):
            if str(path) == str(self.pending):
                raise OSError("fixture: delayed retirement")
            return unlink(path, *args, **kw)
        with mock.patch.object(os, "unlink", side_effect=block_one):
            out = self.cycle()
        self.assertTrue(out["journal_complete"]); self.assertFalse(out["marker_cleanup_verified"])
        self.assertTrue(self.pending.exists()); self.assertFalse(self.original.exists())
        self.assertEqual(self.recover()["reason"], "stage_commit_reconciled")
        self.assertFalse(self.original.exists()); self.assertTrue(Path(out["undo_manifest"]).is_file())

    def test_new_undo_tree_and_trash_links_are_synced_before_data_move(self):
        sync, rename = pp._fsync_folder, pp._rename_dup_restore_exclusive
        synced = []
        def note(path):
            sync(path)
            synced.append(Path(path))
        def check(src, dst, **kw):
            if src == str(self.original):
                self.assertIn(self.undo.parent, synced)  # new missing undo ancestor
                self.assertIn(self.fixture.base, synced)  # contains the new Trash and first undo component
                self.assertIn(self.trash, synced)  # contains private slot
            return rename(src, dst, **kw)
        self.undo = self.fixture.base/"nested"/"second"/"journal"
        with (mock.patch.object(pp, "_fsync_folder", side_effect=note),
              mock.patch.object(pp, "_rename_dup_restore_exclusive", side_effect=check) as forward):
            out = pp.dup_clean_cycle(now=self.fixture.now, cfg={}, home=str(self.fixture.home),
                state_path=str(self.fixture.state), trash_dir=str(self.trash), undo_dir=str(self.undo),
                dhash_fn=lambda _:0, dims_fn=lambda _:(32,32))
        self.assertTrue(out["ok"])
        self.assert_one_verified_fixture_stage(out, forward, self.undo)

    def test_uncertain_final_link_does_not_retire_if_live_outcomes_changed(self):
        sync = pp._fsync_folder
        def fail_after_link(path):
            if str(path) == str(self.undo) and list(self.undo.glob("dup-undo-Orbit-dup-*.json")):
                raise OSError("fixture: final sync unconfirmed")
            return sync(path)
        with mock.patch.object(pp,"_fsync_folder",side_effect=fail_after_link):
            self.assertFalse(self.cycle()["ok"])
        staged = Path(json.loads(self.pending.read_text())["moved"][0]["to"])
        self.original.write_text("new file")
        staged.write_text("new contents in staged path")
        out = self.recover()
        self.assertFalse(out["ok"]); self.assertEqual(out["reason"], "stage_commit_data_unverified")
        self.assertTrue(self.pending.exists())
        self.assertEqual(self.original.read_text(),"new file"); self.assertEqual(staged.read_text(),"new contents in staged path")

    def test_unsupported_or_unknown_platform_never_mutates_a_pending_stage(self):
        prepared = self.fail_at_final()
        staged = Path(prepared["planned"][0]["to"])
        for support in (False, None, "yes"):
            with self.subTest(supported=support), mock.patch.object(
                    hardening,"macos_compatibility",return_value={"supported":support}):
                self.assertTrue(self.recover(dry=True)["ok"])
                res = self.recover()
                self.assertFalse(res["ok"]); self.assertEqual(res["reason"],"stage_recovery_paused")
                self.assertTrue(staged.is_file()); self.assertTrue(self.pending.is_file())
                self.assertFalse(self.original.exists())
        self.assertTrue(self.recover()["ok"])

    def test_retry_resyncs_already_present_ancestor_after_failed_prior_metadata_flush(self):
        anchor, undo = self.fixture.base, self.fixture.base/"nested"/"undo"
        def attempt():
            return pp.dup_clean_cycle(now=self.fixture.now, cfg={}, home=str(self.fixture.home),
                state_path=str(self.fixture.state), trash_dir=str(self.trash), undo_dir=str(undo),
                dhash_fn=lambda _:0, dims_fn=lambda _:(32,32))
        sync, rename = pp._fsync_folder, pp._rename_dup_restore_exclusive
        failed_flushes = []
        def persistent_failure(path):
            if Path(path) == anchor/"nested":
                failed_flushes.append(Path(path))
                raise OSError("fixture: underlying metadata barrier continues failing")
            return sync(path)
        with (mock.patch.object(pp, "_fsync_folder", side_effect=persistent_failure),
              mock.patch.object(pp, "_rename_dup_restore_exclusive", wraps=rename) as blocked):
            self.assertFalse(attempt()["ok"]); self.assertTrue(undo.is_dir())
            self.assertFalse(attempt()["ok"]); self.assertTrue(self.original.is_file())
        self.assertEqual(failed_flushes, [anchor/"nested"] * 2)
        blocked.assert_not_called()

        confirmed_flushes = []
        def note_flush(path):
            sync(path)
            confirmed_flushes.append(Path(path))
        def rename_after_flush(src, dst, **kw):
            self.assertIn(anchor/"nested", confirmed_flushes)
            return rename(src, dst, **kw)
        with (mock.patch.object(pp, "_fsync_folder", side_effect=note_flush),
              mock.patch.object(pp, "_rename_dup_restore_exclusive", side_effect=rename_after_flush) as forward):
            out = attempt()
        self.assertTrue(out["ok"])
        self.assert_one_verified_fixture_stage(out, forward, undo)

    def test_uncertain_link_must_account_for_every_planned_item(self):
        sync = pp._fsync_folder
        def interrupt(path):
            if Path(path) == self.undo and list(self.undo.glob("dup-undo-Orbit-dup-*.json")):
                raise OSError("fixture: final link not yet confirmed")
            return sync(path)
        with mock.patch.object(pp,"_fsync_folder",side_effect=interrupt):
            self.assertFalse(self.cycle()["ok"])
        record = json.loads(self.pending.read_text())
        record["moved"] = []; record["restore_expected"] = {}
        self.pending.write_text(json.dumps(record))  # same inode as archive; emulate incomplete receipt
        result = self.recover()
        self.assertFalse(result["ok"]); self.assertEqual(result["reason"],"stage_commit_data_unverified")
        self.assertTrue(self.pending.exists()); self.assertFalse(self.original.exists())
