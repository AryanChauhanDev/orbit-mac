"""v2.5 universal cross-check gate coverage.

Every AUTO destructive site in storage/self_heal/resources/dev_env/
backup must route through perf_plus.crosscheck_removal (via
storage._gated_remove), identity re-validation (kills, symlinks), or
be a documented own-artifact/in-place exemption. The AST coverage
test at the bottom fails if a new ungated rmtree/unlink/SIGTERM site
appears in any of the five modules.
"""
import ast
import json
import os
import shutil
import signal
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))
from sys_optimizer import backup, core, dev_env, perf_plus, resources, self_heal, storage

SRC = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src", "sys_optimizer"))


class GateBase(unittest.TestCase):
    def setUp(self):
        self.td = tempfile.mkdtemp(prefix="orbit_gate_")
        self.now = time.time()

    def tearDown(self):
        shutil.rmtree(self.td, ignore_errors=True)

    def mkfile(self, rel, data=b"x" * 64, age=7200):
        path = os.path.join(self.td, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(data)
        t = self.now - age
        os.utime(path, (t, t))
        return path

    def age_tree(self, root, age=7200):
        t = self.now - age
        for cur, dirs, files in os.walk(root):
            for name in files + dirs:
                os.utime(os.path.join(cur, name), (t, t))
        os.utime(root, (t, t))


class TestStorageGate(GateBase):
    def test_directory_scan_error_blocks_removal_even_with_confirmation(self):
        root = os.path.dirname(self.mkfile("cache/private/old.bin"))
        self.age_tree(root)

        def incomplete_walk(path, *, followlinks, onerror=None):
            self.assertFalse(followlinks)
            if onerror is not None:
                onerror(PermissionError("synthetic unreadable cache entry"))
            yield path, [], []

        with mock.patch.object(storage.os, "walk", side_effect=incomplete_walk), \
                mock.patch.object(storage.shutil, "rmtree") as remove:
            ok, reason = storage._gated_remove(root, now=self.now, manual_confirm=True)
        self.assertFalse(ok)
        self.assertEqual(reason, "tree_scan_failed")
        remove.assert_not_called()
        self.assertTrue(os.path.isdir(root))

    def test_safe_file_proceeds_and_gate_invoked(self):
        p = self.mkfile("cache/old.bin")
        with mock.patch.object(perf_plus, "crosscheck_removal",
                               wraps=perf_plus.crosscheck_removal) as gate:
            ok, reason = storage._gated_remove(p, expected_size=64, now=self.now)
        self.assertTrue(ok, reason)
        self.assertFalse(os.path.exists(p))
        gate.assert_called_once()
        self.assertEqual(gate.call_args.kwargs["scope"], "cache")

    def test_protected_paths_blocked(self):
        for rel in ("Documents/old.bin", "backups/old.bin", "Thing.app/old.bin"):
            p = self.mkfile(rel)
            ok, reason = storage._gated_remove(p, now=self.now)
            self.assertFalse(ok, rel)
            self.assertTrue(reason.startswith("protected:"), (rel, reason))
            self.assertTrue(os.path.exists(p))
        ok, reason = storage._gated_remove("/usr/bin/old", now=self.now)
        self.assertFalse(ok)
        self.assertEqual(reason, "protected:system_path")

    def test_recently_modified_blocked_manual_bypasses_recent_only(self):
        p = self.mkfile("cache/fresh.bin", age=60)
        ok, reason = storage._gated_remove(p, now=self.now)
        self.assertFalse(ok)
        self.assertEqual(reason, "recently_modified")
        self.assertTrue(os.path.exists(p))
        # approval/user-confirmed: recent bypassed, removal proceeds
        ok, reason = storage._gated_remove(p, now=self.now, manual_confirm=True)
        self.assertTrue(ok, reason)
        # but manual_confirm never bypasses protected
        q = self.mkfile("Documents/fresh.bin", age=60)
        ok, reason = storage._gated_remove(q, now=self.now, manual_confirm=True)
        self.assertFalse(ok)
        self.assertTrue(reason.startswith("protected:"))
        self.assertTrue(os.path.exists(q))

    def test_open_file_blocked(self):
        p = self.mkfile("cache/open.bin")
        ok, reason = storage._gated_remove(p, now=self.now, open_paths={p})
        self.assertFalse(ok)
        self.assertEqual(reason, "open_by_process")
        self.assertTrue(os.path.exists(p))
        # manual confirm does not bypass in-use either
        ok, reason = storage._gated_remove(
            p, now=self.now, open_paths={p}, manual_confirm=True)
        self.assertFalse(ok)
        self.assertEqual(reason, "open_by_process")

    def test_identity_size_mismatch_and_symlink_blocked(self):
        p = self.mkfile("cache/sized.bin")
        ok, reason = storage._gated_remove(p, expected_size=999, now=self.now)
        self.assertFalse(ok)
        self.assertEqual(reason, "identity_size_changed")
        self.assertTrue(os.path.exists(p))
        link = os.path.join(self.td, "cache", "link.bin")
        os.symlink(p, link)
        ok, reason = storage._gated_remove(link, now=self.now)
        self.assertFalse(ok)
        self.assertEqual(reason, "missing_or_symlink")
        self.assertTrue(os.path.lexists(link))

    def test_tree_safe_recent_and_socket_blocked(self):
        safe = os.path.join(self.td, "npx", "pkg")
        self.mkfile("npx/pkg/index.js")
        self.age_tree(safe)
        ok, reason = storage._gated_remove(safe, is_dir=True, now=self.now)
        self.assertTrue(ok, reason)
        self.assertFalse(os.path.exists(safe))

        recent = os.path.join(self.td, "npx", "pkg2")
        self.mkfile("npx/pkg2/old.js")
        self.mkfile("npx/pkg2/fresh.js", age=30)
        self.age_tree(recent)
        os.utime(os.path.join(recent, "fresh.js"), (self.now - 30, self.now - 30))
        ok, reason = storage._gated_remove(recent, is_dir=True, now=self.now)
        self.assertFalse(ok)
        self.assertEqual(reason, "recently_modified_in_tree")
        self.assertTrue(os.path.isdir(recent))

        sock = os.path.join(self.td, "tmp", "lima-x")
        self.mkfile("tmp/lima-x/app.pid")
        self.age_tree(sock)
        ok, reason = storage._gated_remove(sock, is_dir=True, now=self.now)
        self.assertFalse(ok)
        self.assertEqual(reason, "tree_contains_socket_lock_pid")
        self.assertTrue(os.path.isdir(sock))

    def test_gate_error_fails_closed(self):
        p = self.mkfile("cache/err.bin")
        with mock.patch.object(perf_plus, "crosscheck_removal",
                               side_effect=RuntimeError("boom")):
            ok, reason = storage._gated_remove(p, now=self.now)
        self.assertFalse(ok)
        self.assertTrue(reason.startswith("gate_error:"))
        self.assertTrue(os.path.exists(p))

    def test_postcheck_permanent_and_staged(self):
        p = self.mkfile("cache/gone.bin")
        os.unlink(p)
        self.assertTrue(storage._crosscheck_postcheck(p)["ok"])
        keep = self.mkfile("cache/keep.bin")
        self.assertTrue(storage._crosscheck_postcheck(p, keep_path=keep)["ok"])
        self.assertFalse(
            storage._crosscheck_postcheck(p, keep_path=keep + ".missing")["ok"])
        staged = self.mkfile("quarantine/link")
        self.assertTrue(
            storage._crosscheck_postcheck(p, staged_dest=staged)["ok"])

    def test_tool_prune_root_gated(self):
        root = os.path.join(self.td, "uvcache")
        os.makedirs(root)
        with mock.patch.object(storage, "run_cmd", return_value=(0, "", "")) as rc:
            code, reason = storage._gated_tool_prune(
                root, ["uv", "cache", "prune"], 5.0, self.now)
        self.assertEqual((code, reason), (0, None))
        rc.assert_called_once()
        prot = os.path.join(self.td, "Documents", "uvcache")
        os.makedirs(prot)
        with mock.patch.object(storage, "run_cmd") as rc:
            code, reason = storage._gated_tool_prune(
                prot, ["uv", "cache", "prune"], 5.0, self.now)
        self.assertEqual(code, -1)
        self.assertTrue(reason.startswith("protected:"))
        rc.assert_not_called()


class TestHousekeepingGate(GateBase):
    def test_safe_deleted_gate_invoked_open_and_recent_kept(self):
        allow = os.path.join(self.td, "orbit_tmp")
        os.makedirs(allow)
        safe = self.mkfile("orbit_tmp/old.tmp")
        fresh = self.mkfile("orbit_tmp/fresh.tmp", age=60)
        with mock.patch.object(storage, "_crosscheck_gate",
                               wraps=storage._crosscheck_gate) as gate:
            res = storage.run_autonomous_housekeeping(
                allowlist=(allow,), now_epoch=int(self.now))
        self.assertEqual(res["files_deleted"], 1)
        self.assertFalse(os.path.exists(safe))
        self.assertTrue(os.path.exists(fresh))
        gate.assert_called()

    def test_gate_failure_skips_with_reason(self):
        allow = os.path.join(self.td, "orbit_tmp")
        os.makedirs(allow)
        p = self.mkfile("orbit_tmp/old.tmp")
        with mock.patch.object(
                storage, "_crosscheck_gate",
                return_value={"ok": False, "skip_reason": "open_by_process"}):
            res = storage.run_autonomous_housekeeping(
                allowlist=(allow,), now_epoch=int(self.now))
        self.assertEqual(res["files_deleted"], 0)
        self.assertTrue(os.path.exists(p))
        self.assertEqual(res["skipped_reasons"].get("crosscheck_open_by_process"), 1)


class TestHeavyCleanupGate(GateBase):
    def test_heavy_cleanup_preview_is_estimate_not_reclaimed(self):
        home = os.path.join(self.td, "home")
        sample = self.mkfile("home/Library/Logs/app.log", age=10 * 86400)
        with mock.patch.object(storage, "HOME", home):
            res = storage.perform_heavy_cleanup({}, colima_running=True, dry_run=True)
        self.assertTrue(os.path.exists(sample))
        self.assertGreater(res["eligible_bytes"], 0)
        self.assertEqual(res["bytes_reclaimed"], 0)
        self.assertEqual(res["actions"], [])

    def test_heavy_cleanup_gated_paths(self):
        home = os.path.join(self.td, "home")
        old = 10 * 86400
        log = self.mkfile("home/Library/Logs/app.log", age=old)
        npm_log = self.mkfile("home/.npm/_logs/npm.log", age=old)
        pip = self.mkfile("home/Library/Caches/pip/wheel.bin", age=old)
        npx_file = self.mkfile("home/.npm/_npx/pkg/index.js", age=old)
        self.age_tree(os.path.join(home, ".npm", "_npx", "pkg"), age=old)
        protected_log = self.mkfile("home/Library/Logs/Antigravity/keep.log", age=old)
        with mock.patch.object(storage, "HOME", home), \
                mock.patch.object(storage, "_gated_remove",
                                  wraps=storage._gated_remove) as gated:
            res = storage.perform_heavy_cleanup({}, colima_running=True)
        for p in (log, npm_log, pip, npx_file):
            self.assertFalse(os.path.exists(p), p)
        self.assertTrue(os.path.exists(protected_log))
        self.assertGreaterEqual(gated.call_count, 4)
        self.assertGreater(res["bytes_reclaimed"], 0)

    def test_heavy_cleanup_gate_block_keeps_file_and_logs(self):
        home = os.path.join(self.td, "home")
        pip = self.mkfile("home/Library/Caches/pip/wheel.bin", age=10 * 86400)
        with mock.patch.object(storage, "HOME", home), \
                mock.patch.object(storage, "_gated_remove",
                                  return_value=(False, "recently_modified")):
            res = storage.perform_heavy_cleanup({}, colima_running=True)
        self.assertTrue(os.path.exists(pip))
        self.assertTrue(any("cross-check gate: recently_modified" in m
                            for m in res["messages"]))


class TestSelfHealGate(GateBase):
    def test_xcode_approval_prune_gated(self):
        home = os.path.join(self.td, "home")
        dd = os.path.join(home, "Library", "Developer", "Xcode", "DerivedData")
        self.mkfile("home/Library/Developer/Xcode/DerivedData/OldProj/build.o",
                    age=20 * 86400)
        self.age_tree(os.path.join(dd, "OldProj"), age=20 * 86400)
        self.mkfile("home/Library/Developer/Xcode/DerivedData/ActiveProj/build.o",
                    age=20 * 86400)
        self.age_tree(os.path.join(dd, "ActiveProj"), age=20 * 86400)
        fresh = os.path.join(dd, "ActiveProj", "fresh.o")
        with open(fresh, "wb") as fh:
            fh.write(b"y")
        # root stays aged (eligible); only contents are recent
        t = self.now - 20 * 86400
        os.utime(os.path.join(dd, "ActiveProj"), (t, t))
        rec = {"id": 1, "rule_id": "xcode_derived_data_prune",
               "command": "prune", "risk_class": "B", "params": {}}
        with mock.patch.object(self_heal, "HOME", home), \
                mock.patch.object(self_heal, "_check_policy_block", return_value=None), \
                mock.patch.object(self_heal, "capture_effect_metrics", return_value={}), \
                mock.patch.object(self_heal, "record_effectiveness", return_value=True), \
                mock.patch.object(self_heal, "record_cleanup_event"), \
                mock.patch.object(self_heal, "mark_approval_executed"):
            res = self_heal.execute_approved_proposal(object(), rec, {}, {})
        self.assertTrue(res["executed"], res)
        self.assertFalse(os.path.exists(os.path.join(dd, "OldProj")))
        # recent contents inside -> gate blocks despite approval
        self.assertTrue(os.path.isdir(os.path.join(dd, "ActiveProj")))
        self.assertIn("skipped by cross-check gate", res["detail"])

    def test_broken_symlink_quarantine_identity(self):
        local_bin = os.path.join(self.td, "bin")
        quarantine = os.path.join(self.td, "quarantine")
        os.makedirs(local_bin)
        broken = os.path.join(local_bin, "broken-tool")
        os.symlink(os.path.join(self.td, "no-such-target"), broken)
        target = self.mkfile("real-tool")
        valid = os.path.join(local_bin, "valid-tool")
        os.symlink(target, valid)
        db = core.open_writer_db(":memory:")
        self.addCleanup(db.close)
        with mock.patch.object(self_heal, "LOCAL_BIN", local_bin), \
                mock.patch.object(self_heal, "QUARANTINE_DIR", quarantine), \
                mock.patch.object(self_heal, "capture_effect_metrics", return_value={}), \
                mock.patch.object(self_heal, "record_effectiveness", return_value=True):
            res = self_heal.run_self_heal(
                {}, {}, conn=db, rule_filter="broken_local_bin_symlinks")
        self.assertFalse(os.path.lexists(broken))
        self.assertTrue(os.path.lexists(valid))
        self.assertIn("quarantined_1_links", res["actions"])


class TestResourcesKillGate(GateBase):
    CAND = {"pid": 4242, "etime_seconds": 3600, "cpu_pct": 0.0,
            "command": "/x/chrome-headless-shell --headless"}

    def _sweep(self, ps_out, ps_rc=0):
        with mock.patch.object(resources, "find_orphan_candidates",
                               return_value=[dict(self.CAND)]), \
                mock.patch.object(resources, "run_cmd",
                                  return_value=(ps_rc, ps_out, "")), \
                mock.patch.object(resources.os, "kill") as kill:
            kill.side_effect = [None, ProcessLookupError]
            res = resources.perform_orphan_sweep({"ORPHAN_MIN_ETIME": 1800})
        return res, kill

    def test_identity_match_kills(self):
        res, kill = self._sweep(
            "4242 1 0.0 01:00:00 /x/chrome-headless-shell --headless\n")
        self.assertEqual(res["killed"], 1)
        self.assertEqual(kill.call_args_list[0].args, (4242, signal.SIGTERM))
        self.assertEqual(res["skipped"], [])

    def test_identity_mismatch_notify_only(self):
        for ps_out, reason in (
            ("4242 1 0.0 01:00:00 /usr/bin/python3 worker.py\n",
             "identity_command_changed"),
            ("4242 99 0.0 01:00:00 /x/chrome-headless-shell --headless\n",
             "identity_not_orphan"),
            ("4242 1 50.0 01:00:00 /x/chrome-headless-shell --headless\n",
             "identity_no_longer_idle"),
            ("", "identity_unavailable"),
        ):
            res, kill = self._sweep(ps_out, ps_rc=0 if ps_out else 1)
            self.assertEqual(res["killed"], 0, ps_out)
            kill.assert_not_called()
            self.assertEqual(res["skipped"][0]["reason"], reason)
            self.assertTrue(any("Notify-only" in m for m in res["messages"]))

    def test_protected_pid_blocked(self):
        ok, reason = resources._revalidate_orphan_identity(
            {"pid": 1, "command": "x"}, 1800)
        self.assertFalse(ok)
        self.assertEqual(reason, "protected_pid")
        ok, reason = resources._revalidate_orphan_identity(
            {"pid": os.getpid(), "command": "x"}, 1800)
        self.assertFalse(ok)
        self.assertEqual(reason, "protected_pid")


class TestDevEnvGate(GateBase):
    def test_own_artifact_unlink_identity(self):
        run_dir = os.path.join(self.td, "run")
        os.makedirs(run_dir)
        stamp = self.mkfile("run/colima-autostop.stamp", age=5)  # fresh: exempt
        self.assertTrue(dev_env._unlink_own_artifact(
            stamp, allowed_exact=(stamp,)))
        self.assertFalse(os.path.exists(stamp))
        # outside allowed dir / wrong suffix / symlink: blocked
        outside = self.mkfile("elsewhere/x.cmd", age=5)
        self.assertFalse(dev_env._unlink_own_artifact(
            outside, allowed_dir=run_dir, suffix=".cmd"))
        self.assertTrue(os.path.exists(outside))
        target = self.mkfile("run/real.cmd", age=5)
        link = os.path.join(run_dir, "link.cmd")
        os.symlink(target, link)
        self.assertFalse(dev_env._unlink_own_artifact(
            link, allowed_dir=run_dir, suffix=".cmd"))
        self.assertTrue(os.path.lexists(link))
        self.assertTrue(os.path.exists(target))

    def test_dead_cmd_cleanup_and_active_kept(self):
        active_dir = os.path.join(self.td, "colima-active-cmds")
        os.makedirs(active_dir)
        dead = os.path.join(active_dir, "dead.cmd")
        with open(dead, "w") as fh:
            fh.write("999999\nsometime\n1\ndocker build\n")
        malformed = os.path.join(active_dir, "bad.cmd")
        with open(malformed, "w") as fh:
            fh.write("not-a-pid\n")
        alive = os.path.join(active_dir, "alive.cmd")
        with open(alive, "w") as fh:
            fh.write(f"{os.getpid()}\nSTART\n1\ndocker build\n")
        with mock.patch.object(dev_env, "COLIMA_ACTIVE_DIR", active_dir), \
                mock.patch.object(dev_env, "_pid_lstart", return_value="START"):
            res = dev_env.has_active_docker_cmds(cleanup_dead=True)
        self.assertEqual(res["active_count"], 1)
        self.assertFalse(os.path.exists(dead))
        self.assertFalse(os.path.exists(malformed))
        self.assertTrue(os.path.exists(alive))

    def test_watcher_kill_gate(self):
        with mock.patch.object(dev_env, "_is_watcher_alive", return_value=True), \
                mock.patch.object(dev_env, "run_cmd",
                                  return_value=(0, "/bin/colima-autostop-watcher\n", "")):
            ok, reason = dev_env._gate_kill_watcher(4242)
        self.assertTrue(ok, reason)
        with mock.patch.object(dev_env, "_is_watcher_alive", return_value=False):
            ok, reason = dev_env._gate_kill_watcher(4242)
        self.assertFalse(ok)
        self.assertEqual(reason, "identity_not_watcher")
        ok, reason = dev_env._gate_kill_watcher(os.getpid())
        self.assertFalse(ok)
        self.assertEqual(reason, "protected_pid")
        with mock.patch.object(dev_env, "_is_watcher_alive", return_value=True), \
                mock.patch.object(dev_env, "run_cmd", return_value=(
                    0, "Cursor colima-autostop-watcher\n", "")):
            ok, reason = dev_env._gate_kill_watcher(4242)
        self.assertFalse(ok)
        self.assertEqual(reason, "protected_process")


class TestBackupGate(GateBase):
    def _snap(self, backups_dir, name, epoch, age=86400):
        path = os.path.join(backups_dir, name)
        os.makedirs(os.path.join(path, "files"))
        with open(os.path.join(path, "files", "x"), "wb") as fh:
            fh.write(b"data")
        with open(os.path.join(path, "manifest.json"), "w") as fh:
            json.dump({"backup_id": name, "epoch": epoch, "items": []}, fh)
        self.age_tree(path, age=age)
        return path

    def _create(self, backups_dir, max_keep=1):
        src = self.mkfile("srcfile", age=86400)
        with mock.patch.object(backup, "BACKUPS_DIR", backups_dir), \
                mock.patch.object(backup, "_collect_backup_targets",
                                  return_value=[{"name": "x", "path": src,
                                                 "optional": False}]):
            return backup.create_backup(cfg={"MAX_BACKUPS": max_keep})

    def test_retention_prune_gated_safe(self):
        backups_dir = os.path.join(self.td, "backups")
        os.makedirs(backups_dir)
        old = self._snap(backups_dir, "snap-20200101-000000", 1000)
        res = self._create(backups_dir, max_keep=1)
        self.assertTrue(res["ok"])
        self.assertEqual(res["pruned_backups"], 1)
        self.assertEqual(res["prune_skipped"], [])
        self.assertFalse(os.path.exists(old))
        self.assertTrue(os.path.isdir(res["path"]))  # keep copy intact

    def test_retention_prune_recent_and_manifest_mismatch_skipped(self):
        backups_dir = os.path.join(self.td, "backups")
        os.makedirs(backups_dir)
        recent = self._snap(backups_dir, "snap-20200102-000000", 2000, age=60)
        res = self._create(backups_dir, max_keep=1)
        self.assertEqual(res["pruned_backups"], 0)
        self.assertTrue(os.path.isdir(recent))
        self.assertEqual(len(res["prune_skipped"]), 1)

        backups2 = os.path.join(self.td, "backups2")
        os.makedirs(backups2)
        bad = self._snap(backups2, "snap-20200103-000000", 3000)
        with open(os.path.join(bad, "manifest.json"), "w") as fh:
            json.dump({"backup_id": "snap-OTHER", "epoch": 3000, "items": []}, fh)
        self.age_tree(bad)
        # list_backups reports manifest backup_id; dir name differs
        res = self._create(backups2, max_keep=1)
        self.assertTrue(os.path.isdir(bad))
        self.assertEqual(res["prune_skipped"][0]["reason"],
                         "manifest_identity_mismatch")

    def test_rollback_symlink_identity(self):
        snap = os.path.join(self.td, "snap-x")
        os.makedirs(snap)
        dst = os.path.join(self.td, "orbit-link")
        with open(dst, "w") as fh:
            fh.write("regular file, not a symlink")
        manifest = {"backup_id": "snap-x", "created_at": "", "items": [
            {"name": "orbit", "kind": "symlink", "original_path": dst,
             "symlink_target": "/some/target"}]}
        with open(os.path.join(snap, "manifest.json"), "w") as fh:
            json.dump(manifest, fh)
        snaps = [{"backup_id": "snap-x", "path": snap, "created_at": ""}]
        with mock.patch.object(backup, "list_backups", return_value=snaps), \
                mock.patch.object(backup, "_is_allowed_restore_target",
                                  return_value=True), \
                mock.patch.object(backup, "run_cmd", return_value=(0, "", "")):
            res = backup.rollback_backup("snap-x")
            self.assertFalse(res["ok"])
            self.assertTrue(os.path.isfile(dst) and not os.path.islink(dst))
            os.unlink(dst)
            os.symlink("/old/target", dst)
            res = backup.rollback_backup("snap-x")
            self.assertTrue(res["ok"], res)
            self.assertEqual(os.readlink(dst), "/some/target")


class TestCoverageMap(unittest.TestCase):
    """No ungated destructive call may exist in the five modules.
    Allowed enclosing functions are the gated helpers or documented
    identity/exempt sites (see module comments)."""

    ALLOWED = {
        "storage.py": {"_gated_remove"},          # + rmdir exempt below
        "self_heal.py": {"run_self_heal"},        # symlink identity+quarantine
        "resources.py": {"perform_orphan_sweep"},  # identity re-validated
        "dev_env.py": {"_unlink_own_artifact", "perform_colima_idle_check"},
        "backup.py": {"rollback_backup"},         # symlink identity + own tmp
    }

    def _destructive_sites(self, fname):
        tree = ast.parse(Path(SRC, fname).read_text(encoding="utf-8"))
        sites = []

        class Visitor(ast.NodeVisitor):
            def __init__(self):
                self.stack = []

            def visit_FunctionDef(self, node):
                self.stack.append(node.name)
                self.generic_visit(node)
                self.stack.pop()

            def visit_Call(self, node):
                fn = node.func
                if isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Name):
                    mod, attr = fn.value.id, fn.attr
                    if (mod, attr) in (("shutil", "rmtree"), ("os", "unlink"),
                                       ("os", "remove")):
                        sites.append((self.stack[-1] if self.stack else "?",
                                      f"{mod}.{attr}", node.lineno))
                    if (mod, attr) == ("os", "kill") and len(node.args) > 1 \
                            and "SIGTERM" in ast.dump(node.args[1]):
                        sites.append((self.stack[-1] if self.stack else "?",
                                      "os.kill SIGTERM", node.lineno))
                self.generic_visit(node)

        Visitor().visit(tree)
        return sites

    def test_no_ungated_destructive_sites(self):
        for fname, allowed in self.ALLOWED.items():
            for func, call, line in self._destructive_sites(fname):
                self.assertIn(func, allowed,
                              f"{fname}:{line} {call} in {func} is not gated/exempt")

    def test_gate_call_sites_present(self):
        expect = {
            "storage.py": ["_gated_remove(", "_gated_tool_prune(",
                           "crosscheck_removal", "crosscheck_postcheck"],
            "self_heal.py": ["_gated_remove", "_crosscheck_postcheck"],
            "resources.py": ["_revalidate_orphan_identity"],
            "dev_env.py": ["_gate_kill_watcher", "_unlink_own_artifact"],
            "backup.py": ["_gated_remove"],
        }
        for fname, needles in expect.items():
            text = Path(SRC, fname).read_text(encoding="utf-8")
            for needle in needles:
                self.assertIn(needle, text, f"{fname} missing {needle}")
        # both watcher-kill sites gated
        dev = Path(SRC, "dev_env.py").read_text(encoding="utf-8")
        self.assertEqual(dev.count("_gate_kill_watcher(wp)"), 2)
        # exempt sites documented in code
        for fname in self.ALLOWED:
            self.assertIn("exempt", Path(SRC, fname).read_text(encoding="utf-8").lower(),
                          fname)


if __name__ == "__main__":
    unittest.main()
