import os
import unittest
from unittest.mock import patch

from sys_optimizer import core, resources, self_heal


class OrphanApproval(unittest.TestCase):
    def test_only_a_target_executable_is_eligible(self):
        def matches(cmd):
            proc = dict(pid=999999, ppid=1, cpu_pct=0.1, etime_seconds=3600, comm=cmd)
            return resources.find_orphan_candidates([proc])
        self.assertTrue(matches("/tool/chrome-headless-shell --headless"))
        for cmd in ("/bin/sh /tool/chrome-headless-shell",
                    "/Applications/Codex.app/Contents/Helpers/chrome-headless-shell",
                    "/Applications/ChatGPT.app/Contents/Helpers/chrome-headless-shell",
                    "/System/Library/chrome-headless-shell", "/tool/chrome-headless-shell-backup",
                    "/tool/chrome-headless-shell --user-data-dir=/tmp/.codex/foo"):
            with self.subTest(cmd=cmd):
                self.assertFalse(matches(cmd))

    def test_broad_request_is_never_approval_to_signal(self):
        db = core.open_writer_db(":memory:")
        self.addCleanup(db.close)
        for confirm, dry, preview in ((False, False, True), (True, True, True), (True, False, False)):
            with patch.object(self_heal, "perform_orphan_sweep",
                              return_value=dict(candidates=[{}], actions=[], messages=[])) as sweep, \
                 patch.object(self_heal, "capture_effect_metrics", return_value={}):
                outcome = self_heal.run_self_heal({}, {}, conn=db, dry_run=dry,
                    rule_filter="orphan_process_sweep", confirm_orphans=confirm)
            self.assertIs(sweep.call_args.kwargs["dry_run"], preview)
            self.assertNotEqual(outcome["results"][0]["status"], "applied")

    def test_reused_pid_is_rejected(self):
        command = "/tool/chrome-headless-shell"
        candidate = dict(pid=999999, command=command, start_ticks=123)
        with patch.object(resources, "run_cmd", return_value=(0, "999999 1 0.1 01:00:00 "+command, "")), \
             patch.object(resources, "get_proc_rusage", return_value={"proc_start_abstime":456}):
            ok, _ = resources._revalidate_orphan_identity(candidate, 1800)
        self.assertFalse(ok)
