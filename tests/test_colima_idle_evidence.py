import unittest
from unittest.mock import patch
from sys_optimizer import core, dev_env as dev


class IdleEvidence(unittest.TestCase):
    def check_idle(self, stop, after, observed=True):
        snapshot = dict(running=True, idle_limit=1, governor_colima_observation="reported_running",
                        governor_tracked_commands_observed=True)
        replies = [(0, "colima is running using qemu", ""), (0, "", ""), stop, after]
        with patch.object(core, "destructive_blocked_reason", return_value=None), \
             patch.object(dev, "probe_colima", return_value=snapshot), \
             patch.object(dev, "_acquire_colima_lock", return_value=0), \
             patch.object(dev, "_release_colima_lock"), \
             patch.object(dev, "read_epoch", return_value=1), \
             patch.object(dev, "_is_watcher_alive", return_value=False), \
             patch.object(dev, "_unlink_own_artifact") as cleanup, \
             patch.object(dev, "has_active_docker_cmds", return_value={"active_count": 0, "count_observed": observed}), \
             patch.object(dev, "run_cmd", side_effect=replies) as commands:
            result = dev.perform_colima_idle_check({}, {})
            if not observed:
                self.assertFalse(any(c.args[0][-1] == "stop" for c in commands.call_args_list))
            if not result["actions"]:
                cleanup.assert_not_called()
            return result

    def test_timeout_is_unknown(self):
        self.assertFalse(self.check_idle((0,"",""), (124,"","timeout"))["actions"])

    def test_failed_stop_not_credited(self):
        self.assertFalse(self.check_idle((1,"","failed"), (1,"","FATA[0000] colima is not running"))["actions"])

    def test_unverified_commands_prevent_stop(self):
        self.check_idle((0,"",""), (1,"",""), False)

    def test_verified_stop(self):
        result = self.check_idle((0,"",""), (1,"","FATA[0000] colima is not running"))
        self.assertEqual(result["actions"], ["stopped_idle_colima"])
        self.assertFalse(result["colima"]["running"])
