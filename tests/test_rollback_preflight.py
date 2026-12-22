"""All rollback targets are disposable and all service commands are mocked."""
import hashlib
import json
import os
import plistlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from sys_optimizer import backup


class RollbackPreflight(unittest.TestCase):
    def setUp(self):
        fixture = tempfile.TemporaryDirectory()
        self.addCleanup(fixture.cleanup)
        self.home = Path(fixture.name)
        self.snap = self.home / 'backups/snap-one'
        (self.snap / 'files').mkdir(parents=True)
        self.first = self.home / 'settings'
        self.second = self.home / 'runtime'
        self.agent = self.home / 'agent.plist'
        self.shell = self.home / '.zshrc'
        self.link = self.home / 'orbit'
        self.entries = []
        self.first.write_bytes(b'current')
        self.second.write_bytes(b'keep')
        self.add_file(self.first, b'restored')
        context = patch.multiple(backup, HOME=str(self.home), BACKUPS_DIR=str(self.snap.parent),
                                 CONF_FILE=str(self.first), RUNTIME_CONF=str(self.second),
                                 ORBIT_SYMLINK=str(self.link), LAUNCHAGENT_PLIST=str(self.agent),
                                 _LIVE_LAUNCHAGENT_PLIST=str(self.agent),
                                 SYSOPT_BIN=str(self.home / 'bin'), DOCKER_WRAPPER=str(self.home / 'docker'))
        context.start()
        self.addCleanup(context.stop)
        commands = patch.object(backup, 'run_cmd', return_value=(0, '', ''))
        self.run_cmd = commands.start()
        self.addCleanup(commands.stop)

    def add_file(self, dst, payload):
        rel = 'files/item-' + str(len(self.entries))
        (self.snap / rel).write_bytes(payload)
        self.entries.append(dict(name=dst.name, original_path=str(dst), kind='file',
                                 backup_relpath=rel, mode='0o600', sha256=hashlib.sha256(payload).hexdigest()))

    def restore(self, dry=False):
        manifest = dict(backup_id=self.snap.name, epoch=1, items=self.entries)
        (self.snap / 'manifest.json').write_text(json.dumps(manifest))
        return backup.rollback_backup(self.snap.name, dry_run=dry)

    def test_late_link_conflict_leaves_first_file_untouched(self):
        self.link.write_bytes(b'not a symlink')
        self.entries.append(dict(name='orbit', original_path=str(self.link), kind='symlink',
                                 symlink_target='sys-auto-optimize'))
        self.assertFalse(self.restore()['ok'])
        self.assertEqual(self.first.read_bytes(), b'current')
        self.assertEqual(self.link.read_bytes(), b'not a symlink')

    def test_failed_syntax_cannot_be_reported_as_success(self):
        self.add_file(self.shell, b'if then')
        self.run_cmd.return_value = (1, '', 'syntax failure')
        self.assertFalse(self.restore()['ok'])
        self.assertEqual(self.first.read_bytes(), b'current')
        self.assertFalse(self.shell.exists())

    def test_bad_mode_aborts_before_writing(self):
        self.add_file(self.second, b'new')
        self.entries[-1]['mode'] = '0o4755'
        self.assertFalse(self.restore()['ok'])
        self.assertEqual(self.first.read_bytes(), b'current')

    def test_repeated_destination_is_rejected(self):
        self.add_file(self.first, b'other')
        self.assertFalse(self.restore(dry=True)['ok'])
        self.assertFalse(self.restore()['ok'])
        self.assertEqual(self.first.read_bytes(), b'current')

    def test_simulated_home_never_controls_login_service(self):
        self.add_file(self.agent, b'fixture validated by mock')
        self.assertTrue(self.restore()['ok'])
        self.assertTrue(self.run_cmd.called)
        for call in self.run_cmd.call_args_list:
            self.assertNotEqual(os.path.basename(call.args[0][0]), 'launchctl')

    def test_mid_restore_failure_undoes_earlier_replacement(self):
        self.add_file(self.second, b'new')
        replace = os.replace
        def interrupt(src, dst):
            if Path(dst) == self.second:
                raise OSError('injected restore error')
            return replace(src, dst)
        with patch.object(backup.os, 'replace', side_effect=interrupt):
            self.assertFalse(self.restore()['ok'])
        self.assertEqual(self.first.read_bytes(), b'current')
        self.assertEqual(self.second.read_bytes(), b'keep')

    def test_concurrent_replacement_preserves_both_files_and_receipt(self):
        self.add_file(self.second, b'new')
        replace = os.replace
        def interrupt(src, dst):
            if Path(dst) == self.second:
                replacement = self.home / 'updated'
                replacement.write_bytes(b'concurrent edit')
                replace(replacement, self.first)
                raise OSError('injected error')
            return replace(src, dst)
        with patch.object(backup.os, 'replace', side_effect=interrupt):
            result = self.restore()
        self.assertFalse(result['ok'])
        self.assertEqual(self.first.read_bytes(), b'concurrent edit')
        self.assertEqual(self.second.read_bytes(), b'keep')
        self.assertEqual(len(result['recovery_pending']), 1)
        folder = Path(result['recovery_pending'][0])
        self.assertEqual((folder / 'original').read_bytes(), b'current')
        self.assertEqual(json.loads((folder / 'recovery.json').read_text())['destination'], str(self.first))
        retry = self.restore()
        self.assertFalse(retry['ok'])
        self.assertIn('Unresolved rollback', retry['error'])
        self.assertEqual(self.first.read_bytes(), b'concurrent edit')

    def test_failed_service_restart_restores_original_and_checks_recovery(self):
        self.agent.write_bytes(b'original')
        payload = plistlib.dumps(dict(Label=backup.LAUNCHAGENT_LABEL, ProgramArguments=[backup.SYSOPT_BIN]))
        self.add_file(self.agent, payload)
        reloaded = []
        def command(cmd, timeout):
            if cmd[1] == 'print':
                return 0, f'path = {self.agent}\nprogram = {backup.SYSOPT_BIN}\n', ''
            if cmd[1] == 'bootstrap':
                reloaded.append(self.agent.read_bytes())
                return (1 if len(reloaded) == 1 else 0), '', ''
            return 0, '', ''
        self.run_cmd.side_effect = command
        with patch.object(backup, '_restore_live_agent', return_value=True):
            result = self.restore()
        self.assertFalse(result['ok'])
        self.assertEqual(result['recovery_pending'], [])
        self.assertEqual(reloaded, [payload, b'original'])
        self.assertEqual(self.first.read_bytes(), b'current')
        self.assertEqual(self.agent.read_bytes(), b'original')

    def test_different_agent_identity_never_reaches_service_control(self):
        self.add_file(self.agent, plistlib.dumps(dict(Label='different', ProgramArguments=[backup.SYSOPT_BIN])))
        with patch.object(backup, '_restore_live_agent', return_value=True):
            result = self.restore()
        self.assertFalse(result['ok'])
        self.run_cmd.assert_not_called()
        self.assertEqual(self.first.read_bytes(), b'current')

    def test_redirected_directory_cannot_change_restore_scope(self):
        actual = self.home / 'actual'
        actual.mkdir()
        link = self.home / 'alias'
        link.symlink_to(actual, target_is_directory=True)
        dest = link / 'settings'
        self.add_file(dest, b'overwrite')
        with patch.object(backup, 'RUNTIME_CONF', str(dest)):
            self.assertFalse(self.restore()['ok'])
        self.assertFalse(dest.exists())
        self.assertEqual(self.first.read_bytes(), b'current')

    def test_invalid_late_source_never_replaces_earlier_target(self):
        self.add_file(self.second, b'new')
        (self.snap / self.entries[1]['backup_relpath']).write_bytes(b'different')
        self.assertFalse(self.restore()['ok'])
        self.assertEqual(self.first.read_bytes(), b'current')

    def test_disappearing_file_is_not_replaced(self):
        self.add_file(self.second, b'new')
        copy = backup.shutil.copyfile
        def interfere(src, dst):
            if self.second.exists():
                self.second.rename(self.home / 'relocated')
            return copy(src, dst)
        with patch.object(backup.shutil, 'copyfile', side_effect=interfere):
            result = self.restore()
        self.assertFalse(result['ok'])
        self.assertEqual(self.first.read_bytes(), b'current')
        self.assertFalse(self.second.exists())
        self.assertEqual((self.home / 'relocated').read_bytes(), b'keep')
