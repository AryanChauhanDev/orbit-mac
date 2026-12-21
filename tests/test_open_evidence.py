"""A probe failure cannot authorize a file move or deletion."""
import os
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from sys_optimizer import perf_plus as pp, storage


class OpenEvidenceTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.path = self.root / "copy.tmp"
        self.path.write_bytes(b"preserve this file")
        os.utime(self.path, (time.time() - 86400,) * 2)

    def test_timeout_blocks_removal(self):
        with patch.object(subprocess, "run", side_effect=subprocess.TimeoutExpired("lsof", 5)):
            gate = pp.crosscheck_removal(str(self.path), scope="cache")
        self.assertFalse(gate["ok"])
        self.assertEqual(gate["skip_reason"], "open_check_unavailable")

    def test_diagnostic_or_malformed_result_cannot_clear_file(self):
        for rc, out, err in ((1, "", "permission denied"), (1, "incomplete", ""),
                             (0, "", ""), (0, "unexpected", ""), (0, "p123\n", ""), (2, "", "")):
            with self.subTest(rc=rc, out=out, err=err), patch.object(
                    subprocess, "run", return_value=subprocess.CompletedProcess([], rc, out, err)):
                self.assertIsNone(pp._file_open_by_process(str(self.path)))
                self.assertIsNone(pp._sec_open_by_other(str(self.path), 123))

    def test_all_and_only_known_holders(self):
        for output, others in (("p123\nf3\n", False), ("p123\nf3\np999\nf4\n", True)):
            with patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 0, output, "")):
                self.assertTrue(pp._file_open_by_process(str(self.path)))
                self.assertIs(pp._sec_open_by_other(str(self.path), 123), others)

    def test_partial_batch_never_authorizes_unlisted_targets(self):
        for evidence in ((1, "", "warning"), (0, "", ""), (0, "p45\nf4\n", ""),
                         (0, "p45\nf4\nn/elsewhere\n", ""), (1, "warning", "")):
            with self.subTest(evidence=evidence), patch.object(storage, "run_cmd", return_value=evidence):
                self.assertIsNone(storage._batch_open_paths([str(self.path)]))

    def test_unavailable_probe_preserves_housekeeping_fixture(self):
        with patch.object(subprocess, "run", side_effect=subprocess.TimeoutExpired("lsof", 5)):
            result = storage.run_autonomous_housekeeping(allowlist=(str(self.root),))
        self.assertEqual(result["files_deleted"], 0)
        self.assertEqual(self.path.read_bytes(), b"preserve this file")

    def test_directory_and_file_require_clean_negative(self):
        for evidence in ((124, "", "timeout"), (1, "", "denied"), (0, "", ""), (1, "", "")):
            with self.subTest(evidence=evidence), patch.object(storage, "run_cmd", return_value=evidence):
                for path in (self.root, self.path):
                    self.assertEqual(storage.is_path_in_use_or_socket(str(path)), evidence != (1, "", ""))

    def test_mixed_batch_reports_open_file_even_on_status_one(self):
        other = self.root / "unused.tmp"
        other.touch()
        data = f"p123\nf8\nn{self.path}\n"
        with patch.object(storage, "run_cmd", return_value=(1, data, "")):
            opened = storage._batch_open_paths([str(self.path), str(other)])
        self.assertIn(str(self.path), opened)
        self.assertNotIn(str(other), opened)

    def test_closed_file_can_pass_only_with_clean_no_match(self):
        with patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 1, "", "")) as query:
            self.assertIs(pp._file_open_by_process(str(self.path)), False)
            self.assertTrue(os.path.isabs(query.call_args.args[0][0]))
