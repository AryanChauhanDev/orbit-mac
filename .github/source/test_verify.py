"""Synthetic receipt and workflow checks. No GitHub calls or hosted credit."""
import json
from pathlib import Path
import re
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import verify


class SourceGate(unittest.TestCase):
    def test_workflow_serializes_1000_and_uses_pinned_sources(self):
        folder = verify.HERE.parent / "workflows"
        flow = (folder / "orbit-source.yml").read_text()
        batch = (folder / "orbit-source-batch.yml").read_text()
        for text in [batch, flow]:
            self.assertIn("contents: read", text)
            self.assertNotIn("write", text)
            self.assertIn("persist-credentials: false", text)
            self.assertIn("CANDIDATE_SHA: " + verify.CANDIDATE, text)
            for ref in re.findall(r"uses: actions/[^@]+@(\S+)", text):
                self.assertRegex(ref, "^[a-f0-9]{40}$")
        firsts = [1, 201, 401, 601, 801]
        self.assertEqual([int(s) for s in re.findall(r"first: (\d+)", flow)], firsts)
        self.assertEqual(verify.BATCH, 200)
        self.assertEqual(verify.TOTAL, 1000)
        for index in range(2, 6):
            self.assertIn(f"source_{index:02d}:\n    needs: source_{index-1:02d}", flow)
        self.assertIn("evidence:\n    needs: source_05", flow)

        self.assertIn("LAST: ${{ needs.source_05.result }}", flow)
        self.assertEqual(flow.count("uses: ./.github/workflows/orbit-source-batch.yml"), 5)
        self.assertIn("Run 200 sequential source rounds", batch)
        self.assertEqual([i for n in firsts for i in range(n, n + verify.BATCH)],
                         list(range(1, 1001)))

    def test_full_inventory_and_missing_batch(self):
        # Exercise the real aggregate boundaries without claiming hosted credit.
        expected = {"run": "17", "candidate": "offline-only"}
        with TemporaryDirectory() as td:
            root = Path(td)
            for first in (1, 201, 401, 601, 801):
                folder = root / verify.batch_name(first, "17")
                folder.mkdir()
                rows = []
                for i in range(first, first + 200):
                    log = folder / f"round-{i:04d}.log"
                    log.write_text(f"Source round {i} passed\n")
                    rows.append(dict(number=i, stages=verify.STAGES, suite=verify.SUITE,
                                     log_sha256=verify.digest(log)))
                receipt = dict(identity=expected, runner="fixture", arch="arm64",
                               python="3.12.0", first=first, rounds=rows)
                (folder / "batch.json").write_text(json.dumps(receipt))
            result = verify.aggregate(root, expected)
            self.assertEqual(result["hosted_source_rounds"], 1000)
            self.assertEqual(len(result["batch_hashes"]), 5)
            with self.assertRaises(RuntimeError):
                verify.aggregate(root, dict(expected, run="18"))
            (root / verify.batch_name(401, "17")).rename(root / "unexpected")
            with self.assertRaises(RuntimeError):
                verify.aggregate(root, expected)

    def test_receipt_must_have_matching_logs_order_and_inventory(self):
        expected = {"run": "7", "candidate": "offline-only"}
        with TemporaryDirectory() as td, patch.object(verify, "TOTAL", 2), patch.object(verify, "BATCH", 2):
            root = Path(td)
            folder = root / verify.batch_name(1, "7")
            folder.mkdir()
            batch = dict(identity=expected, runner="fixture", arch="arm64", python="3.12.0", first=1, rounds=[])
            for i in (1, 2):
                log = folder / f"round-{i:04d}.log"
                log.write_text(f"Source round {i} passed\n")
                batch["rounds"].append(dict(number=i, stages=verify.STAGES, suite=verify.SUITE,
                                            log_sha256=verify.digest(log)))
            path = folder / "batch.json"
            path.write_text(json.dumps(batch))
            result = verify.aggregate(root, expected)
            self.assertFalse(result["release_authorized"])
            self.assertFalse(result["physical_mac_verified"])
            for alteration in [dict(number=1), dict(stages=[]), dict(suite=dict(verify.SUITE, skips=1)),
                               dict(suite=dict(verify.SUITE, inventory="wrong")), dict(log_sha256="wrong")]:
                edited = json.loads(json.dumps(batch))
                edited["rounds"][1].update(alteration)
                path.write_text(json.dumps(edited))
                with self.assertRaises(RuntimeError):
                    verify.aggregate(root, expected)
            path.write_text(json.dumps(batch))
            with self.assertRaises(RuntimeError):
                verify.aggregate(root, dict(expected, run="8"))
            log.unlink()
            with self.assertRaises(RuntimeError):
                verify.aggregate(root, expected)

    def test_manual_attempt_one_only(self):
        with patch.dict(verify.os.environ, dict(GITHUB_ACTIONS="true", GITHUB_RUN_ATTEMPT="2",
                         GITHUB_REPOSITORY="AryanChauhanDev/orbit-mac", GITHUB_REF="refs/heads/main",
                         GITHUB_EVENT_NAME="workflow_dispatch", CANDIDATE_SHA=verify.CANDIDATE)):
            with self.assertRaises(RuntimeError):
                verify.identity()
