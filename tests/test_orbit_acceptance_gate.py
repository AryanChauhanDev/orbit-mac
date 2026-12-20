"""Offline fixtures for the verification-only gate, not acceptance rounds."""

import importlib.util
import json
import re
import subprocess
import sys
import tarfile
import textwrap
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "orbit_acceptance", ROOT / ".github/verification/orbit_acceptance.py")
gate = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gate)


def fixture_env():
    return dict(
        ORBIT_CANDIDATE_SHA="1" * 40, ORBIT_GATE_SHA="2" * 40, ORBIT_VERSION="2.5.5",
        GITHUB_RUN_ID="125", GITHUB_RUN_ATTEMPT="1", GITHUB_ACTIONS="true",
        GITHUB_REPOSITORY="AryanChauhanDev/orbit-mac", GITHUB_EVENT_NAME="workflow_dispatch",
        GITHUB_REF="refs/heads/main",
    )


class WorkflowStructureTests(unittest.TestCase):
    def test_no_tag_trigger_no_write_no_release_action(self):
        fixtures = (("orbit-acceptance.yml", "workflow_dispatch"),
                    ("orbit-acceptance-batch.yml", "workflow_call"))
        for name, event in fixtures:
            with self.subTest(name=name):
                workflow = (ROOT / ".github/workflows" / name).read_text(encoding="utf-8")
                trigger = workflow.split("\non:\n", 1)[1].split("\n\n", 1)[0]
                self.assertEqual(re.findall(r"^  (\w+):$", trigger, re.M), [event])
                self.assertIn("\npermissions:\n  contents: read\n", workflow)
                self.assertNotRegex(workflow, r"contents:\s*write|action-gh-release|gh release")
                self.assertNotRegex(workflow, r"\bsecrets\b|continue-on-error")

    def test_twenty_mandatory_batches_exhaustively_cover_1000_in_order(self):
        workflow = (ROOT / ".github/workflows/orbit-acceptance.yml").read_text(encoding="utf-8")
        jobs = dict(re.findall(r"^  (batch_\d{2}):\n((?:^ {4}.*\n)+)", workflow, re.M))
        self.assertEqual(len(jobs), 20)
        for i, (first, last) in enumerate(gate.intervals(), start=1):
            node = jobs[f"batch_{i:02d}"]
            expected = [f"batch_{i-1:02d}"] if i > 1 else []
            self.assertEqual(re.findall(r"^    needs: (.+)$", node, re.M), expected)
            self.assertIn(f"\n      first_round: {first}\n", node)
            self.assertIn(f"\n      last_round: {last}\n", node)
            self.assertIn("uses: ./.github/workflows/orbit-acceptance-batch.yml", node)
        self.assertIn("\n    needs: batch_20\n", workflow)
        self.assertIn("if-no-files-found: error", workflow)

    def test_batch_uses_trusted_production_verifier_and_detach_checks(self):
        workflow = (ROOT / ".github/workflows/orbit-acceptance-batch.yml").read_text()
        self.assertIn(f"\n          ref: {gate.VERIFIER_SHA}\n", workflow)
        self.assertIn("\n          ref: " + "$" + "{{ inputs.candidate_sha }}\n", workflow)
        self.assertLess(workflow.index("path: trusted"), workflow.index("path: candidate"))
        self.assertEqual(workflow.count("persist-credentials: false"), 3)
        self.assertIn("runs-on: macos-15", workflow)
        self.assertIn("GITHUB_RUN_ATTEMPT", workflow)

    def test_batch_shell_requires_exact_canonical_repository(self):
        workflow = (ROOT / ".github/workflows/orbit-acceptance-batch.yml").read_text()
        preflight = workflow.split("      - name: Reject mutable refs", 1)[1]
        preflight = textwrap.dedent(preflight.split("        run: |\n", 1)[1]
                                   .split("\n\n", 1)[0])
        valid = fixture_env()
        self.assertEqual(subprocess.run(["bash", "-c", preflight], env=valid,
                                        capture_output=True, timeout=10).returncode, 0)
        for variable, value in (("GITHUB_REPOSITORY", "AryanChauhan4547/orbit-mac"),
                                ("GITHUB_REPOSITORY", "another-owner/orbit-mac"),
                                ("GITHUB_EVENT_NAME", "push"),
                                ("GITHUB_REF", "refs/tags/v2.5.5"),
                                ("GITHUB_RUN_ATTEMPT", "2")):
            with self.subTest(variable=variable, value=value):
                invalid = dict(valid, **{variable: value})
                result = subprocess.run(["bash", "-c", preflight], env=invalid,
                                        capture_output=True, timeout=10)
                self.assertNotEqual(result.returncode, 0)


class IdentityTests(unittest.TestCase):
    def test_only_exact_sha_and_first_manual_run_can_count(self):
        expected = gate.identity(fixture_env())
        self.assertEqual(expected["candidate_sha"], "1" * 40)
        for variable, value in (("ORBIT_CANDIDATE_SHA", "main"),
                                ("GITHUB_RUN_ATTEMPT", "2"),
                                ("GITHUB_REF", "refs/tags/v2.5.5"),
                                ("GITHUB_EVENT_NAME", "push"),
                                ("GITHUB_RUN_ID", ""),
                                ("GITHUB_REPOSITORY", "AryanChauhan4547/orbit-mac"),
                                ("GITHUB_REPOSITORY", "another-owner/orbit-mac")):
            with self.subTest(variable=variable):
                with self.assertRaises(gate.GateError):
                    gate.identity(dict(fixture_env(), **{variable: value}))

    def test_ephemeral_process_environment_does_not_inherit_runner_tokens(self):
        clean = gate.clean_environment(Path("/tmp/orbit-test-fixture"), Path("/tmp/home"))
        self.assertEqual(clean["HOME"], "/tmp/home")
        for field in ("GITHUB_TOKEN", "GITHUB_ENV", "GITHUB_OUTPUT", "ACTIONS_RUNTIME_TOKEN"):
            self.assertNotIn(field, clean)


class EvidenceFixtureTests(unittest.TestCase):
    def setup_fixture(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.ids = gate.identity(fixture_env())
        totals = patch.multiple(gate, TOTAL=6, BATCH_SIZE=2)
        totals.start()
        self.addCleanup(totals.stop)
        for first, last in gate.intervals():
            folder = self.root / gate.batch_name(first, last, self.ids["run_id"])
            folder.mkdir()
            report = dict(identity=self.ids, first=first, last=last,
                          manifest_sha256="3" * 64, rounds=[],
                          runner=dict(os="macOS", version="15.fixture", machine="fixture",
                                      python="3.12.fixture"))
            for idx in range(first, last + 1):
                log = folder / f"round-{idx:04d}.log"
                log.write_text(f"Synthetic offline evidence fixture only {idx}\n", encoding="utf-8")
                suite = dict(tests=gate.MIN_TESTS, inventory_sha256="4" * 64, failures=0,
                             errors=0, skips=0, expected_failures=0, unexpected_successes=0)
                report["rounds"].append(dict(round=idx, stages=list(gate.STAGES), suite=suite,
                                             log_sha256=gate.sha(log)))
            gate.write_json(folder / "batch.json", report)

    def change(self, callback):
        path = self.root / gate.batch_name(5, 6, self.ids["run_id"]) / "batch.json"
        report = json.loads(path.read_text(encoding="utf-8"))
        callback(report)
        path.write_text(json.dumps(report), encoding="utf-8")

    def test_complete_fixture_receipt_can_never_authorize_release(self):
        self.setup_fixture()
        result = gate.verify_evidence(self.root, self.ids)
        self.assertEqual(result["hosted_rounds"], 6)
        self.assertFalse(result["real_device_verified"])
        self.assertFalse(result["signed_dmg_verified"])
        self.assertFalse(result["release_authorized"])

    def test_missing_log_resets_entire_streak(self):
        self.setup_fixture()
        (self.root / gate.batch_name(5, 6, self.ids["run_id"]) / "round-0006.log").unlink()
        with self.assertRaisesRegex(gate.GateError, "logs"):
            gate.verify_evidence(self.root, self.ids)

    def test_changed_log_resets_entire_streak(self):
        self.setup_fixture()
        (self.root / gate.batch_name(5, 6, self.ids["run_id"]) / "round-0006.log").write_text(
            "different evidence", encoding="utf-8")
        with self.assertRaisesRegex(gate.GateError, "changed"):
            gate.verify_evidence(self.root, self.ids)

    def test_failed_skipped_empty_or_duplicate_round_does_not_count(self):
        for key, bad in (("failures", 1), ("skips", 1), ("expected_failures", 1),
                         ("errors", 1), ("tests", 0)):
            with self.subTest(bad_result=key):
                self.setup_fixture()
                self.change(lambda r: r["rounds"][-1]["suite"].__setitem__(key, bad))
                with self.assertRaisesRegex(gate.GateError, "incomplete suite"):
                    gate.verify_evidence(self.root, self.ids)

    def test_duplicate_round_or_reused_attempt_does_not_count(self):
        self.setup_fixture()
        self.change(lambda r: r["rounds"][-1].__setitem__("round", 5))
        with self.assertRaisesRegex(gate.GateError, "absent or incomplete"):
            gate.verify_evidence(self.root, self.ids)
        self.change(lambda r: r["identity"].__setitem__("run_attempt", 2))
        with self.assertRaisesRegex(gate.GateError, "exact candidate and run"):
            gate.verify_evidence(self.root, self.ids)

    def test_changed_production_manifest_or_suite_inventory_cannot_continue(self):
        self.setup_fixture()
        self.change(lambda r: r["rounds"][-1]["suite"].__setitem__("inventory_sha256", "5" * 64))
        with self.assertRaisesRegex(gate.GateError, "test inventory changed"):
            gate.verify_evidence(self.root, self.ids)
        self.change(lambda r: r["rounds"][-1]["suite"].__setitem__("inventory_sha256", "4" * 64))
        self.change(lambda r: r.__setitem__("manifest_sha256", "6" * 64))
        with self.assertRaisesRegex(gate.GateError, "signed payload"):
            gate.verify_evidence(self.root, self.ids)


class StrictSuiteFixtureTests(unittest.TestCase):
    def test_real_unittest_skip_returns_failure(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "tests").mkdir()
            path = root / "tests/test_fixture.py"
            path.write_text(
                "import unittest\nclass TestFixture(unittest.TestCase):\n"
                "    def test_pass(self): self.assertTrue(True)\n", encoding="utf-8")
            receipt = root / "fixture.json"
            cmd = [sys.executable, "-B", "-c", gate.DISCOVER, str(receipt), "1"]
            good = subprocess.run(cmd, cwd=root, capture_output=True, text=True, timeout=15)
            self.assertEqual(good.returncode, 0, good.stderr)
            self.assertEqual(json.loads(receipt.read_text())["tests"], 1)
            with path.open("a", encoding="utf-8") as fixture:
                fixture.write("    @unittest.skip('offline only')\n    def test_skip(self): pass\n")
            failed = subprocess.run(cmd, cwd=root, capture_output=True, text=True, timeout=15)
            self.assertNotEqual(failed.returncode, 0)
            self.assertEqual(json.loads(receipt.read_text())["skips"], 1)


class ManifestShapeFixtureTests(unittest.TestCase):
    def test_added_file_and_content_mutation_detected(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for relative in ("src", "bin", "config", "launchd", "scripts"):
                (root / relative).mkdir()
            (root / "scripts/install.sh").write_text('EXPECTED_VERSION="2.5.5"\n')
            register = {"scripts/install.sh": gate.sha(root / "scripts/install.sh")}
            # This fixture is not signed; it tests the independent shape/hash
            # check, never the production signature step.
            gate.write_json(root / "orbit-manifest.json",
                            dict(artifact="payload", version="2.5.5", files=register))
            fixture_digest = gate.checked_manifest(root, "2.5.5")
            (root / "bin/unlisted-command").write_text("unlisted")
            with self.assertRaisesRegex(gate.GateError, "signed inventory"):
                gate.checked_manifest(root, "2.5.5", fixture_digest)
            (root / "bin/unlisted-command").unlink()
            (root / "scripts/install.sh").write_text("changed executable")
            with self.assertRaisesRegex(gate.GateError, "payload file changed"):
                gate.checked_manifest(root, "2.5.5", fixture_digest)


class RoundIntegrityFixtureTests(unittest.TestCase):
    def test_mutation_after_suite_fails_before_installer_and_no_pass(self):
        # Unsigned, inert synthetic fixture: this checks stage ordering and the
        # manifest inventory verifier, not production signature validation.
        with tempfile.TemporaryDirectory() as td:
            temp = Path(td)
            source = temp / "fixture"
            source.mkdir()
            for relative in ("src", "bin", "config", "launchd", "scripts", "tests"):
                (source / relative).mkdir()
            (source / "src/fixture.py").write_text("VALUE = 1\n", encoding="utf-8")
            (source / "scripts/install.sh").write_text(
                'EXPECTED_VERSION="2.5.5"\n', encoding="utf-8")
            files = {path.relative_to(source).as_posix(): gate.sha(path)
                     for path in (source / "src/fixture.py", source / "scripts/install.sh")}
            gate.write_json(source / "orbit-manifest.json",
                            dict(artifact="payload", version="2.5.5", files=files))
            manifest_hash = gate.checked_manifest(source, "2.5.5")
            archive = temp / "candidate.tar"
            with tarfile.open(archive, "w:") as bundle:
                for child in source.iterdir():
                    bundle.add(child, arcname=child.name)
            output = temp / "output"
            output.mkdir()
            calls = []

            def inert_step(log, argv, root, env, timeout=180):
                calls.append(argv)
                if len(argv) > 3 and argv[1:3] == ["-c", gate.DISCOVER]:
                    gate.write_json(Path(argv[3]), dict(
                        tests=gate.MIN_TESTS, inventory_sha256="4" * 64,
                        failures=0, errors=0, skips=0, expected_failures=0,
                        unexpected_successes=0))
                    # The supplied receipt is valid, but the checked payload
                    # changes before the first installer smoke test.
                    (root / "src/fixture.py").write_text("VALUE = 2\n", encoding="utf-8")

            with patch.object(gate, "step", side_effect=inert_step):
                with self.assertRaisesRegex(gate.GateError, "payload file changed: src/fixture.py"):
                    gate.run_round(archive, output, 1, "2.5.5", manifest_hash)
            self.assertTrue(any(len(argv) > 3 and argv[1:3] == ["-c", gate.DISCOVER]
                                for argv in calls))
            self.assertNotIn(["bash", "scripts/install.sh", "--no-launchd"], calls)
            self.assertFalse(any("scripts/uninstall.sh" in argv and "--purge" in argv
                                 for argv in calls))
            self.assertFalse(any(argv[0].endswith("/sysopt") for argv in calls))
            self.assertNotIn("hosted checks passed",
                             (output / "round-0001.log").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
