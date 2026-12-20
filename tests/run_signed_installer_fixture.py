#!/usr/bin/env python3
"""Exercise Orbit's installer with a disposable test trust root (Linux only).

    python3 tests/run_signed_installer_fixture.py --revision HEAD

Only a git archive of the selected commit is exercised. Nothing is signed in
the working tree; no fixture keys, manifests, or installed files are kept.
This does not verify production signing, a release image, or a macOS install.
"""
import argparse
import hashlib
import io
import json
import os
import re
import runpy
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path, PurePosixPath


REPO = Path(__file__).resolve().parents[1]
TRUST_ROOT_FILES = (
    "scripts/install.sh",
    "scripts/verify-release.py",
    "src/sys_optimizer/hardening.py",
)
TRUST_ROOT = re.compile(
    r'^([ \t]*RELEASE_PUBLIC_KEY_HEX[ \t]*=[ \t]*(?:\(\s*)?")'
    r'([0-9a-fA-F]{64})(")', re.MULTILINE
)
# DER SubjectPublicKeyInfo for an Ed25519 public key without parameters.
ED25519_SPKI = bytes.fromhex("302a300506032b6570032100")
TEST_CLASSES = (
    "test_safety_failclosed_v252.TestSignedInstaller",
    "test_v25_efficiency.InstallRollbackTest",
    "test_version_binding_v253.VersionBindingTests",
)


def capture(*command, cwd=REPO):
    return subprocess.check_output(command, cwd=cwd, timeout=60)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def checked_rel(name):
    path = PurePosixPath(name)
    if path.is_absolute() or ".." in path.parts or not path.parts:
        raise ValueError("Unexpected path in snapshot or file list: " + name)
    return path


def copy_candidate(revision, fixture):
    commit = capture("git", "rev-parse", "--verify", "--end-of-options",
                     revision + "^{commit}").decode().strip()
    archive = capture("git", "archive", "--format=tar", commit)
    with tarfile.open(fileobj=io.BytesIO(archive)) as snapshot:
        for item in snapshot:
            path = fixture.joinpath(*checked_rel(item.name).parts)
            if item.isdir():
                path.mkdir(parents=True, exist_ok=True)
                continue
            if not item.isfile():
                raise ValueError("Expected a regular candidate file: " + item.name)
            path.parent.mkdir(parents=True, exist_ok=True)
            with snapshot.extractfile(item) as src, path.open("xb") as dst:
                shutil.copyfileobj(src, dst)
            path.chmod(0o700 if item.mode & 0o100 else 0o600)
    return commit


def test_env(root):
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("ORBIT_", "PYTHON")) and k not in
           {"BASH_ENV", "ENV", "CDPATH", "ZDOTDIR"}}
    for key, subdir in {
        "HOME": "home",
        "TMPDIR": "test-homes",
        "XDG_CONFIG_HOME": "xdg-config",
        "XDG_DATA_HOME": "xdg-data",
        "XDG_STATE_HOME": "xdg-state",
        "XDG_CACHE_HOME": "xdg-cache",
    }.items():
        path = root / subdir
        path.mkdir()
        env[key] = str(path)
    env["ORBIT_PYTHON"] = sys.executable
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONNOUSERSITE"] = "1"
    return env


def prepare_test_trust(root, fixture):
    # This private key is freshly generated for this run, never reused or read
    # from a real keystore, and never logged.
    key = root / "ephemeral-key.pem"
    capture("openssl", "genpkey", "-algorithm", "ED25519", "-out", str(key))
    key.chmod(0o600)
    public_der = capture("openssl", "pkey", "-in", str(key),
                         "-pubout", "-outform", "DER")
    if not public_der.startswith(ED25519_SPKI) or len(public_der) != len(ED25519_SPKI) + 32:
        raise ValueError("Unexpected OpenSSL Ed25519 public key format")
    test_pin = public_der[len(ED25519_SPKI):].hex()

    release_verifier = root / "unchanged-release-verifier.py"
    shutil.copyfile(fixture / TRUST_ROOT_FILES[1], release_verifier)
    pins = set()
    for relative in TRUST_ROOT_FILES:
        path = fixture / relative
        source = path.read_text(encoding="utf-8")
        matches = list(TRUST_ROOT.finditer(source))
        if len(matches) != 1:
            raise ValueError("Expected one pinned public key in " + relative)
        pins.add(matches[0].group(2).lower())
        path.write_text(TRUST_ROOT.sub(lambda m: m[1] + test_pin + m[3], source),
                        encoding="utf-8")
    if len(pins) != 1 or test_pin in pins:
        raise ValueError("Fixture pin must be distinct from a consistent release pin")

    manifest_path = fixture / "orbit-manifest.json"
    old = json.loads(manifest_path.read_text(encoding="utf-8"))
    if old.get("artifact") != "payload" or not old.get("version") or not old.get("files"):
        raise ValueError("Candidate does not have a versioned payload file list")
    # Keep the same manifest scope: don't omit changed candidate files or
    # accept any payload path outside of the temporary fixture.
    files = {}
    gate = runpy.run_path(str(REPO / ".github/verification/orbit_acceptance.py"))
    required = gate["inventory"](fixture) - gate["UNSIGNED_NON_RUNTIME"]
    for relative in sorted(required | set(old["files"])):
        path = fixture.joinpath(*checked_rel(relative).parts)
        files[relative] = hashlib.sha256(path.read_bytes()).hexdigest()
    manifest = {"version": old["version"], "artifact": "payload",
                "sha256": hashlib.sha256(canonical(files)).hexdigest(),
                "files": files}
    message = root / "message.json"
    message.write_bytes(canonical(manifest))
    signature = capture("openssl", "pkeyutl", "-sign", "-rawin", "-inkey",
                        str(key), "-in", str(message))
    if len(signature) != 64:
        raise ValueError("Unexpected Ed25519 signature length")
    key.unlink()
    manifest["signature_hex"] = signature.hex()
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return release_verifier


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--revision", default="HEAD", help="Local Git revision to snapshot")
    args = parser.parse_args()
    # Full installer tests stage files into fake homes. Linux/non-root only;
    # never run them against an actual macOS LaunchAgent or via sudo.
    if sys.platform != "linux" or os.geteuid() == 0 or shutil.which("launchctl"):
        parser.error("Run only in a non-root Linux test environment without launchctl")
    if not shutil.which("openssl"):
        parser.error("OpenSSL with Ed25519 support is required")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="orbit-signed-test-only-") as directory:
        root = Path(directory)
        fixture = root / "candidate"
        fixture.mkdir()
        env = test_env(root)
        commit = copy_candidate(args.revision, fixture)
        production_verifier = prepare_test_trust(root, fixture)
        print("TEST-ONLY fixture at " + commit + " (not a release check)", flush=True)
        rejected = subprocess.run(
            [sys.executable, str(production_verifier), "--manifest",
             str(fixture / "orbit-manifest.json"), "--payload-root", str(fixture)],
            cwd=fixture, env=env, capture_output=True, text=True, timeout=60,
        )
        if rejected.returncode != 1 or "Ed25519 signature invalid" not in rejected.stderr:
            raise RuntimeError("Unmodified release verifier did not reject the fixture signature")
        print("Isolation check: unmodified release verifier rejected fixture signature.", flush=True)
        # Do not let unittest's default treatment of skips as success hide a
        # missing installer test, even for this synthetic fixture.
        strict_unittest = (
            "import sys, unittest\n"
            "suite = unittest.defaultTestLoader.loadTestsFromNames(sys.argv[1:])\n"
            "result = unittest.TextTestRunner(verbosity=2).run(suite)\n"
            "clean = result.testsRun > 0 and result.wasSuccessful() "
            "and not result.skipped and not result.expectedFailures\n"
            "sys.exit(0 if clean else 1)\n"
        )
        result = subprocess.run(
            [sys.executable, "-c", strict_unittest, *TEST_CLASSES],
            cwd=fixture / "tests", env=env, timeout=300,
        )
        return result.returncode


if __name__ == "__main__":
    sys.exit(main())
