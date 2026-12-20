"""Offline fresh-install preflight simulation. Requires Python 3.12+ and cryptography.

The ephemeral owner key is provisioned independently by the parent. This
does not authorize an install, modify a release pin, or launch payload code.
"""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from run_signed_installer_fixture import REPO, canonical, copy_candidate

gate = runpy.run_path(str(REPO / ".github/verification/orbit_acceptance.py"))
DOMAIN = b"orbit-fresh-test-v1\0"


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def receipt(raw, owner):
    envelope = json.loads(raw)
    body = envelope["config"]
    owner.verify(bytes.fromhex(envelope["signature"]), DOMAIN + canonical(body))
    check(set(body) == {"sequence", "manifest", "key"}, "schema")
    check(type(body["sequence"]) is int and 0 < body["sequence"] < 2**63, "sequence")
    check(len(bytes.fromhex(body["key"])) == 32, "key")
    check(len(bytes.fromhex(body["manifest"])) == 32, "digest")
    return body


def preflight(root, first):
    # Trusted private test directory. Missing state is never an implicit reset.
    owner = Ed25519PublicKey.from_public_bytes((root / "owner.pub").read_bytes())
    raw = (root / "incoming").read_bytes()
    config = receipt(raw, owner)
    payload = root / "candidate"
    digest = gate["checked_manifest"](payload, "2.5.5", config["manifest"])
    manifest = json.loads((payload / "orbit-manifest.json").read_bytes())
    signature = bytes.fromhex(manifest.pop("signature_hex"))
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(config["key"])).verify(signature, canonical(manifest))
    check(manifest["sha256"] == hashlib.sha256(canonical(manifest["files"])).hexdigest(), "inventory")
    state = root / "state"
    with (root / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if first:
            state.mkdir(mode=0o700)
        current = state / "current"
        if not first:
            previous = receipt(current.read_bytes(), owner)
            check(config["sequence"] > previous["sequence"], "replay")
        with tempfile.NamedTemporaryFile(dir=state, delete=False) as output:
            output.write(raw)
            output.flush()
            os.fsync(output.fileno())
        os.replace(output.name, current)
        fd = os.open(state, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    print(digest)


def exercise(root, revision):
    payload = root / "candidate"
    payload.mkdir()
    commit = copy_candidate(revision, payload)
    owner, signer = (Ed25519PrivateKey.generate() for _ in range(2))
    (root / "owner.pub").write_bytes(owner.public_key().public_bytes_raw())
    names = gate["inventory"](payload) - gate["UNSIGNED_NON_RUNTIME"]
    files = {name: gate["sha"](payload / name) for name in sorted(names)}
    manifest = dict(version="2.5.5", artifact="payload", files=files,
                    sha256=hashlib.sha256(canonical(files)).hexdigest())
    manifest["signature_hex"] = signer.sign(canonical(manifest)).hex()
    path = payload / "orbit-manifest.json"
    path.write_bytes(canonical(manifest))
    print(commit, len(files), "files", manifest["sha256"], flush=True)
    legacy = subprocess.run([sys.executable, "-I", str(REPO / "scripts/verify-release.py"),
                             "--manifest", str(path), "--payload-root", str(payload)],
                            capture_output=True, timeout=30)
    check(legacy.returncode == 1 and b"Ed25519 signature invalid" in legacy.stderr, "legacy gate")
    print("PASS legacy pin rejects disposable signer")

    def signed(seq, authority=owner, **changes):
        body = dict(sequence=seq, key=signer.public_key().public_bytes_raw().hex(),
                    manifest=gate["sha"](path))
        body.update(changes)
        return canonical(dict(config=body, signature=authority.sign(DOMAIN + canonical(body)).hex()))

    current = root / "state/current"

    def attempt(label, data, error=None, first=False):
        before = current.read_bytes() if current.exists() else None
        (root / "incoming").write_bytes(data)
        run = subprocess.run([sys.executable, "-B", str(Path(__file__).resolve()),
                              "--child", str(root), "first" if first else "next"],
                             capture_output=True, text=True, timeout=30)
        if error:
            check(run.returncode == 2 and error in run.stdout, (label, run.stdout, run.stderr))
            check((current.read_bytes() if current.exists() else None) == before, "state changed")
        else:
            check(run.returncode == 0 and current.read_bytes() == data, (label, run.stderr, run.stdout))
        print("PASS", label)

    one, two, three = map(signed, (1, 2, 3))
    attempt("unknown owner", signed(1, Ed25519PrivateKey.generate()), "InvalidSignature", True)
    attempt("initial provision", one, first=True)
    attempt("repeat bootstrap", two, "FileExistsError", True)
    attempt("same sequence", one, "replay")
    attempt("wrong signer", signed(2, key=owner.public_key().public_bytes_raw().hex()), "InvalidSignature")
    attempt("modified config", two.replace(b'"sequence":2', b'"sequence":9'), "InvalidSignature")
    for value in (0, -1, True, 1.5, "2", 2**63):
        attempt("invalid sequence " + repr(value), signed(value), "sequence")
    attempt("wrong manifest", signed(2, manifest="00"*32), "production manifest changed")
    target = payload / "bin/orbit-ui"
    original = target.read_bytes()
    target.write_bytes(original + b"x")
    attempt("modified payload", two, "payload file changed")
    target.write_bytes(original)
    extra = payload / "src/unlisted.py"
    extra.touch()
    attempt("unlisted module", two, "signed inventory")
    extra.unlink()
    path.write_bytes(canonical(dict(manifest, signature_hex="00"*64)))
    attempt("invalid manifest signature", signed(2), "InvalidSignature")
    path.write_bytes(canonical(manifest))
    attempt("advance after failures", two)
    attempt("older after restart", one, "replay")
    current.write_bytes(b"{}")
    attempt("damaged state", three, "KeyError")
    current.unlink()
    attempt("missing state", three, "FileNotFoundError")
    current.write_bytes(two)
    attempt("advance after fixture restore", three)


if __name__ == "__main__":
    if sys.argv[1:2] == ["--child"]:
        try:
            preflight(Path(sys.argv[2]), sys.argv[3] == "first")
        except (InvalidSignature, ValueError, KeyError, OSError, gate["GateError"]) as exc:
            print(type(exc).__name__, exc)
            sys.exit(2)
    else:
        with tempfile.TemporaryDirectory() as directory:
            exercise(Path(directory), sys.argv[1] if len(sys.argv) > 1 else "HEAD")
