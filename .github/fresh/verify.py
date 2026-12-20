#!/usr/bin/env python3
"""Standalone ORBIT release verifier (stdlib only, pinned public key).

Verifies BOTH SHA-256 integrity AND Ed25519 authenticity. This script
is intentionally self-contained: it never imports code from the
payload being verified. Fail-closed: any mismatch/missing data exits
non-zero.

Usage:
  verify-release.py --manifest Orbit-v2.5.4.manifest.json --artifact Orbit-v2.5.4.dmg
  verify-release.py --manifest orbit-manifest.json --payload-root .
"""
import argparse
import hashlib
import json
import os
import sys

RELEASE_PUBLIC_KEY_HEX = "1c508d66bf8b5011a5cd90e6b7553f67e0ba142311d27adf544af5283c88577b"

# Pure-Python Ed25519 verification (RFC 8032), verify-only.
_Q = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _Q - 2, _Q)) % _Q
_I = pow(2, (_Q - 1) // 4, _Q)


def _ed_decode_point(s: bytes):
    y = int.from_bytes(s, "little") & ((1 << 255) - 1)
    sign = (s[31] >> 7) & 1
    if y >= _Q:
        return None
    u = (y * y - 1) % _Q
    v = (_D * y * y + 1) % _Q
    x = pow(u * pow(v, _Q - 2, _Q) % _Q, (_Q + 3) // 8, _Q)
    if (v * x * x - u) % _Q != 0:
        x = x * _I % _Q
    if (v * x * x - u) % _Q != 0:
        return None
    if x % 2 != sign:
        x = _Q - x
    return (x, y)


def _ed_add(P, Q):
    x1, y1 = P; x2, y2 = Q
    t = _D * x1 * x2 * y1 * y2 % _Q
    x3 = (x1 * y2 + x2 * y1) * pow(1 + t, _Q - 2, _Q) % _Q
    y3 = (y1 * y2 + x1 * x2) * pow(1 - t, _Q - 2, _Q) % _Q
    return (x3, y3)


def _ed_mul(P, e: int):
    Q = (0, 1)
    while e > 0:
        if e & 1:
            Q = _ed_add(Q, P)
        P = _ed_add(P, P)
        e >>= 1
    return Q


_ED_B = _ed_decode_point(bytes.fromhex(
    "5866666666666666666666666666666666666666666666666666666666666666"))


def ed25519_verify(public_key: bytes, message: bytes,
                   signature: bytes) -> bool:
    try:
        if len(public_key) != 32 or len(signature) != 64:
            return False
        A = _ed_decode_point(public_key)
        R = _ed_decode_point(signature[:32])
        if A is None or R is None or _ED_B is None:
            return False
        S = int.from_bytes(signature[32:], "little")
        if S >= _L:
            return False
        h = int.from_bytes(hashlib.sha512(
            signature[:32] + public_key + message).digest(), "little")
        return _ed_mul(_ED_B, S) == _ed_add(R, _ed_mul(A, h))
    except Exception:
        return False


def _sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _canonical(manifest):
    body = {k: manifest.get(k) for k in
             ("version", "artifact", "sha256", "files")
             if manifest.get(k) is not None}
    return json.dumps(body, sort_keys=True,
                      separators=(",", ":")).encode()


def _signature_ok(manifest):
    sig = manifest.get("signature_hex") or ""
    # v2 manifests sign canonical JSON; v1 signed "version:artifact:sha256".
    payloads = [_canonical(manifest),
                "{}:{}:{}".format(manifest.get("version"),
                                       manifest.get("artifact"),
                                       manifest.get("sha256")).encode()]
    for payload in payloads:
        try:
            if ed25519_verify(bytes.fromhex(RELEASE_PUBLIC_KEY_HEX),
                              payload, bytes.fromhex(sig)):
                return True
        except ValueError:
            continue
    return False


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest", required=True)
    ap.add_argument("--artifact")
    ap.add_argument("--payload-root")
    args = ap.parse_args()
    try:
        with open(args.manifest, encoding="utf-8") as fh:
            manifest = json.load(fh)
    except (OSError, ValueError) as exc:
        print("VERIFY FAILED: manifest unreadable: %s" % exc, file=sys.stderr)
        return 1
    if not _signature_ok(manifest):
        print("VERIFY FAILED: Ed25519 signature invalid", file=sys.stderr)
        return 1
    if args.artifact:
        if os.path.basename(args.artifact) != manifest.get("artifact"):
            print("VERIFY FAILED: artifact name mismatch", file=sys.stderr)
            return 1
        try:
            actual = _sha256_file(args.artifact)
        except OSError as exc:
            print("VERIFY FAILED: artifact unreadable: %s" % exc,
                  file=sys.stderr)
            return 1
        if actual.lower() != str(manifest.get("sha256") or "").lower():
            print("VERIFY FAILED: artifact SHA-256 mismatch",
                  file=sys.stderr)
            return 1
    if args.payload_root:
        files = manifest.get("files")
        if not isinstance(files, dict) or not files:
            print("VERIFY FAILED: manifest has no payload file list",
                  file=sys.stderr)
            return 1
        # Payload manifest sha256 binds the canonical file list.
        files_digest = hashlib.sha256(json.dumps(
            files, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
        if manifest.get("artifact") == "payload" and \
                files_digest != str(manifest.get("sha256") or "").lower():
            print("VERIFY FAILED: payload file-list digest mismatch",
                  file=sys.stderr)
            return 1
        for rel, expected in sorted(files.items()):
            path = os.path.join(args.payload_root, rel)
            if os.path.islink(path) or not os.path.isfile(path):
                print("VERIFY FAILED: payload file missing: %s" % rel,
                      file=sys.stderr)
                return 1
            if _sha256_file(path).lower() != str(expected).lower():
                print("VERIFY FAILED: payload hash mismatch: %s" % rel,
                      file=sys.stderr)
                return 1
    print("VERIFY OK: version=%s artifact=%s signature+sha256 valid"
          % (manifest.get("version"), manifest.get("artifact")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
