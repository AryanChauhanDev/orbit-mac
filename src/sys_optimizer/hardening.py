"""ORBIT production hardening (2026-12-18 final acceptance gate).

Additive, stdlib-only, offline-first, fail-safe: transaction journal
recovery, isolated quarantine vault, permission-aware coverage report,
update SHA-256 + Ed25519 signature verification, benchmark regression
detection, notification dedup/severity, automatic safe mode, macOS
version fallback. Stability/security/data integrity over performance.
"""

import hashlib
import json
import os
import platform
import shutil
import stat
import time
from typing import Any, Callable, Dict, List, Optional, Sequence

HOME = os.path.expanduser("~")
SHARE_DIR = os.path.join(HOME, ".local", "share", "sys-optimizer")
JOURNAL_FILE = os.path.join(SHARE_DIR, "transaction_journal.json")
QUARANTINE_DIR = os.path.join(SHARE_DIR, "quarantine-vault")
SAFE_MODE_FILE = os.path.join(SHARE_DIR, "safe_mode.json")
# Release authenticity: Ed25519 public key (hex). Private key is held
# outside the repo by the maintainer; see docs/RELEASE_SIGNING.md.
RELEASE_PUBLIC_KEY_HEX = (
    "1c508d66bf8b5011a5cd90e6b7553f67e0ba142311d27adf544af5283c88577b"
)


# ------------------------------------------------------- transaction journal
def journal_begin(path: str, action: str, entries: Sequence[Dict],
                  journal_path: str = JOURNAL_FILE) -> Dict[str, Any]:
    rec = {"epoch": int(time.time()), "action": action,
           "entries": list(entries), "status": "in_progress"}
    _write_json(journal_path, rec)
    return rec


def journal_complete(journal_path: str = JOURNAL_FILE) -> None:
    try:
        os.remove(journal_path)
    except OSError:
        pass


def legacy_journal_state(journal_path: Optional[str] = None) -> str:
    """Only a definite missing entry is clear; do not follow links."""
    try:
        os.lstat(JOURNAL_FILE if journal_path is None else journal_path)
    except FileNotFoundError:
        return "absent"
    except OSError:
        return "unavailable"
    return "present"


def _legacy_recovery_blocked(cfg):
    try:
        from sys_optimizer.cli import _auto_actions_paused
        from sys_optimizer.core import destructive_blocked_reason
        gate = _auto_actions_paused(cfg)
        if not isinstance(gate, dict) or gate.get("paused") is not False:
            return ((gate.get("reason") if isinstance(gate, dict) else None)
                    or "recovery_safety_unverified")
        return destructive_blocked_reason(cfg, require_explicit_flags=True)
    except Exception:
        return "recovery_safety_unverified"


def journal_recover(journal_path: Optional[str] = None,
                    restore_fn: Optional[Callable] = None, *, cfg=None) -> Dict[str, Any]:
    """Inspect first. Only mutate pending legacy recovery in a verified active state."""
    journal_path = JOURNAL_FILE if journal_path is None else journal_path
    try:
        fd = os.open(journal_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise ValueError("not a regular journal")
            with open(fd, encoding="utf-8", closefd=False) as fh:
                rec = json.load(fh)
        finally:
            os.close(fd)
    except FileNotFoundError:
        return {"recovered": 0, "status": "no_journal", "unresolved": 0}
    except (OSError, ValueError):
        return {"recovered": 0, "status": "journal_unreadable", "unresolved": 1}
    if not isinstance(rec, dict) or not isinstance(rec.get("entries"), list):
        return {"recovered": 0, "status": "journal_corrupt", "unresolved": 1}
    entries = rec["entries"]
    restored, skipped, outstanding = 0, 0, []

    def pause_if_needed(remaining):
        reason = _legacy_recovery_blocked(cfg)
        if reason:
            # Keep all original intent, including after a partial attempt.
            return {"status": "legacy_recovery_paused", "safety_gate": reason,
                    "action": rec.get("action"), "recovered": restored,
                    "skipped": skipped, "unresolved": max(1, len(outstanding) + remaining)}
        return None

    paused = pause_if_needed(len(entries))
    if paused:
        return paused
    for index, entry in enumerate(entries):
        if (not isinstance(entry, dict) or any(
                not isinstance(entry.get(k), str) or not entry[k] or chr(0) in entry[k]
                for k in ("from", "to"))):
            outstanding.append(entry)
            skipped += 1
            continue
        original, moved = entry.get("from"), entry.get("to")
        if original and moved and not os.path.exists(original) and os.path.exists(moved):
            try:
                parent = os.path.dirname(original) or "."
                if not os.path.isdir(parent):
                    paused = pause_if_needed(len(entries) - index)
                    if paused:
                        return paused
                    os.makedirs(parent, exist_ok=True)
                paused = pause_if_needed(len(entries) - index)
                if paused:
                    return paused
                (restore_fn or shutil.move)(moved, original)
                if os.path.exists(original):
                    restored += 1
                else:
                    outstanding.append(entry)
                    skipped += 1
            except OSError:
                outstanding.append(entry)
                skipped += 1
        elif original and os.path.exists(original):
            skipped += 1  # historical format: entry already in place
        else:
            outstanding.append(entry)
            skipped += 1
    paused = pause_if_needed(0)
    if paused:
        return paused
    if outstanding:
        rec["entries"] = outstanding
        rec["status"] = "recovery_incomplete"
        try:
            _write_json(journal_path, rec)
        except OSError:
            pass
        return {"recovered": restored, "skipped": skipped, "unresolved": len(outstanding),
                "status": "recovery_incomplete", "action": rec.get("action")}
    journal_complete(journal_path)
    if legacy_journal_state(journal_path) != "absent":
        return {"recovered": restored, "skipped": skipped, "unresolved": 1,
                "status": "journal_retirement_unconfirmed", "action": rec.get("action")}
    return {"recovered": restored, "skipped": skipped, "unresolved": 0,
            "status": "rolled_back", "action": rec.get("action")}


def _write_json(path: str, data: Dict) -> None:
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh)
    os.replace(tmp, path)


# ------------------------------------------------------- quarantine vault
def quarantine_file(path: str, reason: str,
                    vault_dir: str = QUARANTINE_DIR) -> Dict[str, Any]:
    """Isolated recoverable quarantine: separate folder, no-exec perms,
    integrity hash recorded. Never permanently deletes."""
    if not os.path.isfile(path):
        return {"ok": False, "reason": "missing"}
    os.makedirs(vault_dir, exist_ok=True)
    try:
        os.chmod(vault_dir, 0o700)
    except OSError:
        pass
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    dest = os.path.join(vault_dir, "{}-{}".format(
        int(time.time()), os.path.basename(path)))
    shutil.move(path, dest)
    try:
        os.chmod(dest, 0o400)  # read-only, no execute
    except OSError:
        pass
    meta = {"original": path, "quarantined": dest, "reason": reason,
            "sha256": digest.hexdigest(), "epoch": int(time.time())}
    _write_json(dest + ".meta.json", meta)
    return {"ok": True, **meta}


def quarantine_restore(meta_path: str) -> Dict[str, Any]:
    try:
        with open(meta_path, encoding="utf-8") as fh:
            meta = json.load(fh)
    except (OSError, ValueError):
        return {"ok": False, "reason": "bad_meta"}
    src, dest = meta.get("quarantined"), meta.get("original")
    if not src or not dest or not os.path.isfile(src):
        return {"ok": False, "reason": "missing_quarantined"}
    if os.path.exists(dest):
        return {"ok": False, "reason": "original_exists"}
    digest = hashlib.sha256()
    with open(src, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    if digest.hexdigest() != meta.get("sha256"):
        return {"ok": False, "reason": "integrity_mismatch"}
    os.makedirs(os.path.dirname(dest) or ".", exist_ok=True)
    try:
        os.chmod(src, 0o600)
    except OSError:
        pass
    shutil.move(src, dest)
    return {"ok": True, "restored": dest}


# ------------------------------------------------------- coverage report
def coverage_report(scanned: Sequence[str], excluded: Sequence[str],
                    inaccessible: Sequence[str]) -> Dict[str, Any]:
    total = len(scanned) + len(excluded) + len(inaccessible)
    return {"scanned": list(scanned), "excluded": list(excluded),
            "inaccessible": list(inaccessible),
            "coverage_pct": round(100.0 * len(scanned) / total, 1)
            if total else None,
            "complete_claim_allowed": not inaccessible}


# ------------------------------------------------------- update verification
def verify_sha256(path: str, expected_hex: str) -> bool:
    digest = hashlib.sha256()
    try:
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                digest.update(chunk)
    except OSError:
        return False
    return digest.hexdigest().lower() == str(expected_hex).lower()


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


def verify_release(manifest: Dict[str, Any], artifact_path: str,
                   public_key_hex: str = RELEASE_PUBLIC_KEY_HEX) -> Dict[str, Any]:
    """Verify BOTH sha256 integrity AND Ed25519 authenticity of the
    signed manifest before any update is applied. No verification,
    no update."""
    expected = manifest.get("sha256") or ""
    if manifest.get("artifact") != os.path.basename(artifact_path):
        return {"ok": False, "reason": "artifact_name_mismatch"}
    if not verify_sha256(artifact_path, expected):
        return {"ok": False, "reason": "sha256_mismatch"}
    if not _manifest_signature_ok(manifest, public_key_hex):
        return {"ok": False, "reason": "signature_invalid"}
    return {"ok": True, "version": manifest.get("version")}


def _manifest_signature_ok(manifest: Dict[str, Any],
                           public_key_hex: str) -> bool:
    """v2 manifests sign canonical JSON; v1 signed
    "version:artifact:sha256". Either must verify exactly."""
    sig_hex = manifest.get("signature_hex") or ""
    body = {k: manifest.get(k) for k in
            ("version", "artifact", "sha256", "files")
            if manifest.get(k) is not None}
    payloads = [
        json.dumps(body, sort_keys=True, separators=(",", ":")).encode(),
        "{}:{}:{}".format(manifest.get("version"),
                          manifest.get("artifact"),
                          manifest.get("sha256")).encode(),
    ]
    for payload in payloads:
        try:
            if ed25519_verify(bytes.fromhex(public_key_hex), payload,
                              bytes.fromhex(sig_hex)):
                return True
        except ValueError:
            continue
    return False


def verify_payload(manifest: Dict[str, Any], root: str,
                   public_key_hex: str = RELEASE_PUBLIC_KEY_HEX
                   ) -> Dict[str, Any]:
    """Verify an extracted/cloned payload tree against a signed v2
    manifest (per-file SHA-256 + Ed25519). Fail-closed."""
    files = manifest.get("files")
    if not isinstance(files, dict) or not files:
        return {"ok": False, "reason": "no_payload_file_list"}
    if not _manifest_signature_ok(manifest, public_key_hex):
        return {"ok": False, "reason": "signature_invalid"}
    if manifest.get("artifact") == "payload":
        digest = hashlib.sha256(json.dumps(
            files, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
        if digest != str(manifest.get("sha256") or "").lower():
            return {"ok": False, "reason": "payload_digest_mismatch"}
    for rel, expected in sorted(files.items()):
        path = os.path.join(root, rel)
        if os.path.islink(path) or not os.path.isfile(path):
            return {"ok": False, "reason": "payload_missing:" + rel}
        if not verify_sha256(path, str(expected)):
            return {"ok": False, "reason": "payload_hash_mismatch:" + rel}
    return {"ok": True, "version": manifest.get("version"),
            "files": len(files)}


# ------------------------------------------------------- benchmark regression
def benchmark_regression(baseline: Dict[str, float],
                         current: Dict[str, float],
                         tolerance_pct: float = 20.0) -> Dict[str, Any]:
    regressions = []
    for key, base in baseline.items():
        cur = current.get(key)
        if cur is None or not base:
            continue
        change = 100.0 * (cur - base) / base
        if change > tolerance_pct:
            regressions.append({"metric": key, "baseline": base,
                                "current": cur,
                                "change_pct": round(change, 1)})
    return {"regressions": regressions, "ok": not regressions}


def run_benchmark(fn: Callable[[], Any], repeats: int = 5) -> Dict[str, float]:
    times = []
    for _ in range(max(1, repeats)):
        start = time.perf_counter()
        fn()
        times.append((time.perf_counter() - start) * 1000.0)
    times.sort()
    return {"median_ms": round(times[len(times) // 2], 3),
            "min_ms": round(times[0], 3), "max_ms": round(times[-1], 3)}


# ------------------------------------------------------- notification dedup
SEVERITIES = ("low", "medium", "high", "critical")


class NotificationDeduper:
    def __init__(self, cooldown_sec: float = 1800):
        self.cooldown = cooldown_sec
        self._seen: Dict[str, float] = {}
        self._counts: Dict[str, int] = {}

    def should_send(self, key: str, severity: str, now: float) -> Dict[str, Any]:
        if severity not in SEVERITIES:
            severity = "medium"
        last = self._seen.get(key)
        self._counts[key] = self._counts.get(key, 0) + 1
        if severity == "critical":
            self._seen[key] = now
            return {"send": True, "grouped_count": self._counts[key],
                    "severity": severity}
        if last is not None and now - last < self.cooldown:
            return {"send": False, "grouped_count": self._counts[key],
                    "severity": severity, "reason": "cooldown"}
        self._seen[key] = now
        return {"send": True, "grouped_count": self._counts[key],
                "severity": severity}


# ------------------------------------------------------- safe mode + macOS
def safe_mode_activate(reason: str, path: str = SAFE_MODE_FILE) -> None:
    _write_json(path, {"active": True, "reason": reason,
                       "epoch": int(time.time())})


def safe_mode_active(path: str = SAFE_MODE_FILE) -> bool:
    """Missing file = inactive. Corrupt/unreadable state = ACTIVE
    (fail-closed): unknown safety state must block destructive work."""
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except FileNotFoundError:
        return False
    except (OSError, ValueError):
        return True
    if not isinstance(data, dict) or "active" not in data:
        return True
    value = data.get("active")
    if isinstance(value, bool):
        return value
    text = str(value).strip().lower()
    if text in ("1", "true", "yes", "on"):
        return True
    if text in ("0", "false", "no", "off", ""):
        return False
    return True


def macos_compatibility(version: Optional[str] = None,
                        min_supported: str = "13.0") -> Dict[str, Any]:
    version = version or platform.mac_ver()[0] or ""
    def parse(v):
        parts = [int(p) for p in re_split(v) if p.isdigit()]
        return tuple(parts) or (0,)
    supported = parse(version) >= parse(min_supported) if version else False
    return {"version": version or "unknown", "supported": supported,
            "mode": "normal" if supported else "safe_mode",
            "min_supported": min_supported}


def re_split(v: str) -> List[str]:
    out, cur = [], ""
    for ch in str(v):
        if ch.isdigit():
            cur += ch
        elif cur:
            out.append(cur); cur = ""
    if cur:
        out.append(cur)
    return out


def hardening_cycle(now: Optional[float] = None,
                    cfg: Optional[Dict] = None) -> Dict[str, Any]:
    """Startup/cycle hook: journal recovery + safe-mode check. Fail-safe."""
    actions = []
    rec = journal_recover(cfg=cfg)
    if rec.get("recovered"):
        actions.append("journal_recovered:{}".format(rec["recovered"]))
    if rec.get("status") == "legacy_recovery_paused":
        actions.append("journal_recovery_paused")
    try:
        compat = macos_compatibility()
    except Exception:
        compat = None
    if not isinstance(compat, dict):
        compat = {"supported": False, "version": "unknown"}
    if type(compat.get("supported")) is not bool:
        compat = dict(compat, supported=False)
    if not compat["supported"] and not safe_mode_active():
        safe_mode_activate("macos_incompatible:{}".format(compat.get("version", "unknown")))
    safe = safe_mode_active() or not compat["supported"]
    if safe:
        actions.append("safe_mode")
    return {"actions": actions, "safe_mode": safe, "macos": compat,
            "journal_recovery": rec}
