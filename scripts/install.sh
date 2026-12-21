#!/usr/bin/env bash
set -euo pipefail

# ORBIT installer (zero-sudo). The release version is bound three ways
# and all three must agree or the install aborts (fail-closed):
#   1. EXPECTED_VERSION below (this script is itself hash-bound in the
#      signed payload manifest, so it cannot be edited undetected),
#   2. the signed manifest's "version" field (Ed25519-verified),
#   3. ORBIT_VERSION env, if the caller sets it.
# An env override can therefore never mislabel a release or bypass
# anti-downgrade/replay protection.
EXPECTED_VERSION="2.5.5"
ORBIT_VERSION_REQUESTED="${ORBIT_VERSION:-}"
ORBIT_VERSION="$EXPECTED_VERSION"

DRY_RUN=0
NO_LAUNCHD=0
ROLLBACK=0
ROLLBACK_DIR=""
MANIFEST=""
ARTIFACT=""
ARTIFACT_MANIFEST=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) DRY_RUN=1; shift ;;
    --no-launchd) NO_LAUNCHD=1; shift ;;
    --manifest) MANIFEST="${2:-}"; shift 2 ;;
    --artifact) ARTIFACT="${2:-}"; shift 2 ;;
    --artifact-manifest) ARTIFACT_MANIFEST="${2:-}"; shift 2 ;;
    --allow-unsigned-dev) echo "Fresh installs require a signed payload." >&2; exit 2 ;;
    --allow-downgrade) echo "Downgrades are disabled." >&2; exit 2 ;;
    --rollback)
      ROLLBACK=1; shift
      if [[ $# -gt 0 && "$1" != --* ]]; then ROLLBACK_DIR="$1"; shift; fi
      ;;
    -h|--help)
      cat <<EOF
ORBIT $ORBIT_VERSION Installer for macOS (Zero-Sudo, Single 300s LaunchAgent)

Usage: ./scripts/install.sh [OPTIONS]
  --dry-run          Preview installation actions without writing files
  --no-launchd       Install without calling launchctl
  --manifest FILE    Signed payload manifest (default: orbit-manifest.json
                     in the payload root). Ed25519 + per-file SHA-256 are
                     verified before anything is overwritten.
  --artifact FILE --artifact-manifest FILE
                     Also verify a DMG artifact against its signed manifest.
  --rollback [DIR]   Restore previous install from backup DIR
                     (default: ~/.local/share/sys-optimizer/backups/previous-install)
                     Verifies backup hashes first; never touches user
                     data (history.db, config, backups) or other files.
  -h, --help         Show this help

Before overwriting, an existing install is backed up with a SHA-256
manifest and the backup is hash-verified; if verification fails the
install aborts before overwriting anything. After copying, installed
files are hash-verified against the source; on mismatch the previous
install is restored automatically.
EOF
      exit 0
      ;;
    *)
      echo "install.sh: unknown option '$1'" >&2
      exit 2
      ;;
  esac
done

# Fresh channel uses a private, separate HOME and never manages login agents.
NO_LAUNCHD=1
/usr/bin/env python3 -I - "$HOME" <<'FRESH_HOME'
import os, pwd, sys
from pathlib import Path
home = Path(sys.argv[1]).resolve(strict=True)
real = Path(pwd.getpwuid(os.getuid()).pw_dir).resolve()
if home in (real, Path("/")) or not home.is_dir() or home.stat().st_uid != os.getuid():
    sys.exit("Fresh channel requires an isolated HOME. Use the authenticated fresh bootstrap.")
for name in (".local", ".local/bin", ".local/lib", ".local/share", ".config", "Library", "Library/LaunchAgents"):
    if (home / name).is_symlink():
        sys.exit("Refusing linked install directory")
FRESH_HOME

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

LOCAL_BIN="$HOME/.local/bin"
LOCAL_LIB="$HOME/.local/lib/sys_optimizer"
OPT_SHARE="$HOME/.local/share/sys-optimizer"
UI_SHARE="$HOME/.local/share/orbit-ui"
CONF_DIR="$HOME/.config"
CONF_FILE="$CONF_DIR/sys-optimizer.conf"
LA_DIR="$HOME/Library/LaunchAgents"
PLIST_DEST="$LA_DIR/com.user.sys-optimizer.plist"
WATCHDOG_DEST="$LA_DIR/com.user.sys-optimizer.watchdog.plist"
VENV_DIR="$OPT_SHARE/venv"
BACKUPS_ROOT="$OPT_SHARE/backups"
PREVIOUS_LINK="$BACKUPS_ROOT/previous-install"

BIN_FILES=(sys-auto-optimize orbit-ui orbit-verify-gates)

sha256_file() {  # $1 = file; prints hex digest (macOS shasum / Linux sha256sum)
  if command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  elif command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    echo "ERROR: neither shasum nor sha256sum available for hash verification" >&2
    return 1
  fi
}

# Write manifest.sha256 inside $1 covering every regular file below it
# (relative paths, manifest itself excluded).
write_manifest() {
  local root="$1" f rel
  : > "$root/manifest.sha256.tmp"
  while IFS= read -r f; do
    rel="${f#"$root"/}"
    [[ "$rel" == "manifest.sha256" || "$rel" == "manifest.sha256.tmp" ]] && continue
    printf '%s  %s\n' "$(sha256_file "$f")" "$rel" >> "$root/manifest.sha256.tmp"
  done < <(find "$root" -type f | sort)  # Orbit filenames contain no newlines
  mv "$root/manifest.sha256.tmp" "$root/manifest.sha256"
}

# Verify every hash in $1/manifest.sha256. Returns non-zero on any mismatch.
verify_manifest() {
  local root="$1" hash rel actual
  [[ -f "$root/manifest.sha256" ]] || { echo "ERROR: no manifest in $root" >&2; return 1; }
  while read -r hash rel; do
    [[ -n "${hash:-}" && -n "${rel:-}" ]] || continue
    if [[ ! -f "$root/$rel" ]]; then
      echo "ERROR: backup file missing: $rel" >&2; return 1
    fi
    actual="$(sha256_file "$root/$rel")"
    if [[ "$actual" != "$hash" ]]; then
      echo "ERROR: hash mismatch for $rel (expected $hash, got $actual)" >&2
      return 1
    fi
  done < "$root/manifest.sha256"
}

# Snapshot the current Orbit install (modules, binaries, UI, plists) into
# $1. User data (history.db, config, backups) is deliberately NOT part of
# an install backup and is never restored over.
snapshot_install() {
  local dest="$1" b
  mkdir -p "$dest/lib" "$dest/bin" "$dest/ui" "$dest/launchagents"
  if [[ -d "$LOCAL_LIB" ]]; then
    cp -p "$LOCAL_LIB/"*.py "$dest/lib/" 2>/dev/null || true
  fi
  for b in "${BIN_FILES[@]}"; do
    [[ -f "$LOCAL_BIN/$b" ]] && cp -p "$LOCAL_BIN/$b" "$dest/bin/$b"
  done
  [[ -f "$UI_SHARE/server.py" ]] && cp -p "$UI_SHARE/server.py" "$dest/ui/server.py"
  [[ -f "$UI_SHARE/index.html" ]] && cp -p "$UI_SHARE/index.html" "$dest/ui/index.html"
  [[ -f "$PLIST_DEST" ]] && cp -p "$PLIST_DEST" "$dest/launchagents/com.user.sys-optimizer.plist"
  [[ -f "$WATCHDOG_DEST" ]] && cp -p "$WATCHDOG_DEST" "$dest/launchagents/com.user.sys-optimizer.watchdog.plist"
  if [[ -f "$OPT_SHARE/installed-version.txt" ]]; then
    cp -p "$OPT_SHARE/installed-version.txt" "$dest/installed-version.txt"
  fi
  write_manifest "$dest"
}

# Restore a verified snapshot from $1. Only Orbit-managed paths are
# touched; config/history/backups/other user files are preserved.
restore_snapshot() {
  local src="$1" b
  mkdir -p "$LOCAL_BIN" "$LOCAL_LIB" "$UI_SHARE" "$LA_DIR"
  rm -f "$LOCAL_LIB/"*.py
  cp -p "$src/lib/"*.py "$LOCAL_LIB/" 2>/dev/null || true
  for b in "${BIN_FILES[@]}"; do
    if [[ -f "$src/bin/$b" ]]; then
      cp -p "$src/bin/$b" "$LOCAL_BIN/$b"; chmod 755 "$LOCAL_BIN/$b"
    else
      rm -f "$LOCAL_BIN/$b"
    fi
  done
  if [[ -f "$LOCAL_BIN/sys-auto-optimize" ]]; then
    ln -sfn "$LOCAL_BIN/sys-auto-optimize" "$LOCAL_BIN/sysopt"
    ln -sfn "$LOCAL_BIN/sys-auto-optimize" "$LOCAL_BIN/orbit"
  fi
  [[ -f "$src/ui/server.py" ]] && cp -p "$src/ui/server.py" "$UI_SHARE/server.py"
  [[ -f "$src/ui/index.html" ]] && cp -p "$src/ui/index.html" "$UI_SHARE/index.html"
  if [[ -f "$src/launchagents/com.user.sys-optimizer.plist" ]]; then
    cp -p "$src/launchagents/com.user.sys-optimizer.plist" "$PLIST_DEST"
  fi
  if [[ -f "$src/launchagents/com.user.sys-optimizer.watchdog.plist" ]]; then
    cp -p "$src/launchagents/com.user.sys-optimizer.watchdog.plist" "$WATCHDOG_DEST"
  fi
  if [[ -f "$src/installed-version.txt" ]]; then
    mkdir -p "$OPT_SHARE"
    cp -p "$src/installed-version.txt" "$OPT_SHARE/installed-version.txt"
  fi
}


# --- Signed-release verification (embedded, pinned public key) ---
# The verifier is embedded in this script and never imports code from
# the payload being installed. Fail-closed: any signature/hash
# mismatch aborts before backup/overwrite, with no partial install.
verify_signed() {  # $@ = verify-release.py arguments
  "$PY_BIN" -I - "$@" <<'ORBIT_VERIFY_PY'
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
    ap.add_argument("--expect-version")
    args = ap.parse_args()
    try:
        with open(args.manifest, encoding="utf-8") as fh:
            manifest = json.load(fh)
    except (OSError, ValueError) as exc:
        print("VERIFY FAILED: manifest unreadable: %s" % exc, file=sys.stderr)
        return 1
    if args.expect_version and str(manifest.get("version")) != args.expect_version:
        print("VERIFY FAILED: manifest version %r != expected %r"
              % (manifest.get("version"), args.expect_version),
              file=sys.stderr)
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
        from pathlib import Path
        root = Path(args.payload_root)
        actual = set()
        for folder in ("src", "bin", "scripts", "launchd", "config"):
            base = root / folder
            if base.is_symlink() or not base.is_dir():
                return 1
            for path in base.rglob("*"):
                if path.is_symlink():
                    return 1
                if path.is_dir():
                    continue
                if not path.is_file():
                    return 1
                actual.add(path.relative_to(root).as_posix())
        if manifest.get("artifact") != "payload" or actual - {"scripts/build-release.sh"} != set(files):
            print("VERIFY FAILED: unexpected fresh payload inventory", file=sys.stderr)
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
sys.exit(main())
ORBIT_VERIFY_PY
}

bootstrap_launchd() {
  [[ "$NO_LAUNCHD" -eq 1 ]] && { echo "Skipped launchctl bootstrap (--no-launchd)."; return 0; }
  command -v launchctl >/dev/null 2>&1 || { echo "launchctl not found; skipping bootstrap."; return 0; }
  local uid_num; uid_num="$(id -u)"
  launchctl bootout "gui/${uid_num}/com.user.sys-optimizer" 2>/dev/null || true
  sleep 1
  [[ -f "$PLIST_DEST" ]] && launchctl bootstrap "gui/${uid_num}" "$PLIST_DEST"
  echo "Bootstrapped LaunchAgent: com.user.sys-optimizer (300s interval, Nice 15)"
  launchctl bootout "gui/${uid_num}/com.user.sys-optimizer.watchdog" 2>/dev/null || true
  if [[ -f "$WATCHDOG_DEST" ]]; then
    launchctl bootstrap "gui/${uid_num}" "$WATCHDOG_DEST" || true
    echo "Bootstrapped Watchdog LaunchAgent: com.user.sys-optimizer.watchdog (300s, alert if log silent >15 min)"
  fi
}

# ------------------------------------------------------------------ rollback
if [[ "$ROLLBACK" -eq 1 ]]; then
  TARGET="${ROLLBACK_DIR:-$PREVIOUS_LINK}"
  # Resolve symlink for the safety check / messages.
  if [[ -L "$TARGET" ]]; then TARGET="$(cd "$TARGET" && pwd)"; fi
  case "$TARGET" in
    "$BACKUPS_ROOT"/*) ;;
    *) echo "ERROR: rollback dir must be under $BACKUPS_ROOT (got $TARGET)" >&2; exit 1 ;;
  esac
  [[ -d "$TARGET" ]] || { echo "ERROR: no previous install backup at $TARGET" >&2; exit 1; }
  echo "ORBIT $ORBIT_VERSION rollback — verifying backup hashes in $TARGET"
  verify_manifest "$TARGET" || { echo "ERROR: backup verification failed; nothing restored." >&2; exit 1; }
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[dry-run] Backup verified. Would restore Orbit modules/binaries/UI/plists from $TARGET"
    echo "[dry-run] User data (history.db, config, backups) would be preserved."
    exit 0
  fi
  restore_snapshot "$TARGET"
  bootstrap_launchd
  echo "Rollback complete: restored previous Orbit install from $TARGET"
  echo "User data (history.db, config, backups) was preserved."
  exit 0
fi

# ------------------------------------------------------------------ install
# Detect Python 3.9+
PY_BIN=""
if [[ -n "${ORBIT_PYTHON:-}" && -x "${ORBIT_PYTHON}" ]]; then
  PY_BIN="$ORBIT_PYTHON"
elif command -v python3 >/dev/null 2>&1; then
  PY_BIN="$(command -v python3)"
elif [[ -x /usr/bin/python3 ]]; then
  PY_BIN="/usr/bin/python3"
else
  echo "ERROR: python3 (3.9+) is required but was not found in PATH." >&2
  exit 1
fi

PY_VER="$("$PY_BIN" -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}")')"
echo "ORBIT $ORBIT_VERSION Installer — Python $PY_VER ($PY_BIN)"

# Env version, if set, must match the bound release version exactly.
if [[ -n "$ORBIT_VERSION_REQUESTED" && "$ORBIT_VERSION_REQUESTED" != "$EXPECTED_VERSION" ]]; then
  echo "ERROR: ORBIT_VERSION=$ORBIT_VERSION_REQUESTED does not match this installer's bound release version $EXPECTED_VERSION; refusing mislabelled install." >&2
  exit 1
fi

# Verify release authenticity BEFORE backup/overwrite (fail-closed).
if [[ -z "$MANIFEST" && -f "$REPO_ROOT/orbit-manifest.json" ]]; then
  MANIFEST="$REPO_ROOT/orbit-manifest.json"
fi
if [[ -n "$ARTIFACT" || -n "$ARTIFACT_MANIFEST" ]]; then
  if [[ -z "$ARTIFACT" || -z "$ARTIFACT_MANIFEST" ]]; then
    echo "ERROR: --artifact and --artifact-manifest must be given together." >&2
    exit 1
  fi
  verify_signed --manifest "$ARTIFACT_MANIFEST" --artifact "$ARTIFACT" --expect-version "$EXPECTED_VERSION" || {
    echo "ERROR: artifact signature/SHA-256 verification failed; nothing installed." >&2
    exit 1
  }
fi
if [[ -n "$MANIFEST" ]]; then
  verify_signed --manifest "$MANIFEST" --payload-root "$REPO_ROOT" --expect-version "$EXPECTED_VERSION" || {
    echo "ERROR: payload signature/SHA-256 verification failed; nothing installed." >&2
    exit 1
  }
else
  echo "ERROR: no signed manifest found (orbit-manifest.json). Refusing unverified install." >&2
  exit 1
fi

# Anti-downgrade / replay protection: refuse to install an older
# signed release over a newer install (rollback stays available).
INSTALLED_VERSION="$(cat "$OPT_SHARE/installed-version.txt" 2>/dev/null || echo "")"
if [[ -n "$INSTALLED_VERSION" ]]; then
  NEWEST="$(printf '%s\n%s\n' "$INSTALLED_VERSION" "$ORBIT_VERSION" | sort -V | tail -1)"
  if [[ "$NEWEST" == "$INSTALLED_VERSION" && "$INSTALLED_VERSION" != "$ORBIT_VERSION" ]]; then
    echo "ERROR: installed version $INSTALLED_VERSION is newer than $ORBIT_VERSION; refusing downgrade." >&2
    echo "Use --rollback to restore the previous install, in the isolated fresh home." >&2
    exit 1
  fi
fi

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "[dry-run] Would back up existing install to $BACKUPS_ROOT/pre-install-<timestamp> with SHA-256 manifest and verify it before overwriting"
  echo "[dry-run] Would create directories under $HOME/.local and $HOME/.config"
  echo "[dry-run] Would create virtualenv at $VENV_DIR"
  echo "[dry-run] Would install sys_optimizer modules -> $LOCAL_LIB"
  echo "[dry-run] Would install orbit-ui -> $UI_SHARE"
  echo "[dry-run] Would install CLI binaries -> $LOCAL_BIN (plus sysopt & orbit symlinks)"
  echo "[dry-run] Would hash-verify installed files against source (auto-rollback on mismatch)"
  echo "[dry-run] Would install config -> $CONF_FILE (chmod 600, preserving existing)"
  echo "[dry-run] Would render LaunchAgent plist -> $PLIST_DEST"
  [[ "$NO_LAUNCHD" -eq 0 ]] && echo "[dry-run] Would validate plist and bootstrap com.user.sys-optimizer"
  exit 0
fi

mkdir -p "$LOCAL_BIN" "$LOCAL_LIB" "$OPT_SHARE/logs" "$OPT_SHARE/tmp" "$UI_SHARE" "$CONF_DIR" "$LA_DIR" "$BACKUPS_ROOT"
chmod 700 "$OPT_SHARE/logs" "$OPT_SHARE/tmp"

# Back up + hash-verify any existing install BEFORE overwriting anything.
BACKUP_DIR=""
if [[ -d "$LOCAL_LIB" ]] && compgen -G "$LOCAL_LIB/*.py" >/dev/null; then
  BACKUP_DIR="$BACKUPS_ROOT/pre-install-$(date +%Y%m%d-%H%M%S)"
  # Avoid collision on rapid re-runs within the same second.
  [[ -e "$BACKUP_DIR" ]] && BACKUP_DIR="${BACKUP_DIR}-$$"
  snapshot_install "$BACKUP_DIR"
  if ! verify_manifest "$BACKUP_DIR"; then
    echo "ERROR: pre-install backup failed hash verification; aborting before overwriting." >&2
    exit 1
  fi
  ln -sfn "$BACKUP_DIR" "$PREVIOUS_LINK"
  echo "Backed up existing install -> $BACKUP_DIR (SHA-256 manifest verified)"
  echo "Rollback with: ./scripts/install.sh --rollback"
fi

# Create stdlib-only virtualenv if absent. Orbit needs no pip packages,
# so --without-pip is primary (smaller, and works where ensurepip is
# unavailable); fall back to a full venv if that fails.
if [[ ! -x "$VENV_DIR/bin/python3" ]]; then
  if ! "$PY_BIN" -m venv --without-pip "$VENV_DIR" 2>/dev/null; then
    rm -rf "$VENV_DIR"
    "$PY_BIN" -m venv "$VENV_DIR"
  fi
fi

# Copy Python modules & UI
cp -p "$REPO_ROOT/src/sys_optimizer/"*.py "$LOCAL_LIB/"
cp -p "$REPO_ROOT/src/orbit_ui/server.py" "$UI_SHARE/server.py"
cp -p "$REPO_ROOT/src/orbit_ui/index.html" "$UI_SHARE/index.html"
chmod 755 "$UI_SHARE/server.py"

# Install CLI binaries & symlinks
for b in "${BIN_FILES[@]}"; do
  cp -p "$REPO_ROOT/bin/$b" "$LOCAL_BIN/$b"
  chmod 755 "$LOCAL_BIN/$b"
done
ln -sfn "$LOCAL_BIN/sys-auto-optimize" "$LOCAL_BIN/sysopt"
ln -sfn "$LOCAL_BIN/sys-auto-optimize" "$LOCAL_BIN/orbit"

# Hash-verify installed files against source; auto-rollback on mismatch.
verify_installed() {
  local f base
  for f in "$REPO_ROOT/src/sys_optimizer/"*.py; do
    base="$(basename "$f")"
    [[ "$(sha256_file "$f")" == "$(sha256_file "$LOCAL_LIB/$base")" ]] || return 1
  done
  for b in "${BIN_FILES[@]}"; do
    [[ "$(sha256_file "$REPO_ROOT/bin/$b")" == "$(sha256_file "$LOCAL_BIN/$b")" ]] || return 1
  done
  [[ "$(sha256_file "$REPO_ROOT/src/orbit_ui/server.py")" == "$(sha256_file "$UI_SHARE/server.py")" ]] || return 1
  [[ "$(sha256_file "$REPO_ROOT/src/orbit_ui/index.html")" == "$(sha256_file "$UI_SHARE/index.html")" ]] || return 1
}
if ! verify_installed; then
  echo "ERROR: installed files failed hash verification against source." >&2
  if [[ -n "$BACKUP_DIR" ]]; then
    echo "Restoring previous install from $BACKUP_DIR" >&2
    restore_snapshot "$BACKUP_DIR"
  fi
  exit 1
fi
echo "Installed files hash-verified against source."
# Precompile bytecode so the -B launcher reads .pyc instead of recompiling
# every cycle (measured cold-import cost); failure is non-fatal.
"$PY_BIN" -m compileall -q "$LOCAL_LIB" "$UI_SHARE/server.py" 2>/dev/null || true
printf '%s\n' "$ORBIT_VERSION" > "$OPT_SHARE/installed-version.txt"

# Install config with strict 0600 permissions ONLY if not already present
if [[ ! -f "$CONF_FILE" ]]; then
  cp -p "$REPO_ROOT/config/sys-optimizer.conf.example" "$CONF_FILE"
  chmod 600 "$CONF_FILE"
  echo "Created default config: $CONF_FILE (0600)"
else
  chmod 600 "$CONF_FILE"
  echo "Preserved existing config: $CONF_FILE"
fi

# Initialize the read-only dashboard's database only for an empty install.
# Existing databases belong to the user and the normal writer owns migrations.
if [[ ! -e "$OPT_SHARE/history.db" && ! -L "$OPT_SHARE/history.db" ]]; then
  "$VENV_DIR/bin/python3" -I -B - "$LOCAL_LIB" "$OPT_SHARE/history.db" <<'ORBIT_DB'
import os, sys
os.umask(0o077)
sys.path.insert(0, os.path.dirname(sys.argv[1]))
from sys_optimizer import core
core.close_writer_db(core.open_writer_db(sys.argv[2]))
ORBIT_DB
fi

# Render LaunchAgent plist from template
USER_NAME="${USER:-$(id -un)}"
sed -e "s|__HOME__|$HOME|g" -e "s|__USER__|$USER_NAME|g" \
  "$REPO_ROOT/launchd/com.user.sys-optimizer.plist.template" > "$PLIST_DEST"
chmod 644 "$PLIST_DEST"

sed -e "s|__HOME__|$HOME|g" -e "s|__USER__|$USER_NAME|g" \
  "$REPO_ROOT/launchd/com.user.sys-optimizer.watchdog.plist.template" > "$WATCHDOG_DEST"
chmod 644 "$WATCHDOG_DEST"

if command -v plutil >/dev/null 2>&1; then
  plutil -lint "$PLIST_DEST"
  plutil -lint "$WATCHDOG_DEST"
fi

bootstrap_launchd
if [[ "$NO_LAUNCHD" -eq 0 ]]; then
  "$LOCAL_BIN/sysopt" --daily-selftest || true
fi

echo ""
echo "ORBIT $ORBIT_VERSION installation complete!"
echo "Make sure \$HOME/.local/bin is in your PATH, then try:"
echo "  orbit --status"
echo "  sysopt --status"
echo "  sysopt --dry-run-optimize"
echo "  orbit-ui"
