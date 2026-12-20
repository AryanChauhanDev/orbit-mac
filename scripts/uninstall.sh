#!/usr/bin/env bash
set -euo pipefail

# ORBIT uninstaller. Removes ONLY Orbit-managed files and LaunchAgents;
# user data is preserved unless --purge is given explicitly.
ORBIT_VERSION="${ORBIT_VERSION:-2.5.5}"

PURGE=0
NO_LAUNCHD=0
DRY_RUN=0
for arg in "$@"; do
  case "$arg" in
    --purge) PURGE=1 ;;
    --no-launchd) NO_LAUNCHD=1 ;;
    --dry-run) DRY_RUN=1 ;;
    -h|--help)
      cat <<EOF
ORBIT $ORBIT_VERSION Uninstaller for macOS

Usage: ./scripts/uninstall.sh [OPTIONS]
  --purge       Also remove ~/.local/share/sys-optimizer (history.db & backups) and ~/.config/sys-optimizer.conf
  --no-launchd  Skip launchctl bootout (useful for CI and isolated temp-HOME tests)
  --dry-run     Preview what would be removed, without removing anything
  -h, --help    Show this help

Default (no --purge): removes Orbit binaries, modules, UI and both
LaunchAgents only. Preserves ~/.local/share/sys-optimizer (history.db,
backups, venv), config, and every non-Orbit file.
EOF
      exit 0
      ;;
    *)
      echo "uninstall.sh: unknown option '$arg'" >&2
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

# Safety: never operate on an empty or root HOME.
if [[ -z "${HOME:-}" || "$HOME" == "/" ]]; then
  echo "ERROR: HOME is unset or '/' — refusing to uninstall." >&2
  exit 1
fi

UID_NUM="$(id -u)"
PLIST_DEST="$HOME/Library/LaunchAgents/com.user.sys-optimizer.plist"
WATCHDOG_DEST="$HOME/Library/LaunchAgents/com.user.sys-optimizer.watchdog.plist"
LOCAL_BIN="$HOME/.local/bin"

remove() {  # remove one path, honouring --dry-run
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[dry-run] Would remove: $1"
  else
    rm -rf "$1"
  fi
}

if [[ "$NO_LAUNCHD" -eq 0 && "$DRY_RUN" -eq 0 ]] && command -v launchctl >/dev/null 2>&1; then
  launchctl bootout "gui/${UID_NUM}/com.user.sys-optimizer" 2>/dev/null || true
  launchctl bootout "gui/${UID_NUM}/com.user.sys-optimizer.watchdog" 2>/dev/null || true
fi

# Both LaunchAgents (main + watchdog); other agents untouched.
remove "$PLIST_DEST"
remove "$WATCHDOG_DEST"

# Orbit binaries. sysopt/orbit are symlinks we created: remove them only
# if they still point at Orbit's binary, so a user's own file with that
# name is never deleted.
remove "$LOCAL_BIN/sys-auto-optimize"
remove "$LOCAL_BIN/orbit-ui"
remove "$LOCAL_BIN/orbit-verify-gates"
for link in sysopt orbit; do
  if [[ -L "$LOCAL_BIN/$link" ]]; then
    target="$(readlink "$LOCAL_BIN/$link")"
    if [[ "$target" == "$LOCAL_BIN/sys-auto-optimize" || "$target" == *"/sys-auto-optimize" ]]; then
      remove "$LOCAL_BIN/$link"
    else
      echo "Preserved $LOCAL_BIN/$link (symlink to $target, not Orbit's)"
    fi
  elif [[ -e "$LOCAL_BIN/$link" ]]; then
    echo "Preserved $LOCAL_BIN/$link (not an Orbit symlink)"
  fi
done

# Orbit code + UI only.
remove "$HOME/.local/lib/sys_optimizer"
remove "$HOME/.local/share/orbit-ui"

if [[ "$PURGE" -eq 1 ]]; then
  remove "$HOME/.local/share/sys-optimizer"
  remove "$HOME/.cache/sys-optimizer"
  remove "$HOME/.config/sys-optimizer.conf"
  remove "$HOME/.config/sys-optimizer.runtime"
  remove "$HOME/.config/sys-optimizer.emergency-disable"
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[dry-run] Would fully uninstall and purge ORBIT $ORBIT_VERSION (including history.db, backups, and config)."
  else
    echo "ORBIT $ORBIT_VERSION fully uninstalled and purged (including history.db, backups, and config)."
  fi
else
  if [[ "$DRY_RUN" -eq 1 ]]; then
    echo "[dry-run] Would uninstall ORBIT $ORBIT_VERSION, preserving ~/.local/share/sys-optimizer (history.db & backups) and ~/.config/sys-optimizer.conf."
  else
    echo "ORBIT $ORBIT_VERSION uninstalled. Preserved ~/.local/share/sys-optimizer (history.db & backups) and ~/.config/sys-optimizer.conf."
    echo "Re-run with --purge to remove data and config."
  fi
fi
