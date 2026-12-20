#!/usr/bin/env bash
set -euo pipefail

# Remote legacy tags belong to a different signing channel.
case "${GIT_ALLOW_PROTOCOL:-}:${ORBIT_REPO_URL:-}" in
  file:file://*) ;;
  *) echo "Use the independently authenticated fresh installer." >&2; exit 2 ;;
esac
ORBIT_VERSION="${ORBIT_VERSION:-2.5.5}"
REPO_URL="$ORBIT_REPO_URL"

echo "=== ORBIT $ORBIT_VERSION One-Line Installer (signed release) ==="
if ! command -v git >/dev/null 2>&1; then
  echo "ERROR: git is required. Install Xcode Command Line Tools with: xcode-select --install" >&2
  exit 1
fi

stage="$(umask 077; mktemp -d "${TMPDIR:-/tmp}/orbit-quick-install.XXXXXXXX")"
readonly stage
trap 'rm -rf -- "$stage"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

# ORBIT_SRC_DIR used to name a persistent source checkout. Do not touch that
# path, even when it has a .git directory or an old .orbit-src-marker.
src="$stage/source"
echo "Fetching ORBIT v$ORBIT_VERSION into a temporary checkout..."
git clone --depth 1 --branch "v$ORBIT_VERSION" -- "$REPO_URL" "$src"

# Keep the original installer and its mandatory payload verification unchanged.
ORBIT_VERSION="$ORBIT_VERSION" bash "$src/scripts/install.sh"
