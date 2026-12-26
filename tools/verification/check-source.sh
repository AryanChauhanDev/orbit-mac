#!/bin/bash
# Run the source inventory in a disposable checkout of HEAD, under a private HOME.
set -euo pipefail
cd "$(dirname "$0")/../.."
python=$(command -v "${ORBIT_PYTHON:-python3.12}")
umask 077
tmp=$(mktemp -d /private/tmp/orbit-source.XXXXXXXX)
trap 'rm -rf -- "$tmp"' EXIT
mkdir "$tmp/home" "$tmp/tmp" "$tmp/repo"
git archive HEAD | tar -xf - -C "$tmp/repo"
cd "$tmp/repo"
env -i HOME="$tmp/home" TMPDIR="$tmp/tmp" LANG=en_US.UTF-8 \
    PATH="$(dirname "$python"):/usr/bin:/bin:/usr/sbin:/sbin" \
    "$python" -B -s tools/verification/source_suite.py "$tmp/result.json"
