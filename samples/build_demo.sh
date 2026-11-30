#!/usr/bin/env sh
set -eu

repo=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
out=${1:-"$repo/site"}
mkdir -p "$out"
if command -v sentinel > /dev/null 2>&1; then
    sentinel build-demo "$repo/samples" "$out/index.html"
else
    "${PYTHON:-python3}" -m sentinellog build-demo "$repo/samples" "$out/index.html"
fi
test -s "$out/index.html"
