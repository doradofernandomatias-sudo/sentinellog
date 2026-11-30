#!/usr/bin/env sh
set -eu

repo=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
out=${1:-"$repo/site"}
mkdir -p "$out"
status=0
sentinel report --html --file "$repo/samples/auth.log" --output "$out/index.html" || status=$?
[ "$status" -eq 2 ]
test -s "$out/index.html"
chmod 644 "$out/index.html"
