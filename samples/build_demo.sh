#!/usr/bin/env sh
set -eu

repo=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
out=${1:-"$repo/site"}
mkdir -p "$out"
python "$repo/samples/build_demo.py" "$out/index.html"
test -s "$out/index.html"
