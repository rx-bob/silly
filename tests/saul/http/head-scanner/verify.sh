#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/../../../.." && pwd)
saul_dir=${SAUL_DIR:-"$root/../libsaul"}
(cd "$saul_dir" && zig build)
lib=$(CDPATH= cd -- "$saul_dir/zig-out/lib" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
cd "$root"
export LIBRARY_PATH="$lib:${LIBRARY_PATH:-}"
export LD_LIBRARY_PATH="$lib:${LD_LIBRARY_PATH:-}"
export DYLD_LIBRARY_PATH="$lib:${DYLD_LIBRARY_PATH:-}"
goose build tests/saul/http/head-scanner/subject.goose --offline --debug -o "$work/head-scanner"
python3 tests/saul/http/head-scanner/check_heads.py "$work/head-scanner"
