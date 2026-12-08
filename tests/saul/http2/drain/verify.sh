#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/../../../.." && pwd)
saul_dir=${SAUL_DIR:-"$root/../libsaul"}
saul=${SAUL:-"$saul_dir/zig-out/bin/saul"}

if [ ! -x "$saul" ]; then
    (cd "$saul_dir" && zig build)
fi

"$saul" check "$root/laws/http2/drain/Http2Drain.laws.saul" \
    "$root/proofs/http2/drain/Http2Drain.proof.saul"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
library_path="$saul_dir/zig-out/lib"
export LIBRARY_PATH="$library_path${LIBRARY_PATH:+:$LIBRARY_PATH}"
export LD_LIBRARY_PATH="$library_path${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export DYLD_LIBRARY_PATH="$library_path${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}"
export GOOSE_HOME=${GOOSE_HOME:-"$work/goose"}
cd "$root"
goose build tests/saul/http2/drain/replay.goose --offline --debug -o "$work/replay"
"$work/replay"

goose build tests/saul/http2/drain/managed_runtime.goose --offline --debug -o "$work/managed-runtime"
"${PYTHON_TLS13:-python3}" -B tests/saul/http2/drain/managed_runtime.py "$work/managed-runtime"
