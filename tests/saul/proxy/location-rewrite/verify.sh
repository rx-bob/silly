#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/../../../.." && pwd)
saul_dir=${SAUL_DIR:-"$root/../libsaul"}
saul=${SAUL:-"$saul_dir/zig-out/bin/saul"}
if [ ! -x "$saul" ]; then
    (cd "$saul_dir" && zig build)
fi
"$saul" check "$root/laws/proxy/location-rewrite/LocationRewrite.laws.saul" \
    "$root/proofs/proxy/location-rewrite/LocationRewrite.proof.saul"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
library_path="$saul_dir/zig-out/lib"
export LIBRARY_PATH="$library_path${LIBRARY_PATH:+:$LIBRARY_PATH}"
export LD_LIBRARY_PATH="$library_path${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export DYLD_LIBRARY_PATH="$library_path${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}"
export GOOSE_HOME=${GOOSE_HOME:-"$work/goose"}
mkdir -p "$GOOSE_HOME"
cd "$root"
goose build tests/saul/proxy/location-rewrite/replay.goose --offline -o "$work/replay"
"$work/replay"
goose build cmd/silly-server/main.goose --offline -o "$work/silly-server"
py=${PYTHON_TLS13:-python3}
"$py" tests/saul/proxy/location-rewrite/wire.py "$work/silly-server"
"$py" tests/saul/proxy/location-rewrite/cost.py
"$py" tests/saul/proxy/location-rewrite/layout.py
