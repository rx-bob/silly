#!/bin/sh
set -eu

dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH= cd -- "$dir/../../../.." && pwd)
saul_dir=${SAUL_DIR:-"$root/../libsaul"}
saul=${SAUL:-"$saul_dir/zig-out/bin/saul"}
if [ ! -x "$saul" ]; then
    (cd "$saul_dir" && zig build)
fi

"$saul" check "$root/laws/http3/handshake/Http3Handshake.laws.saul" \
    "$root/proofs/http3/handshake/Http3Handshake.proof.saul"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
library_path="$saul_dir/zig-out/lib"
export LIBRARY_PATH="$library_path${LIBRARY_PATH:+:$LIBRARY_PATH}"
export LD_LIBRARY_PATH="$library_path${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export DYLD_LIBRARY_PATH="$library_path${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}"
export GOOSE_HOME=${GOOSE_HOME:-"$work/goose"}
mkdir -p "$GOOSE_HOME"
cd "$root"

goose build tests/saul/http3/handshake/replay.goose --offline --debug -o "$work/replay"
"$work/replay"

goose build cmd/silly-server/main.goose --offline -O2 -o "$work/silly-server"
py=${PYTHON_TLS13:-python3}
if [ -f "$dir/wire.py" ]; then
    "$py" "$dir/wire.py" "$work/silly-server"
fi
if [ -f "$dir/cost.py" ]; then
    "$py" "$dir/cost.py" "$work/silly-server"
fi
if [ -f "$dir/layout.py" ]; then
    "$py" "$dir/layout.py"
fi
