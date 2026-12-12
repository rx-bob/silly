#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/../../../.." && pwd)
saul_dir=${SAUL_DIR:-"$root/../libsaul"}
saul=${SAUL:-"$saul_dir/zig-out/bin/saul"}
if [ ! -x "$saul" ]; then
    (cd "$saul_dir" && zig build)
fi
"$saul" check "$root/laws/proxy/upstream-expect/UpstreamExpect.laws.saul" \
    "$root/proofs/proxy/upstream-expect/UpstreamExpect.proof.saul"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
library_path="$saul_dir/zig-out/lib"
export LIBRARY_PATH="$library_path${LIBRARY_PATH:+:$LIBRARY_PATH}"
export LD_LIBRARY_PATH="$library_path${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export DYLD_LIBRARY_PATH="$library_path${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}"
export GOOSE_HOME=${GOOSE_HOME:-"$work/goose"}
mkdir -p "$GOOSE_HOME"
cd "$root"

goose build tests/saul/proxy/upstream-expect/replay.goose --offline --debug -o "$work/replay"
SAUL_FAULT=none "$work/replay"

for fault in \
    off_sent_expect_header \
    body_pulled_while_waiting \
    early_103_released_body \
    duplicate_100_forwarded \
    rejected_upload_not_stopped \
    aborted_h1_socket_reused
do
    if SAUL_FAULT="$fault" "$work/replay" >/dev/null 2>&1; then
        echo "negative control $fault unexpectedly passed" >&2
        exit 1
    fi
done

goose build cmd/silly-server/main.goose --offline -O2 -o "$work/silly-server"
py=${PYTHON_TLS13:-python3}
"$py" tests/saul/proxy/upstream-expect/wire.py "$work/silly-server"
"$py" tests/saul/proxy/upstream-expect/cost.py "$work/silly-server"
"$py" tests/saul/proxy/upstream-expect/layout.py
