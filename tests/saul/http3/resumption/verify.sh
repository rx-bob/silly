#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/../../../.." && pwd)
saul_dir=${SAUL_DIR:-"$root/../libsaul"}
saul=${SAUL:-"$saul_dir/zig-out/bin/saul"}
if [ ! -x "$saul" ]; then
    (cd "$saul_dir" && zig build)
fi
"$saul" check "$root/laws/http3/resumption/Http3Resumption.laws.saul" \
    "$root/proofs/http3/resumption/Http3Resumption.proof.saul"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
library_path="$saul_dir/zig-out/lib:/opt/homebrew/opt/openssl@3/lib:/opt/homebrew/lib"
export CPATH="/opt/homebrew/opt/openssl@3/include:/opt/homebrew/include${CPATH:+:$CPATH}"
export LIBRARY_PATH="$library_path${LIBRARY_PATH:+:$LIBRARY_PATH}"
export LD_LIBRARY_PATH="$library_path${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export DYLD_LIBRARY_PATH="$library_path${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}"
export GOOSE_HOME=${GOOSE_HOME:-"$work/goose"}
mkdir -p "$GOOSE_HOME"
cd "$root"

goose build tests/saul/http3/resumption/replay.goose --offline --debug -o "$work/replay"
SAUL_FAULT=none "$work/replay"

for fault in \
    accept_ticket_when_off \
    allow_0rtt_on_decreased_tp \
    accept_expired_prev_key \
    allow_post_in_0rtt \
    skip_renew_on_prev_key
do
    if SAUL_FAULT="$fault" "$work/replay" >/dev/null 2>&1; then
        echo "negative control $fault unexpectedly passed" >&2
        exit 1
    fi
done

goose build cmd/silly-server/main.goose --offline -O2 -o "$work/silly-server"
py=${PYTHON_TLS13:-/opt/homebrew/bin/python3}
"$py" tests/saul/http3/resumption/wire.py "$work/silly-server"
