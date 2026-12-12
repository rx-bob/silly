#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/../../../.." && pwd)
saul_dir=${SAUL_DIR:-"$root/../libsaul"}
saul=${SAUL:-"$saul_dir/zig-out/bin/saul"}
if [ ! -x "$saul" ]; then
    (cd "$saul_dir" && zig build)
fi
"$saul" check "$root/laws/proxy/upstream-http2/UpstreamHttp2.laws.saul" \
    "$root/proofs/proxy/upstream-http2/UpstreamHttp2.proof.saul"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
library_path="$saul_dir/zig-out/lib"
export LIBRARY_PATH="$library_path${LIBRARY_PATH:+:$LIBRARY_PATH}"
export LD_LIBRARY_PATH="$library_path${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export DYLD_LIBRARY_PATH="$library_path${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}"
export GOOSE_HOME=${GOOSE_HOME:-"$work/goose"}
mkdir -p "$GOOSE_HOME"
cd "$root"

goose build tests/saul/proxy/upstream-http2/replay.goose --offline --debug -o "$work/replay"
SAUL_FAULT=none "$work/replay"

for fault in \
    ratio_zero_enabled_h2 \
    cleartext_used_without_force \
    cleartext_used_under_partial_ratio \
    stream_cap_exceeded_no_overflow \
    cross_tls_verify_session_shared \
    proxy_protocol_reused_session \
    h1_fallback_multiplexed \
    expired_idle_session_reused
do
    if SAUL_FAULT="$fault" "$work/replay" >/dev/null 2>&1; then
        echo "negative control $fault unexpectedly passed" >&2
        exit 1
    fi
done

goose build cmd/silly-server/main.goose --offline -O2 -o "$work/silly-server"
py=${PYTHON_TLS13:-python3}
"$py" tests/saul/proxy/upstream-http2/wire.py "$work/silly-server"
"$py" tests/saul/proxy/upstream-http2/cost.py "$work/silly-server"
"$py" tests/saul/proxy/upstream-http2/layout.py
