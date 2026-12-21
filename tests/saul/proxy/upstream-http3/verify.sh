#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/../../../.." && pwd)
saul_dir=${SAUL_DIR:-"$root/../libsaul"}
saul=${SAUL:-"$saul_dir/zig-out/bin/saul"}
if [ ! -x "$saul" ]; then
    (cd "$saul_dir" && zig build)
fi
"$saul" check "$root/laws/proxy/upstream-http3/UpstreamHttp3.laws.saul" \
    "$root/proofs/proxy/upstream-http3/UpstreamHttp3.proof.saul"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
library_path="$saul_dir/zig-out/lib"
export LIBRARY_PATH="$library_path${LIBRARY_PATH:+:$LIBRARY_PATH}"
export LD_LIBRARY_PATH="$library_path${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export DYLD_LIBRARY_PATH="$library_path${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}"
export GOOSE_HOME=${GOOSE_HOME:-"$work/goose"}
mkdir -p "$GOOSE_HOME"
cd "$root"

goose build tests/saul/proxy/upstream-http3/replay.goose --offline --debug -o "$work/replay"
SAUL_FAULT=none "$work/replay"

for fault in \
    ratio_zero_enabled_h3 \
    http_cleartext_selected_h3 \
    unix_upstream_selected_h3 \
    proxy_protocol_selected_h3 \
    stream_cap_exceeded_no_overflow \
    goaway_draining_session_reused \
    cross_partition_ecn_or_tls_shared \
    expired_idle_session_reused \
    post_commit_unsafe_fallback
do
    if SAUL_FAULT="$fault" "$work/replay" "$fault" >/dev/null 2>&1; then
        echo "negative control $fault unexpectedly passed" >&2
        exit 1
    fi
done

python3 "$root/tests/saul/proxy/upstream-http3/layout.py"
python3 "$root/tests/saul/proxy/upstream-http3/wire.py"
python3 "$root/tests/saul/proxy/upstream-http3/cost.py"
