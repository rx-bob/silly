#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/../../../.." && pwd)
saul_dir=${SAUL_DIR:-"$root/../libsaul"}
saul_goose=${SAUL_GOOSE_DIR:-"$root/../saul.goose"}
saul=${SAUL:-"$saul_dir/zig-out/bin/saul"}
if [ ! -x "$saul" ]; then
    (cd "$saul_dir" && zig build)
fi
law="$root/laws/observability/access-log-telemetry/AccessLogTelemetry.laws.saul"
proof="$root/proofs/observability/access-log-telemetry/AccessLogTelemetry.proof.saul"
"$saul" check "$law" "$proof"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
ln -s "$saul_goose" "$work/saul.goose"
ln -s "$saul_dir" "$work/libsaul"
mkdir "$work/subject"
subject="$work/subject"
cp -R "$root/src" "$root/native" "$root/vendors" "$root/silly.goose" "$root/silly.build" "$subject/"
mkdir -p "$subject/tests/saul/observability" "$subject/laws/observability" "$subject/proofs/observability"
cp -R "$root/tests/saul/observability/access-log-telemetry" "$subject/tests/saul/observability/"
cp -R "$root/laws/observability/access-log-telemetry" "$subject/laws/observability/"
cp -R "$root/proofs/observability/access-log-telemetry" "$subject/proofs/observability/"
export LIBRARY_PATH="$saul_dir/zig-out/lib${LIBRARY_PATH:+:$LIBRARY_PATH}"
export DYLD_LIBRARY_PATH="$saul_dir/zig-out/lib${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}"
export LD_LIBRARY_PATH="$saul_dir/zig-out/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export GOOSE_HOME="$work/goose"
mkdir "$GOOSE_HOME"
cd "$subject"

goose build tests/saul/observability/access-log-telemetry/replay.goose --offline -o "$work/replay"

SAUL_FAULT=none "$work/replay"

subj="tests/saul/observability/access-log-telemetry/subject.goose"
cp "$subj" "$work/subject.goose.orig"

idx=0
for fault in \
    capture_unused_clock \
    capture_unused_tls \
    leak_h2_field_on_h1 \
    leak_h3_field_on_h2 \
    mutate_orig_status_on_rewrite \
    negative_phase_duration \
    proxy_bytes_sum_mismatch \
    stale_telemetry_across_reset; do
    idx=$((idx + 1))
    sed "s/const ACTIVE_FAULT: i64 = 0;/const ACTIVE_FAULT: i64 = $idx;/" "$work/subject.goose.orig" > "$subj"
    goose build tests/saul/observability/access-log-telemetry/replay.goose --offline -o "$work/replay"
    if SAUL_FAULT="$fault" "$work/replay" >/dev/null 2>&1; then
        echo "SAUL_FAULT=$fault unexpectedly passed" >&2
        exit 1
    fi
done
cp "$work/subject.goose.orig" "$subj"

python3 "$root/tests/saul/observability/access-log-telemetry/layout.py"
python3 "$root/tests/saul/observability/access-log-telemetry/wire.py"
python3 "$root/tests/saul/observability/access-log-telemetry/cost.py"

echo "access-log-telemetry production controls passed"
