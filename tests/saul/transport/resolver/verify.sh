#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/../../../.." && pwd)
saul_dir=${SAUL_DIR:-"$root/../libsaul"}
saul_goose=${SAUL_GOOSE_DIR:-"$root/../saul.goose"}
saul=${SAUL:-"$saul_dir/zig-out/bin/saul"}
if [ ! -x "$saul" ]; then
    (cd "$saul_dir" && zig build)
fi
law="$root/laws/transport/resolver/ResolverConcurrency.laws.saul"
proof="$root/proofs/transport/resolver/ResolverConcurrency.proof.saul"
"$saul" check "$law" "$proof"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
ln -s "$saul_goose" "$work/saul.goose"
ln -s "$saul_dir" "$work/libsaul"
mkdir "$work/subject"
subject="$work/subject"
cp -R "$root/src" "$root/cmd" "$root/packages" "$root/native" \
    "$root/vendors" "$root/silly.goose" "$root/silly.build" "$subject/"
mkdir -p "$subject/tests/saul/transport" "$subject/laws/transport" "$subject/proofs/transport"
cp -R "$root/tests/saul/transport/resolver" "$subject/tests/saul/transport/"
cp -R "$root/laws/transport/resolver" "$subject/laws/transport/"
cp -R "$root/proofs/transport/resolver" "$subject/proofs/transport/"
export LIBRARY_PATH="$saul_dir/zig-out/lib${LIBRARY_PATH:+:$LIBRARY_PATH}"
export DYLD_LIBRARY_PATH="$saul_dir/zig-out/lib${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}"
export LD_LIBRARY_PATH="$saul_dir/zig-out/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export GOOSE_HOME="$work/goose"
mkdir "$GOOSE_HOME"
cd "$subject"

goose build tests/saul/transport/resolver/replay.goose --offline -o "$work/replay"
"$work/replay"

subj="tests/saul/transport/resolver/subject.goose"
cp "$subj" "$work/subject.goose.orig"

idx=0
for fault in \
    empty_host_accepted \
    mapped_v6_not_normalized \
    unbracketed_v6_accepted \
    numeric_spawns_worker \
    queue_full_not_rejected \
    cancelled_queued_still_resolved \
    stale_generation_delivered \
    double_cancel_kills_reused_slot \
    zero_threads_config_accepted \
    over_max_threads_config_accepted
do
    idx=$((idx + 1))
    sed "s/const ACTIVE_FAULT: i64 = 0;/const ACTIVE_FAULT: i64 = $idx;/" "$work/subject.goose.orig" > "$subj"
    goose build tests/saul/transport/resolver/replay.goose --offline -o "$work/replay-$fault"
    if "$work/replay-$fault" >/dev/null 2>&1; then
        echo "expected fault $fault to fail" >&2
        exit 1
    fi
    echo "fault $idx ($fault) failed as expected"
done

cp "$work/subject.goose.orig" "$subj"
cd "$root"

if [ -f "$root/tests/saul/transport/resolver/layout.py" ]; then
    python3 "$root/tests/saul/transport/resolver/layout.py"
fi
if [ -f "$root/tests/saul/transport/resolver/wire.py" ]; then
    python3 "$root/tests/saul/transport/resolver/wire.py"
fi
if [ -f "$root/tests/saul/transport/resolver/cost.py" ]; then
    python3 "$root/tests/saul/transport/resolver/cost.py"
fi

echo "resolver saul verification passed"
