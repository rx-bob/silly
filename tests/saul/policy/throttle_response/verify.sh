#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/../../../.." && pwd)
saul_dir=${SAUL_DIR:-"$root/../libsaul"}
saul_goose=${SAUL_GOOSE_DIR:-"$root/../saul.goose"}
saul=${SAUL:-"$saul_dir/zig-out/bin/saul"}
if [ ! -x "$saul" ]; then
    (cd "$saul_dir" && zig build)
fi
law="$root/laws/policy/throttle_response/ThrottleResponse.laws.saul"
proof="$root/proofs/policy/throttle_response/ThrottleResponse.proof.saul"
"$saul" check "$law" "$proof"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
ln -s "$saul_goose" "$work/saul.goose"
ln -s "$saul_dir" "$work/libsaul"
mkdir "$work/subject"
subject="$work/subject"
cp -R "$root/src" "$root/cmd" "$root/packages" "$root/native" \
    "$root/vendors" "$root/silly.goose" "$root/silly.build" "$subject/"
mkdir -p "$subject/tests/saul/policy" "$subject/laws/policy" "$subject/proofs/policy"
cp -R "$root/tests/saul/policy/throttle_response" "$subject/tests/saul/policy/"
cp -R "$root/laws/policy/throttle_response" "$subject/laws/policy/"
cp -R "$root/proofs/policy/throttle_response" "$subject/proofs/policy/"
export LIBRARY_PATH="$saul_dir/zig-out/lib${LIBRARY_PATH:+:$LIBRARY_PATH}"
export DYLD_LIBRARY_PATH="$saul_dir/zig-out/lib${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}"
export LD_LIBRARY_PATH="$saul_dir/zig-out/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export GOOSE_HOME="$work/goose"
mkdir "$GOOSE_HOME"
cd "$subject"

goose build tests/saul/policy/throttle_response/replay.goose --offline -o "$work/replay"
"$work/replay"

subj="tests/saul/policy/throttle_response/subject.goose"
cp "$subj" "$work/subject.goose.orig"

idx=0
for fault in \
    zero_rate_accepted \
    invalid_header_not_stripped \
    off_scope_strips_header \
    zero_wait_busy_spin \
    backward_clock_grants_burst \
    stall_burst_unclamped \
    h2_hol_blocks_sibling \
    stale_generation_leaks_rate \
    status_modules_bit_collision
do
    idx=$((idx + 1))
    sed "s/const ACTIVE_FAULT: i64 = 0;/const ACTIVE_FAULT: i64 = $idx;/" "$work/subject.goose.orig" > "$subj"
    goose build tests/saul/policy/throttle_response/replay.goose --offline -o "$work/replay-$fault"
    if "$work/replay-$fault" >/dev/null 2>&1; then
        echo "expected fault $fault to fail" >&2
        exit 1
    fi
    echo "fault $idx ($fault) failed as expected"
done

cp "$work/subject.goose.orig" "$subj"
cd "$root"

if [ -f "$root/tests/saul/policy/throttle_response/layout.py" ]; then
    python3 "$root/tests/saul/policy/throttle_response/layout.py"
fi
if [ -f "$root/tests/saul/policy/throttle_response/wire.py" ]; then
    python3 "$root/tests/saul/policy/throttle_response/wire.py"
fi
if [ -f "$root/tests/saul/policy/throttle_response/cost.py" ]; then
    python3 "$root/tests/saul/policy/throttle_response/cost.py"
fi

echo "throttle_response saul verification passed"
