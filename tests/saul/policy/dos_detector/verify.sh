#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/../../../.." && pwd)
saul_dir=${SAUL_DIR:-"$root/../libsaul"}
saul_goose=${SAUL_GOOSE_DIR:-"$root/../saul.goose"}
saul=${SAUL:-"$saul_dir/zig-out/bin/saul"}
if [ ! -x "$saul" ]; then
    (cd "$saul_dir" && zig build)
fi
law="$root/laws/policy/dos_detector/DosDetector.laws.saul"
proof="$root/proofs/policy/dos_detector/DosDetector.proof.saul"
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
cp -R "$root/tests/saul/policy/dos_detector" "$subject/tests/saul/policy/"
cp -R "$root/laws/policy/dos_detector" "$subject/laws/policy/"
cp -R "$root/proofs/policy/dos_detector" "$subject/proofs/policy/"
export LIBRARY_PATH="$saul_dir/zig-out/lib${LIBRARY_PATH:+:$LIBRARY_PATH}"
export DYLD_LIBRARY_PATH="$saul_dir/zig-out/lib${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}"
export LD_LIBRARY_PATH="$saul_dir/zig-out/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export GOOSE_HOME="$work/goose"
mkdir "$GOOSE_HOME"
cd "$subject"

goose build tests/saul/policy/dos_detector/replay.goose --offline -o "$work/replay"

SAUL_FAULT=none "$work/replay"

subj="tests/saul/policy/dos_detector/subject.goose"
cp "$subj" "$work/subject.goose.orig"

idx=0
for fault in \
    threshold_off_by_one \
    ban_never_expires \
    backward_tick_clears_ban \
    churn_evicts_active_ban \
    ipv4_mapped_bucket_split \
    ipv6_spelling_bucket_split \
    untrusted_xff_trusted \
    acl_allow_does_not_bypass_use_dos \
    error_doc_recurses_into_dos
do
    idx=$((idx + 1))
    sed "s/const ACTIVE_FAULT: i64 = 0;/const ACTIVE_FAULT: i64 = $idx;/" "$work/subject.goose.orig" > "$subj"
    goose build tests/saul/policy/dos_detector/replay.goose --offline -o "$work/replay-$fault"
    if "$work/replay-$fault" >/dev/null 2>&1; then
        echo "expected fault $fault to fail" >&2
        exit 1
    fi
    echo "fault $idx ($fault) failed as expected"
done

cp "$work/subject.goose.orig" "$subj"
cd "$root"

python3 "$root/tests/saul/policy/dos_detector/layout.py"
python3 "$root/tests/saul/policy/dos_detector/wire.py"
python3 "$root/tests/saul/policy/dos_detector/cost.py"

echo "dos_detector saul verification passed"
