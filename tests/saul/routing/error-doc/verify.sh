#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/../../../.." && pwd)
saul_dir=${SAUL_DIR:-"$root/../libsaul"}
saul_goose=${SAUL_GOOSE_DIR:-"$root/../saul.goose"}
saul=${SAUL:-"$saul_dir/zig-out/bin/saul"}
if [ ! -x "$saul" ]; then
    (cd "$saul_dir" && zig build)
fi
law="$root/laws/routing/error-doc/ErrorDoc.laws.saul"
proof="$root/proofs/routing/error-doc/ErrorDoc.proof.saul"
"$saul" check "$law" "$proof"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
ln -s "$saul_goose" "$work/saul.goose"
ln -s "$saul_dir" "$work/libsaul"
mkdir "$work/subject"
subject="$work/subject"
cp -R "$root/src" "$root/cmd" "$root/packages" "$root/native" "$root/vendors" \
    "$root/silly.goose" "$root/silly.build" "$subject/"
mkdir -p "$subject/tests/saul/routing" "$subject/laws/routing" "$subject/proofs/routing"
cp -R "$root/tests/saul/routing/error-doc" "$subject/tests/saul/routing/"
cp -R "$root/laws/routing/error-doc" "$subject/laws/routing/"
cp -R "$root/proofs/routing/error-doc" "$subject/proofs/routing/"
export LIBRARY_PATH="$saul_dir/zig-out/lib${LIBRARY_PATH:+:$LIBRARY_PATH}"
export DYLD_LIBRARY_PATH="$saul_dir/zig-out/lib${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}"
export LD_LIBRARY_PATH="$saul_dir/zig-out/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export GOOSE_HOME="$work/goose"
mkdir "$GOOSE_HOME"
cd "$subject"

goose build tests/saul/routing/error-doc/replay.goose --offline -o "$work/replay"

SAUL_FAULT=none "$work/replay"

subj="tests/saul/routing/error-doc/subject.goose"
cp "$subj" "$work/subject.goose.orig"

idx=0
for fault in \
    accept_status_below_400 \
    allow_duplicate_same_scope \
    parent_wins_over_child_scope \
    overwrite_status_with_200 \
    leak_doc_etag_last_modified \
    drop_orig_allow_on_405 \
    replace_body_on_non_200_doc \
    ignore_reprocess_budget
do
    idx=$((idx + 1))
    sed "s/const ACTIVE_FAULT: i64 = 0;/const ACTIVE_FAULT: i64 = $idx;/" "$work/subject.goose.orig" > "$subj"
    goose build tests/saul/routing/error-doc/replay.goose --offline -o "$work/replay-$fault"
    if "$work/replay-$fault" >/dev/null 2>&1; then
        echo "expected fault $fault to fail" >&2
        exit 1
    fi
done

cp "$work/subject.goose.orig" "$subj"
cd "$root"

python3 "$root/tests/saul/routing/error-doc/layout.py"
python3 "$root/tests/saul/routing/error-doc/wire.py"
python3 "$root/tests/saul/routing/error-doc/cost.py"

echo "error-doc saul verification passed"
