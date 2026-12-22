#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/../../../.." && pwd)
saul_dir=${SAUL_DIR:-"$root/../libsaul"}
saul_goose=${SAUL_GOOSE_DIR:-"$root/../saul.goose"}
saul=${SAUL:-"$saul_dir/zig-out/bin/saul"}
if [ ! -x "$saul" ]; then
    (cd "$saul_dir" && zig build)
fi
law="$root/laws/files/index/IndexSearch.laws.saul"
proof="$root/proofs/files/index/IndexSearch.proof.saul"
"$saul" check "$law" "$proof"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
ln -s "$saul_goose" "$work/saul.goose"
ln -s "$saul_dir" "$work/libsaul"
mkdir "$work/subject"
subject="$work/subject"
cp -R "$root/src" "$root/cmd" "$root/packages" "$root/native" "$root/vendors" "$root/silly.goose" "$root/silly.build" "$subject/"
mkdir -p "$subject/tests/saul/files" "$subject/laws/files" "$subject/proofs/files"
cp -R "$root/tests/saul/files/index" "$subject/tests/saul/files/"
cp -R "$root/laws/files/index" "$subject/laws/files/"
cp -R "$root/proofs/files/index" "$subject/proofs/files/"
export LIBRARY_PATH="$saul_dir/zig-out/lib${LIBRARY_PATH:+:$LIBRARY_PATH}"
export DYLD_LIBRARY_PATH="$saul_dir/zig-out/lib${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}"
export LD_LIBRARY_PATH="$saul_dir/zig-out/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export GOOSE_HOME="$work/goose"
mkdir "$GOOSE_HOME"
cd "$subject"

goose build tests/saul/files/index/replay.goose --offline -o "$work/replay"

SAUL_FAULT=none "$work/replay"

subj="tests/saul/files/index/subject.goose"
cp "$subj" "$work/subject.goose.orig"

idx=0
for fault in \
    reverse_candidate_order \
    probe_before_slash_redirect \
    serve_directory_candidate \
    follow_symlink_candidate \
    empty_list_falls_back_to_default \
    child_override_leaks_to_sibling \
    probe_on_regular_file \
    ignore_dirlisting_fallback
do
    idx=$((idx + 1))
    sed "s/const ACTIVE_FAULT: i64 = 0;/const ACTIVE_FAULT: i64 = $idx;/" "$work/subject.goose.orig" > "$subj"
    goose build tests/saul/files/index/replay.goose --offline -o "$work/replay-$fault"
    if "$work/replay-$fault" >/dev/null 2>&1; then
        echo "expected fault $fault to fail" >&2
        exit 1
    fi
done

cp "$work/subject.goose.orig" "$subj"
cd "$root"

if [ -f "$root/tests/saul/files/index/layout.py" ]; then
    python3 "$root/tests/saul/files/index/layout.py"
fi
if [ -f "$root/tests/saul/files/index/wire.py" ]; then
    python3 "$root/tests/saul/files/index/wire.py"
fi
if [ -f "$root/tests/saul/files/index/cost.py" ]; then
    python3 "$root/tests/saul/files/index/cost.py"
fi

echo "index search saul verification passed"
