#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/../../../.." && pwd)
saul_dir=${SAUL_DIR:-"$root/../libsaul"}
saul_goose=${SAUL_GOOSE_DIR:-"$root/../saul.goose"}
saul=${SAUL:-"$saul_dir/zig-out/bin/saul"}
if [ ! -x "$saul" ]; then
    (cd "$saul_dir" && zig build)
fi
law="$root/laws/http/compression/ResponseCompression.laws.saul"
proof="$root/proofs/http/compression/ResponseCompression.proof.saul"
"$saul" check "$law" "$proof"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
ln -s "$saul_goose" "$work/saul.goose"
ln -s "$saul_dir" "$work/libsaul"
mkdir "$work/subject"
subject="$work/subject"
cp -R "$root/src" "$root/cmd" "$root/packages" "$root/native" "$root/vendors" "$root/silly.goose" "$root/silly.build" "$subject/"
mkdir -p "$subject/tests/saul/http" "$subject/laws/http" "$subject/proofs/http"
cp -R "$root/tests/saul/http/compression" "$subject/tests/saul/http/"
cp -R "$root/laws/http/compression" "$subject/laws/http/"
cp -R "$root/proofs/http/compression" "$subject/proofs/http/"
export LIBRARY_PATH="$saul_dir/zig-out/lib${LIBRARY_PATH:+:$LIBRARY_PATH}"
export DYLD_LIBRARY_PATH="$saul_dir/zig-out/lib${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}"
export LD_LIBRARY_PATH="$saul_dir/zig-out/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export GOOSE_HOME="$work/goose"
mkdir "$GOOSE_HOME"
cd "$subject"

goose build tests/saul/http/compression/replay.goose --offline -o "$work/replay"

SAUL_FAULT=none "$work/replay"

subj="tests/saul/http/compression/subject.goose"
cp "$subj" "$work/subject.goose.orig"

idx=0
for fault in \
    reverse_codec_order \
    ignore_min_size \
    compress_already_encoded \
    ignore_no_transform \
    compress_non_compressible_mime \
    keep_strong_etag \
    omit_vary_header \
    leak_stream_slot_on_cancel \
    child_override_leaks_to_sibling \
    ignore_hint_off \
    ignore_hint_on_non_compressible \
    ignore_hint_codec_selection \
    leak_compress_hint_header \
    double_weaken_weak_etag
do
    idx=$((idx + 1))
    sed "s/const ACTIVE_FAULT: i64 = 0;/const ACTIVE_FAULT: i64 = $idx;/" "$work/subject.goose.orig" > "$subj"
    goose build tests/saul/http/compression/replay.goose --offline -o "$work/replay-$fault"
    if "$work/replay-$fault" >/dev/null 2>&1; then
        echo "expected fault $fault to fail" >&2
        exit 1
    fi
done

cp "$work/subject.goose.orig" "$subj"
cd "$root"

if [ -f "$root/tests/saul/http/compression/layout.py" ]; then
    python3 "$root/tests/saul/http/compression/layout.py"
fi
if [ -f "$root/tests/saul/http/compression/wire.py" ]; then
    python3 "$root/tests/saul/http/compression/wire.py"
fi
if [ -f "$root/tests/saul/http/compression/cost.py" ]; then
    python3 "$root/tests/saul/http/compression/cost.py"
fi

echo "compression saul verification passed"
