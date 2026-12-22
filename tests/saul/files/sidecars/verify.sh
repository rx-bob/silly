#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/../../../.." && pwd)
saul_dir=${SAUL_DIR:-"$root/../libsaul"}
saul_goose=${SAUL_GOOSE_DIR:-"$root/../saul.goose"}
saul=${SAUL:-"$saul_dir/zig-out/bin/saul"}
if [ ! -x "$saul" ]; then
    (cd "$saul_dir" && zig build)
fi
law="$root/laws/files/sidecars/SidecarNegotiation.laws.saul"
proof="$root/proofs/files/sidecars/SidecarNegotiation.proof.saul"
"$saul" check "$law" "$proof"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
ln -s "$saul_goose" "$work/saul.goose"
ln -s "$saul_dir" "$work/libsaul"
mkdir "$work/subject"
subject="$work/subject"
cp -R "$root/src" "$root/cmd" "$root/packages" "$root/native" "$root/vendors" "$root/silly.goose" "$root/silly.build" "$subject/"
mkdir -p "$subject/tests/saul/files" "$subject/laws/files" "$subject/proofs/files"
cp -R "$root/tests/saul/files/sidecars" "$subject/tests/saul/files/"
cp -R "$root/laws/files/sidecars" "$subject/laws/files/"
cp -R "$root/proofs/files/sidecars" "$subject/proofs/files/"
export LIBRARY_PATH="$saul_dir/zig-out/lib${LIBRARY_PATH:+:$LIBRARY_PATH}"
export DYLD_LIBRARY_PATH="$saul_dir/zig-out/lib${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}"
export LD_LIBRARY_PATH="$saul_dir/zig-out/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export GOOSE_HOME="$work/goose"
mkdir "$GOOSE_HOME"
cd "$subject"

goose build tests/saul/files/sidecars/replay.goose --offline -o "$work/replay"

SAUL_FAULT=none "$work/replay"

subj="tests/saul/files/sidecars/subject.goose"
cp "$subj" "$work/subject.goose.orig"

idx=0
for fault in \
    reverse_codec_order \
    prefer_zstd_over_zst \
    serve_stale_sidecar \
    follow_symlink_sidecar \
    probe_when_disabled \
    probe_when_non_compressible \
    shared_etag_across_encodings \
    child_override_leaks_to_sibling
do
    idx=$((idx + 1))
    sed "s/const ACTIVE_FAULT: i64 = 0;/const ACTIVE_FAULT: i64 = $idx;/" "$work/subject.goose.orig" > "$subj"
    goose build tests/saul/files/sidecars/replay.goose --offline -o "$work/replay-$fault"
    if "$work/replay-$fault" >/dev/null 2>&1; then
        echo "expected fault $fault to fail" >&2
        exit 1
    fi
done

cp "$work/subject.goose.orig" "$subj"
cd "$root"

if [ -f "$root/tests/saul/files/sidecars/layout.py" ]; then
    python3 "$root/tests/saul/files/sidecars/layout.py"
fi
if [ -f "$root/tests/saul/files/sidecars/wire.py" ]; then
    python3 "$root/tests/saul/files/sidecars/wire.py"
fi
if [ -f "$root/tests/saul/files/sidecars/cost.py" ]; then
    python3 "$root/tests/saul/files/sidecars/cost.py"
fi

echo "sidecars saul verification passed"
