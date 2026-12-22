#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/../../../.." && pwd)
saul_dir=${SAUL_DIR:-"$root/../libsaul"}
saul_goose=${SAUL_GOOSE_DIR:-"$root/../saul.goose"}
saul=${SAUL:-"$saul_dir/zig-out/bin/saul"}
if [ ! -x "$saul" ]; then
    (cd "$saul_dir" && zig build)
fi
law="$root/laws/files/mime/MimeDatabase.laws.saul"
proof="$root/proofs/files/mime/MimeDatabase.proof.saul"
"$saul" check "$law" "$proof"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
ln -s "$saul_goose" "$work/saul.goose"
ln -s "$saul_dir" "$work/libsaul"
mkdir "$work/subject"
subject="$work/subject"
cp -R "$root/src" "$root/cmd" "$root/packages" "$root/native" "$root/vendors" "$root/silly.goose" "$root/silly.build" "$subject/"
mkdir -p "$subject/tests/saul/files" "$subject/laws/files" "$subject/proofs/files"
cp -R "$root/tests/saul/files/mime" "$subject/tests/saul/files/"
cp -R "$root/laws/files/mime" "$subject/laws/files/"
cp -R "$root/proofs/files/mime" "$subject/proofs/files/"
export LIBRARY_PATH="$saul_dir/zig-out/lib${LIBRARY_PATH:+:$LIBRARY_PATH}"
export DYLD_LIBRARY_PATH="$saul_dir/zig-out/lib${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}"
export LD_LIBRARY_PATH="$saul_dir/zig-out/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export GOOSE_HOME="$work/goose"
mkdir "$GOOSE_HOME"
cd "$subject"

goose build tests/saul/files/mime/replay.goose --offline -o "$work/replay"

SAUL_FAULT=none "$work/replay"

subj="tests/saul/files/mime/subject.goose"
cp "$subj" "$work/subject.goose.orig"

idx=0
for fault in \
    settypes_keeps_inherited \
    removetypes_noop \
    child_leaks_to_sibling \
    fallback_ignores_setdefault \
    case_sensitive_lookup \
    drop_priority_metadata \
    drop_compressible_metadata \
    settypes_clobbers_default_type; do
    idx=$((idx + 1))
    sed "s/const ACTIVE_FAULT: i64 = 0;/const ACTIVE_FAULT: i64 = $idx;/" "$work/subject.goose.orig" > "$subj"
    goose build tests/saul/files/mime/replay.goose --offline -o "$work/replay"
    if SAUL_FAULT="$fault" "$work/replay" >/dev/null 2>&1; then
        echo "SAUL_FAULT=$fault unexpectedly passed" >&2
        exit 1
    fi
done
cp "$work/subject.goose.orig" "$subj"

if [ -f "$root/tests/saul/files/mime/layout.py" ]; then
    python3 "$root/tests/saul/files/mime/layout.py"
fi
if [ -f "$root/tests/saul/files/mime/wire.py" ]; then
    python3 "$root/tests/saul/files/mime/wire.py"
fi
if [ -f "$root/tests/saul/files/mime/cost.py" ]; then
    python3 "$root/tests/saul/files/mime/cost.py"
fi
