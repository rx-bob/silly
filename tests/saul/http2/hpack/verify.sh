#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/../../../.." && pwd)
saul_dir=${SAUL_DIR:-"$root/../libsaul"}
saul_goose=${SAUL_GOOSE_DIR:-"$root/../saul.goose"}
saul=${SAUL:-"$saul_dir/zig-out/bin/saul"}
if [ ! -x "$saul" ]; then
    (cd "$saul_dir" && zig build)
fi
"$saul" check "$root/laws/http2/hpack/HpackTable.laws.saul" "$root/proofs/http2/hpack/HpackTable.proof.saul"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
ln -s "$saul_goose" "$work/saul.goose"
ln -s "$saul_dir" "$work/libsaul"
mkdir "$work/subject"
subject="$work/subject"
cp -R "$root/src" "$root/vendors" "$subject/"
mkdir -p "$subject/tests/saul/http2" "$subject/laws/http2/hpack" "$subject/proofs/http2/hpack"
cp -R "$root/tests/saul/http2/hpack" "$subject/tests/saul/http2/"
cp "$root/laws/http2/hpack/HpackTable.laws.saul" "$subject/laws/http2/hpack/"
cp "$root/proofs/http2/hpack/HpackTable.proof.saul" "$subject/proofs/http2/hpack/"
export LIBRARY_PATH="$saul_dir/zig-out/lib${LIBRARY_PATH:+:$LIBRARY_PATH}"
export DYLD_LIBRARY_PATH="$saul_dir/zig-out/lib${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}"
export LD_LIBRARY_PATH="$saul_dir/zig-out/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export GOOSE_HOME="$work/goose"
mkdir "$GOOSE_HOME"
cd "$subject"
build() {
    goose build tests/saul/http2/hpack/replay.goose --offline -o "$work/replay"
}
build
"$work/replay"

python3 - "$subject/tests/saul/http2/hpack/subject.goose" <<'PY'
from pathlib import Path
import sys
p = Path(sys.argv[1])
s = p.read_text()
needle = 'decoder.byte_count,'
assert s.count(needle) == 1
p.write_text(s.replace(needle, 'decoder.byte_count + decoder.entry_count,', 1))
PY
build
if "$work/replay" > "$work/negative" 2>&1; then
    echo "wrong table-byte projection unexpectedly passed" >&2
    exit 1
fi
grep 'hpack-table mismatch:.*"field_path":\["bytes"\]' "$work/negative"
echo "hpack table production control passed"
