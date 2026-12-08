#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/../../../.." && pwd)
saul_dir=${SAUL_DIR:-"$root/../libsaul"}
saul_goose=${SAUL_GOOSE_DIR:-"$root/../saul.goose"}
saul=${SAUL:-"$saul_dir/zig-out/bin/saul"}
if [ ! -x "$saul" ]; then
    (cd "$saul_dir" && zig build)
fi
law="$root/laws/observability/status/StatusSnapshot.laws.saul"
proof="$root/proofs/observability/status/StatusSnapshot.proof.saul"
"$saul" check "$law" "$proof"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
ln -s "$saul_goose" "$work/saul.goose"
ln -s "$saul_dir" "$work/libsaul"
mkdir "$work/subject"
subject="$work/subject"
cp -R "$root/src" "$root/native" "$root/vendors" "$root/silly.goose" "$root/silly.build" "$subject/"
mkdir -p "$subject/tests/saul/observability" "$subject/laws/observability" "$subject/proofs/observability"
cp -R "$root/tests/saul/observability/status" "$subject/tests/saul/observability/"
cp -R "$root/laws/observability/status" "$subject/laws/observability/"
cp -R "$root/proofs/observability/status" "$subject/proofs/observability/"
export LIBRARY_PATH="$saul_dir/zig-out/lib${LIBRARY_PATH:+:$LIBRARY_PATH}"
export DYLD_LIBRARY_PATH="$saul_dir/zig-out/lib${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}"
export LD_LIBRARY_PATH="$saul_dir/zig-out/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export GOOSE_HOME="$work/goose"
mkdir "$GOOSE_HOME"
cd "$subject"
build() {
    goose build tests/saul/observability/status/replay.goose --offline -o "$work/replay"
}
build
"$work/replay"


publication=src/observability/status/publication.goose
cp "$publication" "$work/publication"
python3 - "$publication" <<'PYM'
from pathlib import Path
import sys
p = Path(sys.argv[1])
s = p.read_text()
needle = " || frame.sequence <= source.frames[frame.owner].sequence"
assert s.count(needle) == 1
p.write_text(s.replace(needle, "", 1))
PYM
build
if "$work/replay" > "$work/negative" 2>&1; then
    echo "stale sequence mutation unexpectedly passed" >&2
    exit 1
fi
grep 'status-snapshot mismatch: publish.*sequence' "$work/negative"
cp "$work/publication" "$publication"

observer=src/server/core/server_observer.goose
cp "$observer" "$work/observer"
python3 - "$observer" <<'PYM'
from pathlib import Path
import sys
p = Path(sys.argv[1])
s = p.read_text()
needle = "    if !connection.completion_pending {"
assert s.count(needle) == 1
p.write_text(s.replace(needle, "    if false {", 1))
PYM
build
if "$work/replay" > "$work/negative" 2>&1; then
    echo "duplicate terminal mutation unexpectedly passed" >&2
    exit 1
fi
grep 'status-snapshot mismatch: finish.*delivered' "$work/negative"
echo "status-snapshot production controls passed"
