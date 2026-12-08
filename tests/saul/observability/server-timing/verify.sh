#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/../../../.." && pwd)
saul_dir=${SAUL_DIR:-"$root/../libsaul"}
saul_goose=${SAUL_GOOSE_DIR:-"$root/../saul.goose"}
saul=${SAUL:-"$saul_dir/zig-out/bin/saul"}
if [ ! -x "$saul" ]; then
    (cd "$saul_dir" && zig build)
fi
law="$root/laws/observability/server-timing/ServerTiming.laws.saul"
proof="$root/proofs/observability/server-timing/ServerTiming.proof.saul"
"$saul" check "$law" "$proof"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
export LIBRARY_PATH="$saul_dir/zig-out/lib${LIBRARY_PATH:+:$LIBRARY_PATH}"
export LD_LIBRARY_PATH="$saul_dir/zig-out/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export DYLD_LIBRARY_PATH="$saul_dir/zig-out/lib${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}"
export GOOSE_HOME=${GOOSE_HOME:-"$work/goose"}

cd "$root"
goose build tests/saul/observability/server-timing/replay.goose --offline --debug -o "$work/replay"
"$work/replay"

mkdir "$work/subject"
ln -s "$saul_goose" "$work/saul.goose"
ln -s "$saul_dir" "$work/libsaul"

subject="$work/subject"
cp -R "$root/src" "$root/native" "$root/vendors" "$root/silly.goose" "$root/silly.build" "$subject/"
mkdir -p "$subject/tests/saul/observability" "$subject/laws/observability" "$subject/proofs/observability"
cp -R "$root/tests/saul/observability/server-timing" "$subject/tests/saul/observability/"
cp -R "$root/tests/saul/observations" "$subject/tests/saul/"
cp -R "$root/laws/observability/server-timing" "$subject/laws/observability/"
cp -R "$root/proofs/observability/server-timing" "$subject/proofs/observability/"
cd "$subject"
python3 - <<'PYM'
from pathlib import Path
path = Path("src/server/io/server_buffers.goose")
source = path.read_text()
needle = """connection.timing[0].terminal_ms = if stamp >= 0 {
        stamp
    } else {
        timing_clock()
    };"""
assert source.count(needle) == 1
path.write_text(source.replace(needle, "connection.timing[0].terminal_ms = connection.timing[0].final_ms;"))
PYM
goose build tests/saul/observability/server-timing/replay.goose --offline --debug -o "$work/negative"
if "$work/negative" >"$work/negative.log" 2>&1; then
    echo "stale-duration production mutation unexpectedly passed" >&2
    exit 1
fi
grep 'h1-enforced-payload-ack production mismatch.*"field_path":\["duration"\]' "$work/negative.log"
echo "server timing production negative control rejected stale late duration"
