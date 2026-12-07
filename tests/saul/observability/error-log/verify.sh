#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/../../../.." && pwd)
saul_dir=${SAUL_DIR:-"$root/../libsaul"}
saul_goose=${SAUL_GOOSE_DIR:-"$root/../saul.goose"}
saul=${SAUL:-"$saul_dir/zig-out/bin/saul"}
if [ ! -x "$saul" ]; then
    (cd "$saul_dir" && zig build)
fi
law="$root/laws/observability/error-log/ErrorLog.laws.saul"
proof="$root/proofs/observability/error-log/ErrorLog.proof.saul"
"$saul" check "$law" "$proof"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
ln -s "$saul_goose" "$work/saul.goose"
ln -s "$saul_dir" "$work/libsaul"
mkdir "$work/subject"
subject="$work/subject"
cp -R "$root/src" "$root/native" "$root/vendors" "$root/silly.goose" "$root/silly.build" "$subject/"
mkdir -p "$subject/tests/saul/observability" "$subject/laws/observability" "$subject/proofs/observability"
cp -R "$root/tests/saul/observability/error-log" "$subject/tests/saul/observability/"
cp -R "$root/laws/observability/error-log" "$subject/laws/observability/"
cp -R "$root/proofs/observability/error-log" "$subject/proofs/observability/"
export LIBRARY_PATH="$saul_dir/zig-out/lib${LIBRARY_PATH:+:$LIBRARY_PATH}"
export DYLD_LIBRARY_PATH="$saul_dir/zig-out/lib${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}"
export LD_LIBRARY_PATH="$saul_dir/zig-out/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export GOOSE_HOME="$work/goose"
mkdir "$GOOSE_HOME"
cd "$subject"
build() {
    goose build tests/saul/observability/error-log/replay.goose --offline -o "$work/replay"
}
build
"$work/replay"

# Mutation controls alter only temporary copies of the ordinary logging policy.
policy=src/policy/response_policy.goose
cp "$policy" "$work/policy"
python3 - "$policy" <<'PY'
import sys
from pathlib import Path
p = Path(sys.argv[1])
s = p.read_text()
start = s.index("fn selected_request_errors")
end = s.index("\nfn ", start + 1)
section = s[start:end]
needle = "entry.prefix_bytes >= length"
assert section.count(needle) == 1
p.write_text(s[:start] + section.replace(needle, "(length < 0 || entry.prefix_bytes < length)", 1) + s[end:])
PY
build
if "$work/replay" > "$work/negative" 2>&1; then
    echo "reverse precedence mutation unexpectedly passed" >&2
    exit 1
fi
grep 'error-log mismatch.*select.*emit' "$work/negative"
echo "reverse precedence rejected by select/emit mismatch"
cp "$work/policy" "$policy"

reporter=src/server/policy/server_request_errors.goose
python3 - "$reporter" <<'PY'
import sys
from pathlib import Path
p = Path(sys.argv[1])
s = p.read_text()
needle = """    if connection.first_request_failure.len != 0 {
        return;
    }
    connection.first_request_failure.append(reason);"""
assert needle in s
p.write_text(s.replace(needle, """    if connection.first_request_failure.len == 0 {
        connection.first_request_failure.append(reason);
    }""", 1))
PY
build
if "$work/replay" > "$work/negative" 2>&1; then
    echo "repeat delivery mutation unexpectedly passed" >&2
    exit 1
fi
grep 'error-log mismatch.*terminal.*attempts' "$work/negative"
echo "repeat delivery rejected by terminal/attempts mismatch"
