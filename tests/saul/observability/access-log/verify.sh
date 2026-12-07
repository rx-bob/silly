#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/../../../.." && pwd)
saul_dir=${SAUL_DIR:-"$root/../libsaul"}
saul_goose=${SAUL_GOOSE_DIR:-"$root/../saul.goose"}
saul=${SAUL:-"$saul_dir/zig-out/bin/saul"}
if [ ! -x "$saul" ]; then
    (cd "$saul_dir" && zig build)
fi
law="$root/laws/observability/access-log/AccessLog.laws.saul"
proof="$root/proofs/observability/access-log/AccessLog.proof.saul"
"$saul" check "$law" "$proof"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
ln -s "$saul_goose" "$work/saul.goose"
ln -s "$saul_dir" "$work/libsaul"
mkdir "$work/subject"
subject="$work/subject"
cp -R "$root/src" "$root/native" "$root/vendors" "$root/silly.goose" "$root/silly.build" "$subject/"
mkdir -p "$subject/tests/saul/observability" "$subject/laws/observability" "$subject/proofs/observability"
cp -R "$root/tests/saul/observability/access-log" "$subject/tests/saul/observability/"
cp -R "$root/laws/observability/access-log" "$subject/laws/observability/"
cp -R "$root/proofs/observability/access-log" "$subject/proofs/observability/"
export LIBRARY_PATH="$saul_dir/zig-out/lib${LIBRARY_PATH:+:$LIBRARY_PATH}"
export DYLD_LIBRARY_PATH="$saul_dir/zig-out/lib${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}"
export LD_LIBRARY_PATH="$saul_dir/zig-out/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export GOOSE_HOME="$work/goose"
mkdir "$GOOSE_HOME"
cd "$subject"
build() {
    goose build tests/saul/observability/access-log/replay.goose --offline -o "$work/replay"
}
build
"$work/replay"

observer=src/server/core/server_observer.goose
cp "$observer" "$work/observer"
python3 - "$observer" <<'PY'
from pathlib import Path
import sys
p = Path(sys.argv[1])
s = p.read_text()
needle = "    if !connection.completion_pending {"
assert s.count(needle) == 1
p.write_text(s.replace(needle, "    if false {", 1))
PY
build
if "$work/replay" > "$work/negative" 2>&1; then
    echo "once guard mutation unexpectedly passed" >&2
    exit 1
fi
grep 'access-log mismatch: finish.*order' "$work/negative"
cp "$work/observer" "$observer"

accounting=src/server/core/server_access_log.goose
cp "$accounting" "$work/accounting"
python3 - "$accounting" <<'PY'
from pathlib import Path
import sys
p = Path(sys.argv[1])
s = p.read_text()
needle = "let delta = next.payload_sent - prior.payload_sent"
assert s.count(needle) == 1
p.write_text(s.replace(needle, needle + " + next.prefix_sent - prior.prefix_sent + next.suffix_sent - prior.suffix_sent", 1))
PY
build
if "$work/replay" > "$work/negative" 2>&1; then
    echo "payload framing mutation unexpectedly passed" >&2
    exit 1
fi
grep 'access-log mismatch: write payload.*payload' "$work/negative"
cp "$work/accounting" "$accounting"

selection=src/routing/types/access_log_plan.goose
cp "$selection" "$work/selection"
python3 - "$selection" <<'PY'
from pathlib import Path
import sys
p = Path(sys.argv[1])
s = p.read_text()
needle = "if declaration.path_scope_id == path_scope_id {"
assert s.count(needle) == 1
p.write_text(s.replace(needle, "if declaration.path_scope_id == path_scope_id || plan.path_scopes[declaration.path_scope_id].host_scope == 2 {", 1))
PY
build
if "$work/replay" > "$work/negative" 2>&1; then
    echo "foreign scope mutation unexpectedly passed" >&2
    exit 1
fi
grep 'access-log mismatch: finish.*order' "$work/negative"
cp "$work/selection" "$selection"
echo "access-log production controls passed"
