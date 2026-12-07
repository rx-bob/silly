#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/../../../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
cd "$root"
cc -D_DEFAULT_SOURCE -DSILLY_ACCESS_TEST -std=c11 -Wall -Wextra -pthread native/access_log_sink.c \
    tests/runtime/fixtures/access_log/native_sink_check.c -o "$work/native-sink-check"
"$work/native-sink-check" >"$work/native-sink-stdout" 2>"$work/native-sink-stderr"
cat "$work/native-sink-stdout"
python3 - "$work/native-sink-stdout" "$work/native-sink-stderr" <<'PYCODE'
import pathlib
import re
import sys

summary = pathlib.Path(sys.argv[1]).read_text()
expected = int(re.search(r"expected_stalled_drops=(\d+)", summary).group(1))
notices = pathlib.Path(sys.argv[2]).read_text().splitlines()
assert len(notices) == 2, notices
broken = "silly: access log sink dropped 1 complete records after write failure"
notices.remove(broken)
assert notices[0] in {
    f"silly: access log sink dropped {expected} complete records",
    f"silly: access log sink dropped {expected} complete records after write failure",
}, notices
PYCODE
for mode in debug optimized; do
    if [ "$mode" = debug ]; then
        goose build tests/runtime/fixtures/access_log/access_log_fixture.goose --offline --debug -o "$work/fixture"
        goose build tests/runtime/fixtures/access_log/stream_access_fixture.goose --offline --debug -o "$work/stream-fixture"
        goose build tests/runtime/fixtures/access_log/pending_access_fixture.goose --offline --debug -o "$work/pending-fixture"
    else
        goose build tests/runtime/fixtures/access_log/access_log_fixture.goose --offline -O2 -o "$work/fixture"
        goose build tests/runtime/fixtures/access_log/stream_access_fixture.goose --offline -O2 -o "$work/stream-fixture"
        goose build tests/runtime/fixtures/access_log/pending_access_fixture.goose --offline -O2 -o "$work/pending-fixture"
    fi
    python3 tests/runtime/fixtures/access_log/check_access_log.py "$work/fixture"
    python3 tests/runtime/fixtures/access_log/check_stream_access.py "$work/stream-fixture"
    python3 tests/runtime/fixtures/access_log/check_pending_access.py "$work/pending-fixture"
done
