#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/../../../.." && pwd)
saul_dir=${SAUL_DIR:-"$root/../libsaul"}
saul_goose=${SAUL_GOOSE_DIR:-"$root/../saul.goose"}
saul=${SAUL:-"$saul_dir/zig-out/bin/saul"}
if [ ! -x "$saul" ]; then
    (cd "$saul_dir" && zig build)
fi
law="$root/laws/proxy/forward-connect/ForwardConnect.laws.saul"
proof="$root/proofs/proxy/forward-connect/ForwardConnect.proof.saul"
"$saul" check "$law" "$proof"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
ln -s "$saul_goose" "$work/saul.goose"
ln -s "$saul_dir" "$work/libsaul"
mkdir "$work/subject"
subject="$work/subject"
cp -R "$root/src" "$root/cmd" "$root/packages" "$root/native" \
    "$root/vendors" "$root/silly.goose" "$root/silly.build" "$subject/"
mkdir -p "$subject/tests/saul/proxy" "$subject/laws/proxy" "$subject/proofs/proxy"
cp -R "$root/tests/saul/proxy/forward-connect" "$subject/tests/saul/proxy/"
cp -R "$root/laws/proxy/forward-connect" "$subject/laws/proxy/"
cp -R "$root/proofs/proxy/forward-connect" "$subject/proofs/proxy/"
for d in /opt/homebrew/opt/libngtcp2/include /opt/homebrew/include; do
    if [ -d "$d" ]; then
        CPATH="${CPATH:+$CPATH:}$d"
    fi
done
for d in /opt/homebrew/opt/libngtcp2/lib /opt/homebrew/lib; do
    if [ -d "$d" ]; then
        LIBRARY_PATH="${LIBRARY_PATH:+$LIBRARY_PATH:}$d"
    fi
done
export CPATH
export LIBRARY_PATH="$saul_dir/zig-out/lib${LIBRARY_PATH:+:$LIBRARY_PATH}"
export DYLD_LIBRARY_PATH="$saul_dir/zig-out/lib${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}"
export LD_LIBRARY_PATH="$saul_dir/zig-out/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export GOOSE_HOME="$work/goose"
mkdir "$GOOSE_HOME"
cd "$subject"

goose build tests/saul/proxy/forward-connect/replay.goose --offline -o "$work/replay"
"$work/replay"

subj="tests/saul/proxy/forward-connect/subject.goose"
cp "$subj" "$work/subject.goose.orig"

idx=0
for fault in \
    skip_unspecified_v4_reject \
    skip_unspecified_v6_reject \
    skip_ipv4_mapped_canonicalize \
    skip_ipv4_compat_canonicalize \
    allow_default_instead_of_deny \
    skip_post_resolve_acl_filter \
    break_eyeballs_interleave \
    exceed_two_inflight_attempts \
    leak_losing_attempt_on_win \
    omit_close_on_non_2xx_connect \
    deliver_stale_generation_completion \
    accept_connect_on_non_root_path
do
    idx=$((idx + 1))
    sed "s/const ACTIVE_FAULT: i64 = 0;/const ACTIVE_FAULT: i64 = $idx;/" "$work/subject.goose.orig" > "$subj"
    goose build tests/saul/proxy/forward-connect/replay.goose --offline -o "$work/replay-$fault"
    if "$work/replay-$fault" >/dev/null 2>&1; then
        echo "expected fault $fault to fail" >&2
        exit 1
    fi
    echo "fault $idx ($fault) failed as expected"
done

py=${PYTHON_TLS13:-python3}
if [ -f "$root/tests/saul/proxy/forward-connect/layout.py" ]; then
    "$py" "$root/tests/saul/proxy/forward-connect/layout.py"
fi
if [ -f "$root/tests/saul/proxy/forward-connect/wire.py" ]; then
    goose build cmd/silly-server/main.goose --offline -O2 -o "$work/silly-server"
    "$py" "$root/tests/saul/proxy/forward-connect/wire.py" "$work/silly-server"
fi
if [ -f "$root/tests/saul/proxy/forward-connect/cost.py" ]; then
    if [ ! -x "$work/silly-server" ]; then
        goose build cmd/silly-server/main.goose --offline -O2 -o "$work/silly-server"
    fi
    "$py" "$root/tests/saul/proxy/forward-connect/cost.py" "$work/silly-server"
fi
echo "forward-connect verify.sh: all checks passed"
