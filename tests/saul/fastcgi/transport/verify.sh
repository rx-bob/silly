#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/../../../.." && pwd)
saul_dir=${SAUL_DIR:-"$root/../libsaul"}
saul_goose=${SAUL_GOOSE_DIR:-"$root/../saul.goose"}
saul=${SAUL:-"$saul_dir/zig-out/bin/saul"}
if [ ! -x "$saul" ]; then
    (cd "$saul_dir" && zig build)
fi
law="$root/laws/fastcgi/transport/FastCgiTransport.laws.saul"
proof="$root/proofs/fastcgi/transport/FastCgiTransport.proof.saul"
"$saul" check "$law" "$proof"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
ln -s "$saul_goose" "$work/saul.goose"
ln -s "$saul_dir" "$work/libsaul"
mkdir "$work/subject"
subject="$work/subject"
cp -R "$root/src" "$root/cmd" "$root/packages" "$root/native" "$root/vendors" "$root/silly.goose" "$root/silly.build" "$subject/"
mkdir -p "$subject/tests/saul/fastcgi" "$subject/laws/fastcgi" "$subject/proofs/fastcgi"
cp -R "$root/tests/saul/fastcgi/transport" "$subject/tests/saul/fastcgi/"
cp -R "$root/laws/fastcgi/transport" "$subject/laws/fastcgi/"
cp -R "$root/proofs/fastcgi/transport" "$subject/proofs/fastcgi/"
export LIBRARY_PATH="$saul_dir/zig-out/lib${LIBRARY_PATH:+:$LIBRARY_PATH}"
export DYLD_LIBRARY_PATH="$saul_dir/zig-out/lib${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}"
export LD_LIBRARY_PATH="$saul_dir/zig-out/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export GOOSE_HOME="$work/goose"
mkdir "$GOOSE_HOME"
cd "$subject"

goose build tests/saul/fastcgi/transport/replay.goose --offline -o "$work/replay"
"$work/replay"

subj="tests/saul/fastcgi/transport/subject.goose"
cp "$subj" "$work/subject.goose.orig"

idx=0
for fault in \
    reuse_without_clean_end \
    early_response_keeps_input \
    eof_before_head_not_502 \
    timeout_before_head_not_504 \
    bad_protocol_status_reused \
    location_default_not_302 \
    stderr_mutates_state \
    zero_keepalive_pooled \
    expired_socket_reused \
    stale_peer_reused
do
    idx=$((idx + 1))
    case "$fault" in
        reuse_without_clean_end) expected="exchange mismatch: reuse without clean end" ;;
        early_response_keeps_input) expected="exchange mismatch: early response keeps input" ;;
        eof_before_head_not_502) expected="exchange mismatch: eof before head 502" ;;
        timeout_before_head_not_504) expected="exchange mismatch: timeout before head 504" ;;
        bad_protocol_status_reused) expected="exchange mismatch: bad protocol status" ;;
        location_default_not_302) expected="exchange mismatch: location default 302" ;;
        stderr_mutates_state) expected="exchange mismatch: stderr preserves state" ;;
        zero_keepalive_pooled) expected="pool mismatch: zero keepalive" ;;
        expired_socket_reused) expected="pool mismatch: expired socket" ;;
        stale_peer_reused) expected="pool mismatch: stale peer" ;;
        *) echo "unknown fault: $fault" >&2; exit 1 ;;
    esac
    sed "s/const ACTIVE_FAULT: i64 = 0;/const ACTIVE_FAULT: i64 = $idx;/" "$work/subject.goose.orig" > "$subj"
    goose build tests/saul/fastcgi/transport/replay.goose --offline -o "$work/replay-$fault"
    if "$work/replay-$fault" >"$work/fault-$fault.log" 2>&1; then
        echo "expected fault $fault to fail" >&2
        exit 1
    fi
    if ! grep -Fq "$expected" "$work/fault-$fault.log"; then
        echo "fault $fault did not produce expected mismatch '$expected':" >&2
        cat "$work/fault-$fault.log" >&2
        exit 1
    fi
done

cp "$work/subject.goose.orig" "$subj"
cd "$root"

if [ -f "$root/tests/saul/fastcgi/transport/layout.py" ]; then
    python3 "$root/tests/saul/fastcgi/transport/layout.py"
fi
if [ -f "$root/tests/saul/fastcgi/transport/wire.py" ]; then
    python3 "$root/tests/saul/fastcgi/transport/wire.py"
fi
if [ -f "$root/tests/saul/fastcgi/transport/cost.py" ]; then
    python3 "$root/tests/saul/fastcgi/transport/cost.py"
fi

echo "fastcgi transport saul verification passed"
