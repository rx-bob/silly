#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/../../../.." && pwd)
saul_dir=${SAUL_DIR:-"$root/../libsaul"}
saul_goose=${SAUL_GOOSE_DIR:-"$root/../saul.goose"}
saul=${SAUL:-"$saul_dir/zig-out/bin/saul"}
if [ ! -x "$saul" ]; then
    (cd "$saul_dir" && zig build)
fi
law="$root/laws/fastcgi/managed/FastCgiManaged.laws.saul"
proof="$root/proofs/fastcgi/managed/FastCgiManaged.proof.saul"
"$saul" check "$law" "$proof"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
ln -s "$saul_goose" "$work/saul.goose"
ln -s "$saul_dir" "$work/libsaul"
mkdir "$work/subject"
subject="$work/subject"
cp -R "$root/src" "$root/cmd" "$root/packages" "$root/native" \
    "$root/vendors" "$root/silly.goose" "$root/silly.build" "$subject/"
mkdir -p "$subject/tests/saul/fastcgi" "$subject/laws/fastcgi" "$subject/proofs/fastcgi"
cp -R "$root/tests/saul/fastcgi/managed" "$subject/tests/saul/fastcgi/"
cp -R "$root/laws/fastcgi/managed" "$subject/laws/fastcgi/"
cp -R "$root/proofs/fastcgi/managed" "$subject/proofs/fastcgi/"
export LIBRARY_PATH="$saul_dir/zig-out/lib${LIBRARY_PATH:+:$LIBRARY_PATH}"
export DYLD_LIBRARY_PATH="$saul_dir/zig-out/lib${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}"
export LD_LIBRARY_PATH="$saul_dir/zig-out/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export GOOSE_HOME="$work/goose"
mkdir "$GOOSE_HOME"
cd "$subject"

goose build tests/saul/fastcgi/managed/replay.goose --offline -o "$work/replay"
"$work/replay"

subj="tests/saul/fastcgi/managed/subject.goose"
cp "$subj" "$work/subject.goose.orig"

idx=0
for fault in \
    invalid_user_spawns \
    partial_fail_leaks_socket \
    partial_fail_leaks_child \
    stop_leaks_zombie \
    root_child_not_dropped \
    off_sends_delegated_uri \
    on_sends_original_host \
    file_dir_beats_doc_root
do
    idx=$((idx + 1))
    case "$fault" in
        invalid_user_spawns) expected="process mismatch: invalid_user_spawns" ;;
        partial_fail_leaks_socket) expected="process mismatch: partial_fail_rollback" ;;
        partial_fail_leaks_child) expected="process mismatch: partial_fail_rollback" ;;
        stop_leaks_zombie) expected="process mismatch: stop_leaks_zombie" ;;
        root_child_not_dropped) expected="process mismatch: root_child_not_dropped" ;;
        off_sends_delegated_uri) expected="env mismatch: off_sends_delegated_uri" ;;
        on_sends_original_host) expected="env mismatch: on_sends_original_host" ;;
        file_dir_beats_doc_root) expected="env mismatch: file_dir_beats_doc_root" ;;
        *) echo "unknown fault: $fault" >&2; exit 1 ;;
    esac
    sed "s/const ACTIVE_FAULT: i64 = 0;/const ACTIVE_FAULT: i64 = $idx;/" "$work/subject.goose.orig" > "$subj"
    goose build tests/saul/fastcgi/managed/replay.goose --offline -o "$work/replay-$fault"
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

if [ -f "$root/tests/saul/fastcgi/managed/layout.py" ]; then
    python3 "$root/tests/saul/fastcgi/managed/layout.py"
fi
if [ -f "$root/tests/saul/fastcgi/managed/wire.py" ]; then
    python3 "$root/tests/saul/fastcgi/managed/wire.py"
fi
if [ -f "$root/tests/saul/fastcgi/managed/cost.py" ]; then
    python3 "$root/tests/saul/fastcgi/managed/cost.py"
fi

echo "fastcgi managed saul verification passed"
