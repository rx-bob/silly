#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/../../../.." && pwd)
saul_dir=${SAUL_DIR:-"$root/../libsaul"}
saul_goose=${SAUL_GOOSE_DIR:-"$root/../saul.goose"}
saul=${SAUL:-"$saul_dir/zig-out/bin/saul"}
if [ ! -x "$saul" ]; then
    (cd "$saul_dir" && zig build)
fi
law="$root/laws/policy/acl/AccessControl.laws.saul"
proof="$root/proofs/policy/acl/AccessControl.proof.saul"
"$saul" check "$law" "$proof"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
ln -s "$saul_goose" "$work/saul.goose"
ln -s "$saul_dir" "$work/libsaul"
mkdir "$work/subject"
subject="$work/subject"
cp -R "$root/src" "$root/cmd" "$root/packages" "$root/native" "$root/vendors" "$root/silly.goose" "$root/silly.build" "$subject/"
mkdir -p "$subject/tests/saul/policy" "$subject/laws/policy" "$subject/proofs/policy"
cp -R "$root/tests/saul/policy/acl" "$subject/tests/saul/policy/"
cp -R "$root/laws/policy/acl" "$subject/laws/policy/"
cp -R "$root/proofs/policy/acl" "$subject/proofs/policy/"
export LIBRARY_PATH="$saul_dir/zig-out/lib${LIBRARY_PATH:+:$LIBRARY_PATH}"
export DYLD_LIBRARY_PATH="$saul_dir/zig-out/lib${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}"
export LD_LIBRARY_PATH="$saul_dir/zig-out/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export GOOSE_HOME="$work/goose"
mkdir "$GOOSE_HOME"
cd "$subject"

goose build tests/saul/policy/acl/replay.goose --offline -o "$work/replay"

SAUL_FAULT=none "$work/replay"

subj="tests/saul/policy/acl/subject.goose"
cp "$subj" "$work/subject.goose.orig"

idx=0
for fault in \
    trie_drops_slash_zero \
    trie_matches_native_ipv6 \
    untrusted_peer_trusts_xff \
    xff_reads_left_to_right \
    xff_skips_malformed_hop \
    acl_evaluates_last_match \
    acl_default_denies_unmatched \
    global_allow_bypasses_path_deny
do
    idx=$((idx + 1))
    sed "s/const ACTIVE_FAULT: i64 = 0;/const ACTIVE_FAULT: i64 = $idx;/" "$work/subject.goose.orig" > "$subj"
    goose build tests/saul/policy/acl/replay.goose --offline -o "$work/replay-$fault"
    if "$work/replay-$fault" >/dev/null 2>&1; then
        echo "expected fault $fault to fail" >&2
        exit 1
    fi
done

cp "$work/subject.goose.orig" "$subj"
cd "$root"

if [ -f "$root/tests/saul/policy/acl/layout.py" ]; then
    python3 "$root/tests/saul/policy/acl/layout.py"
fi
if [ -f "$root/tests/saul/policy/acl/wire.py" ]; then
    python3 "$root/tests/saul/policy/acl/wire.py"
fi
if [ -f "$root/tests/saul/policy/acl/cost.py" ]; then
    python3 "$root/tests/saul/policy/acl/cost.py"
fi

echo "acl saul verification passed"
