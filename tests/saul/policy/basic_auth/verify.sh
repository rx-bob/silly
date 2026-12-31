#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/../../../.." && pwd)
saul_dir=${SAUL_DIR:-"$root/../libsaul"}
saul_goose=${SAUL_GOOSE_DIR:-"$root/../saul.goose"}
saul=${SAUL:-"$saul_dir/zig-out/bin/saul"}
if [ ! -x "$saul" ]; then
    (cd "$saul_dir" && zig build)
fi
law="$root/laws/policy/basic_auth/BasicAuth.laws.saul"
proof="$root/proofs/policy/basic_auth/BasicAuth.proof.saul"
"$saul" check "$law" "$proof"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
ln -s "$saul_goose" "$work/saul.goose"
ln -s "$saul_dir" "$work/libsaul"
mkdir "$work/subject"
subject="$work/subject"
cp -R "$root/src" "$root/cmd" "$root/packages" "$root/native" "$root/vendors" "$root/silly.goose" "$root/silly.build" "$subject/"
mkdir -p "$subject/tests/saul/policy" "$subject/laws/policy" "$subject/proofs/policy"
cp -R "$root/tests/saul/policy/basic_auth" "$subject/tests/saul/policy/"
cp -R "$root/laws/policy/basic_auth" "$subject/laws/policy/"
cp -R "$root/proofs/policy/basic_auth" "$subject/proofs/policy/"
export LIBRARY_PATH="$saul_dir/zig-out/lib${LIBRARY_PATH:+:$LIBRARY_PATH}"
export DYLD_LIBRARY_PATH="$saul_dir/zig-out/lib${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}"
export LD_LIBRARY_PATH="$saul_dir/zig-out/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export GOOSE_HOME="$work/goose"
mkdir "$GOOSE_HOME"
cd "$subject"

goose build tests/saul/policy/basic_auth/replay.goose --offline -o "$work/replay"

SAUL_FAULT=none "$work/replay"

subj="tests/saul/policy/basic_auth/subject.goose"
cp "$subj" "$work/subject.goose.orig"

idx=0
for fault in \
    apr1_accepts_wrong_password \
    sha1_accepts_wrong_password \
    unknown_user_skips_dummy_apr1 \
    ht_path_allows_valid_creds \
    ht_path_misses_percent_encoded \
    failed_auth_propagates_user \
    oversized_auth_not_rejected \
    acl_allow_does_not_bypass_use_basic_auth \
    error_doc_recurses_into_basic_auth
do
    idx=$((idx + 1))
    sed "s/const ACTIVE_FAULT: i64 = 0;/const ACTIVE_FAULT: i64 = $idx;/" "$work/subject.goose.orig" > "$subj"
    goose build tests/saul/policy/basic_auth/replay.goose --offline -o "$work/replay-$fault"
    if "$work/replay-$fault" >/dev/null 2>&1; then
        echo "expected fault $fault to fail" >&2
        exit 1
    fi
done

cp "$work/subject.goose.orig" "$subj"
cd "$root"

if [ -f "$root/tests/saul/policy/basic_auth/layout.py" ]; then
    python3 "$root/tests/saul/policy/basic_auth/layout.py"
fi
if [ -f "$root/tests/saul/policy/basic_auth/wire.py" ]; then
    python3 "$root/tests/saul/policy/basic_auth/wire.py"
fi
if [ -f "$root/tests/saul/policy/basic_auth/cost.py" ]; then
    python3 "$root/tests/saul/policy/basic_auth/cost.py"
fi

echo "basic_auth saul verification passed"
