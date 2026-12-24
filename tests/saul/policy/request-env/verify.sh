#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/../../../.." && pwd)
saul_dir=${SAUL_DIR:-"$root/../libsaul"}
saul_goose=${SAUL_GOOSE_DIR:-"$root/../saul.goose"}
saul=${SAUL:-"$saul_dir/zig-out/bin/saul"}
if [ ! -x "$saul" ]; then
    (cd "$saul_dir" && zig build)
fi
law="$root/laws/policy/request-env/RequestEnv.laws.saul"
proof="$root/proofs/policy/request-env/RequestEnv.proof.saul"
"$saul" check "$law" "$proof"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
ln -s "$saul_goose" "$work/saul.goose"
ln -s "$saul_dir" "$work/libsaul"
mkdir "$work/subject"
subject="$work/subject"
cp -R "$root/src" "$root/cmd" "$root/packages" "$root/native" "$root/vendors" "$root/silly.goose" "$root/silly.build" "$subject/"
mkdir -p "$subject/tests/saul/policy" "$subject/laws/policy" "$subject/proofs/policy"
cp -R "$root/tests/saul/policy/request-env" "$subject/tests/saul/policy/"
cp -R "$root/laws/policy/request-env" "$subject/laws/policy/"
cp -R "$root/proofs/policy/request-env" "$subject/proofs/policy/"
export LIBRARY_PATH="$saul_dir/zig-out/lib${LIBRARY_PATH:+:$LIBRARY_PATH}"
export DYLD_LIBRARY_PATH="$saul_dir/zig-out/lib${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}"
export LD_LIBRARY_PATH="$saul_dir/zig-out/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export GOOSE_HOME="$work/goose"
mkdir "$GOOSE_HOME"
cd "$subject"

goose build tests/saul/policy/request-env/replay.goose --offline -o "$work/replay"

SAUL_FAULT=none "$work/replay"

subj="tests/saul/policy/request-env/subject.goose"
cp "$subj" "$work/subject.goose.orig"

idx=0
for fault in \
    accept_equals_in_env_name \
    accept_newline_in_env_value \
    case_insensitive_env_lookup \
    child_unset_leaks_to_sibling \
    same_scope_unset_after_set \
    empty_value_treated_as_unset \
    prefix_fallthrough_drops_env \
    configured_env_overrides_runtime_log_env
do
    idx=$((idx + 1))
    sed "s/const ACTIVE_FAULT: i64 = 0;/const ACTIVE_FAULT: i64 = $idx;/" "$work/subject.goose.orig" > "$subj"
    goose build tests/saul/policy/request-env/replay.goose --offline -o "$work/replay-$fault"
    if "$work/replay-$fault" >/dev/null 2>&1; then
        echo "expected fault $fault to fail" >&2
        exit 1
    fi
done

cp "$work/subject.goose.orig" "$subj"
cd "$root"

if [ -f "$root/tests/saul/policy/request-env/layout.py" ]; then
    python3 "$root/tests/saul/policy/request-env/layout.py"
fi
if [ -f "$root/tests/saul/policy/request-env/wire.py" ]; then
    python3 "$root/tests/saul/policy/request-env/wire.py"
fi
if [ -f "$root/tests/saul/policy/request-env/cost.py" ]; then
    python3 "$root/tests/saul/policy/request-env/cost.py"
fi

echo "request-env saul verification passed"
