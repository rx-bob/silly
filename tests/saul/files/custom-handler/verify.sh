#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/../../../.." && pwd)
saul_dir=${SAUL_DIR:-"$root/../libsaul"}
saul_goose=${SAUL_GOOSE_DIR:-"$root/../saul.goose"}
saul=${SAUL:-"$saul_dir/zig-out/bin/saul"}
if [ ! -x "$saul" ]; then
    (cd "$saul_dir" && zig build)
fi
law="$root/laws/files/custom-handler/ExtensionHandlers.laws.saul"
proof="$root/proofs/files/custom-handler/ExtensionHandlers.proof.saul"
"$saul" check "$law" "$proof"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
ln -s "$saul_goose" "$work/saul.goose"
ln -s "$saul_dir" "$work/libsaul"
mkdir "$work/subject"
subject="$work/subject"
cp -R "$root/src" "$root/cmd" "$root/packages" "$root/native" "$root/vendors" "$root/silly.goose" "$root/silly.build" "$subject/"
mkdir -p "$subject/tests/saul/files" "$subject/laws/files" "$subject/proofs/files"
cp -R "$root/tests/saul/files/custom-handler" "$subject/tests/saul/files/"
cp -R "$root/laws/files/custom-handler" "$subject/laws/files/"
cp -R "$root/proofs/files/custom-handler" "$subject/proofs/files/"
export LIBRARY_PATH="$saul_dir/zig-out/lib${LIBRARY_PATH:+:$LIBRARY_PATH}"
export DYLD_LIBRARY_PATH="$saul_dir/zig-out/lib${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}"
export LD_LIBRARY_PATH="$saul_dir/zig-out/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export GOOSE_HOME="$work/goose"
mkdir "$GOOSE_HOME"
cd "$subject"

goose build tests/saul/files/custom-handler/replay.goose --offline -o "$work/replay"

mkdir -p /tmp/silly_saul_custom_handler_tree
ln -sf /tmp/silly_saul_custom_handler_tree/app.php /tmp/silly_saul_custom_handler_tree/link.php
SAUL_FAULT=none "$work/replay"

subj="tests/saul/files/custom-handler/subject.goose"
cp "$subj" "$work/subject.goose.orig"

idx=0
for fault in \
    default_beats_exact_suffix \
    child_override_leaks_to_sibling \
    mime_remove_keeps_dynamic \
    missing_leading_slash_in_path_info \
    trailing_slash_collapses_to_empty_path_info \
    follow_symlink_script_candidate \
    static_prefix_dispatches_dynamic \
    dynamic_script_rejects_post_with_405 \
    probe_dynamic_when_disabled \
    extension_env_ignored_on_dispatch
do
    idx=$((idx + 1))
    sed "s/const ACTIVE_FAULT: i64 = 0;/const ACTIVE_FAULT: i64 = $idx;/" "$work/subject.goose.orig" > "$subj"
    goose build tests/saul/files/custom-handler/replay.goose --offline -o "$work/replay-$fault"
    if "$work/replay-$fault" >/dev/null 2>&1; then
        echo "expected fault $fault to fail" >&2
        exit 1
    fi
done

cp "$work/subject.goose.orig" "$subj"
cd "$root"

if [ -f "$root/tests/saul/files/custom-handler/layout.py" ]; then
    python3 "$root/tests/saul/files/custom-handler/layout.py"
fi
if [ -f "$root/tests/saul/files/custom-handler/wire.py" ]; then
    python3 "$root/tests/saul/files/custom-handler/wire.py"
fi
if [ -f "$root/tests/saul/files/custom-handler/cost.py" ]; then
    python3 "$root/tests/saul/files/custom-handler/cost.py"
fi

echo "custom handler saul verification passed"
