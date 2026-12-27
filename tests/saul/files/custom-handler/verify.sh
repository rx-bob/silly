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

mkdir -p "$work/tree"
ln -sf "$work/tree/app.php" "$work/tree/link.php"
export SAUL_CUSTOM_HANDLER_TREE="$work/tree"
"$work/replay"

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
    case "$fault" in
        default_beats_exact_suffix) expected="precedence mismatch: exact php beats default" ;;
        child_override_leaks_to_sibling) expected="precedence mismatch: path php dynamic" ;;
        mime_remove_keeps_dynamic) expected="precedence mismatch: mime clear php" ;;
        missing_leading_slash_in_path_info) expected="split mismatch: prefix path_info" ;;
        trailing_slash_collapses_to_empty_path_info) expected="split mismatch: trailing slash root" ;;
        follow_symlink_script_candidate) expected="split mismatch: symlink 403" ;;
        static_prefix_dispatches_dynamic) expected="split mismatch: static prefix decline" ;;
        dynamic_script_rejects_post_with_405) expected="split mismatch: dynamic POST allowed" ;;
        probe_dynamic_when_disabled) expected="split mismatch: disabled zero probes" ;;
        extension_env_ignored_on_dispatch) expected="precedence mismatch: ext env overlay" ;;
        *) echo "unknown fault: $fault" >&2; exit 1 ;;
    esac
    sed "s/const ACTIVE_FAULT: i64 = 0;/const ACTIVE_FAULT: i64 = $idx;/" "$work/subject.goose.orig" > "$subj"
    goose build tests/saul/files/custom-handler/replay.goose --offline -o "$work/replay-$fault"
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

python3 "$root/tests/saul/files/custom-handler/layout.py"
python3 "$root/tests/saul/files/custom-handler/wire.py"
python3 "$root/tests/saul/files/custom-handler/cost.py"

echo "custom handler saul verification passed"
