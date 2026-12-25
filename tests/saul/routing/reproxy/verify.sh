#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/../../../.." && pwd)
saul_dir=${SAUL_DIR:-"$root/../libsaul"}
saul_goose=${SAUL_GOOSE_DIR:-"$root/../saul.goose"}
saul=${SAUL:-"$saul_dir/zig-out/bin/saul"}
if [ ! -x "$saul" ]; then
    (cd "$saul_dir" && zig build)
fi
law="$root/laws/routing/reproxy/Reproxy.laws.saul"
proof="$root/proofs/routing/reproxy/Reproxy.proof.saul"
"$saul" check "$law" "$proof"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
ln -s "$saul_goose" "$work/saul.goose"
ln -s "$saul_dir" "$work/libsaul"
mkdir "$work/subject"
subject="$work/subject"
cp -R "$root/src" "$root/cmd" "$root/packages" "$root/native" "$root/vendors" \
    "$root/silly.goose" "$root/silly.build" "$subject/"
mkdir -p "$subject/tests/saul/routing" "$subject/laws/routing" "$subject/proofs/routing"
cp -R "$root/tests/saul/routing/reproxy" "$subject/tests/saul/routing/"
cp -R "$root/laws/routing/reproxy" "$subject/laws/routing/"
cp -R "$root/proofs/routing/reproxy" "$subject/proofs/routing/"
export LIBRARY_PATH="$saul_dir/zig-out/lib${LIBRARY_PATH:+:$LIBRARY_PATH}"
export DYLD_LIBRARY_PATH="$saul_dir/zig-out/lib${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}"
export LD_LIBRARY_PATH="$saul_dir/zig-out/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export GOOSE_HOME="$work/goose"
mkdir "$GOOSE_HOME"
cd "$subject"

goose build tests/saul/routing/reproxy/replay.goose --offline -o "$work/replay"

SAUL_FAULT=none "$work/replay"

subj="tests/saul/routing/reproxy/subject.goose"
cp "$subj" "$work/subject.goose.orig"

idx=0
for fault in \
    accept_invalid_max_delegations \
    parent_wins_over_child_reproxy_scope \
    accept_file_scheme_reproxy_url \
    downgrade_post_on_307 \
    preserve_post_on_200 \
    leak_x_reproxy_url_header \
    drop_orig_set_cookie \
    ignore_max_delegations_budget
do
    idx=$((idx + 1))
    sed "s/const ACTIVE_FAULT: i64 = 0;/const ACTIVE_FAULT: i64 = $idx;/" "$work/subject.goose.orig" > "$subj"
    goose build tests/saul/routing/reproxy/replay.goose --offline -o "$work/replay-$fault"
    if "$work/replay-$fault" >/dev/null 2>&1; then
        echo "expected fault $fault to fail" >&2
        exit 1
    fi
done

cp "$work/subject.goose.orig" "$subj"
cd "$root"

python3 "$root/tests/saul/routing/reproxy/layout.py"
python3 "$root/tests/saul/routing/reproxy/wire.py"
python3 "$root/tests/saul/routing/reproxy/cost.py"

echo "reproxy saul verification passed"
