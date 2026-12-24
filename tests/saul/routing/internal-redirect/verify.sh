#!/bin/sh
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/../../../.." && pwd)
saul_dir=${SAUL_DIR:-"$root/../libsaul"}
saul_goose=${SAUL_GOOSE_DIR:-"$root/../saul.goose"}
saul=${SAUL:-"$saul_dir/zig-out/bin/saul"}
if [ ! -x "$saul" ]; then
    (cd "$saul_dir" && zig build)
fi
law="$root/laws/routing/internal-redirect/InternalRedirect.laws.saul"
proof="$root/proofs/routing/internal-redirect/InternalRedirect.proof.saul"
"$saul" check "$law" "$proof"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
ln -s "$saul_goose" "$work/saul.goose"
ln -s "$saul_dir" "$work/libsaul"
mkdir "$work/subject"
subject="$work/subject"
cp -R "$root/src" "$root/cmd" "$root/packages" "$root/native" "$root/vendors" "$root/silly.goose" "$root/silly.build" "$subject/"
mkdir -p "$subject/tests/saul/routing" "$subject/laws/routing" "$subject/proofs/routing"
cp -R "$root/tests/saul/routing/internal-redirect" "$subject/tests/saul/routing/"
cp -R "$root/laws/routing/internal-redirect" "$subject/laws/routing/"
cp -R "$root/proofs/routing/internal-redirect" "$subject/proofs/routing/"
export LIBRARY_PATH="$saul_dir/zig-out/lib${LIBRARY_PATH:+:$LIBRARY_PATH}"
export DYLD_LIBRARY_PATH="$saul_dir/zig-out/lib${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}"
export LD_LIBRARY_PATH="$saul_dir/zig-out/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export GOOSE_HOME="$work/goose"
mkdir "$GOOSE_HOME"
cd "$subject"

goose build tests/saul/routing/internal-redirect/replay.goose --offline -o "$work/replay"

SAUL_FAULT=none "$work/replay"

subj="tests/saul/routing/internal-redirect/subject.goose"
cp "$subj" "$work/subject.goose.orig"

idx=0
for fault in \
    double_slash_on_prefix_join \
    drop_query_string_on_redirect \
    wildcard_replaces_full_host_in_subdomain \
    accept_crlf_in_redirect_url \
    off_by_one_reprocess_budget \
    zero_budget_allows_one_hop \
    post_stays_post_on_302_internal \
    leak_source_route_policy_on_internal
do
    idx=$((idx + 1))
    sed "s/const ACTIVE_FAULT: i64 = 0;/const ACTIVE_FAULT: i64 = $idx;/" "$work/subject.goose.orig" > "$subj"
    goose build tests/saul/routing/internal-redirect/replay.goose --offline -o "$work/replay-$fault"
    if "$work/replay-$fault" >/dev/null 2>&1; then
        echo "expected fault $fault to fail" >&2
        exit 1
    fi
done

cp "$work/subject.goose.orig" "$subj"
cd "$root"

if [ -f "$root/tests/saul/routing/internal-redirect/layout.py" ]; then
    python3 "$root/tests/saul/routing/internal-redirect/layout.py"
fi
if [ -f "$root/tests/saul/routing/internal-redirect/wire.py" ]; then
    python3 "$root/tests/saul/routing/internal-redirect/wire.py"
fi
if [ -f "$root/tests/saul/routing/internal-redirect/cost.py" ]; then
    python3 "$root/tests/saul/routing/internal-redirect/cost.py"
fi

echo "internal-redirect saul verification passed"
