#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/../../../.." && pwd)
saul_dir=${SAUL_DIR:-"$root/../libsaul"}
saul_goose=${SAUL_GOOSE_DIR:-"$root/../saul.goose"}
saul=${SAUL:-"$saul_dir/zig-out/bin/saul"}
if [ ! -x "$saul" ]; then
    (cd "$saul_dir" && zig build)
fi
"$saul" check "$root/laws/tls/client-auth/ClientAuth.laws.saul" "$root/proofs/tls/client-auth/ClientAuth.proof.saul"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
export LIBRARY_PATH="$saul_dir/zig-out/lib${LIBRARY_PATH:+:$LIBRARY_PATH}"
export LD_LIBRARY_PATH="$saul_dir/zig-out/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export DYLD_LIBRARY_PATH="$saul_dir/zig-out/lib${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}"
cd "$root"
goose build tests/integration/general_web/virtual_hosts/virtual_hosts_fixture.goose --offline --debug -o "$work/fixture"
python_tls13=${PYTHON_TLS13:-python3}
"$python_tls13" -c 'import ssl; assert ssl.HAS_TLSv1_3, "PYTHON_TLS13 must support TLS 1.3"'
"$python_tls13" tests/saul/tls/client-auth/wire.py "$work/fixture" "$work/observations"
subject="$work/subject"
mkdir -p "$subject/tests/saul/tls/client-auth"
ln -s "$saul_goose" "$work/saul.goose"
ln -s "$saul_dir" "$work/libsaul"
cp tests/saul/tls/client-auth/*.goose "$subject/tests/saul/tls/client-auth/"
cp -R tests/saul/observations "$subject/tests/saul/"
ln -s "$root/laws" "$subject/laws"
ln -s "$root/proofs" "$subject/proofs"
cd "$subject"
goose build tests/saul/tls/client-auth/replay.goose --offline --debug -o "$work/replay"
"$work/replay" "$work/observations"
