#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
export GOOSE_HOME=${GOOSE_HOME:-"$work/goose"}
export PYTHONDONTWRITEBYTECODE=1
python=${PYTHON_TLS13:-python3}
openssl=${OPENSSL:-openssl}
cd "$root"
if [ "$#" -eq 0 ]; then
    goose build tests/standalone/ocsp/config_test.goose --offline -o "$work/config"
    "$work/config"
    goose build cmd/silly-server/main.goose --offline -o "$work/silly-server"
    binary="$work/silly-server"
else
    binary=$1
fi
if [ "$#" -ge 2 ]; then
    cap_fixture=$2
else
    goose build tests/standalone/ocsp/cap_fixture.goose --offline -o "$work/cap"
    cap_fixture="$work/cap"
fi
if [ "$#" -ge 3 ]; then
    provider_fixture=$3
else
    goose build tests/standalone/ocsp/provider_fixture.goose --offline -o "$work/provider-fixture"
    provider_fixture="$work/provider-fixture"
fi
"$python" tests/standalone/ocsp/provider.py "$work/provider" --openssl "$(command -v "$openssl")"
"$python" tests/standalone/ocsp/updater.py "$binary"
"$python" tests/standalone/ocsp/cap.py "$cap_fixture"
"$python" tests/standalone/ocsp/managed.py "$binary"
"$python" tests/standalone/ocsp/selection/wire_fixture.py "$provider_fixture" --openssl "$(command -v "$openssl")"
