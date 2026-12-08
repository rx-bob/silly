#!/bin/sh
set -eu
cd "$(dirname "$0")/../../.."
root=$(mktemp -d)
cleanup() {
    find "$root" -type f -delete
    find "$root" -type d -empty -delete
}
trap cleanup EXIT INT TERM
openssl_bin="${OPENSSL:-openssl}"
goose_bin="${GOOSE:-goose}"
"$openssl_bin" req -x509 -newkey rsa:2048 -nodes -keyout "$root/ca.key" \
    -out "$root/ca.pem" -days 1 -subj "/CN=silly-disposable-h2-ca" >/dev/null 2>&1
for role in server web api client; do
    case "$role" in
        server) name=localhost ;;
        web) name=web.service.silly.test ;;
        api) name=api.service.silly.test ;;
        client) name=silly-interop-client ;;
    esac
    "$openssl_bin" req -newkey rsa:2048 -nodes -keyout "$root/$role.key" \
        -out "$root/$role.csr" -subj "/CN=$name" >/dev/null 2>&1
    if [ "$role" = client ]; then
        printf 'extendedKeyUsage=clientAuth\n' >"$root/extensions"
    else
        printf 'subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\n' "$name" >"$root/extensions"
    fi
    "$openssl_bin" x509 -req -in "$root/$role.csr" -CA "$root/ca.pem" -CAkey "$root/ca.key" \
        -CAcreateserial -out "$root/$role.pem" -days 1 -extfile "$root/extensions" >/dev/null 2>&1
done
mode="${1:-both}"
for current in debug optimized; do
    if [ "$mode" != both ] && [ "$mode" != "$current" ]; then
        continue
    fi
    if [ "$current" = debug ]; then
        flag=--debug
    else
        flag=-O2
    fi
    "$goose_bin" build examples/reference/app.goose --offline "$flag" -o "$root/reference-$current"
    node tests/http2/interop/client.mjs "$root/reference-$current" "$root/server.pem" "$root/server.key" "$root"
    node tests/http2/interop/hints.mjs "$root/reference-$current" "$root/server.pem" "$root/server.key" "$root"
    node tests/http2/interop/status_tls.mjs "$root/reference-$current" "$root/server.pem" "$root/server.key" "$root/ca.pem"
    node tests/http2/interop/timing_h1.mjs "$root/reference-$current" "$root/server.pem" "$root/server.key" "$root/ca.pem"
    node tests/http2/interop/server_timing.mjs "$root/reference-$current" "$root/server.pem" "$root/server.key" "$root/ca.pem"
    node tests/http2/interop/timing_policy.mjs "$root/reference-$current"



    "$goose_bin" build tests/runtime/fixtures/status/status_fixture.goose --offline "$flag" -o "$root/status-$current"
    python3 tests/runtime/fixtures/status/check_status.py "$root/status-$current"
    node tests/runtime/fixtures/status/check_http2.mjs "$root/status-$current"
done
