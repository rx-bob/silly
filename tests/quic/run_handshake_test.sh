#!/usr/bin/env bash
set -euo pipefail

OPENSSL_BIN="${OPENSSL:-/opt/homebrew/opt/openssl@3/bin/openssl}"
CERT="/tmp/silly_quic_e2s2_cert.pem"
KEY="/tmp/silly_quic_e2s2_key.pem"

"$OPENSSL_BIN" req -x509 -newkey rsa:2048 -keyout "$KEY" -out "$CERT" -days 1 -nodes -subj "/CN=localhost" 2>/dev/null

goose build -o /tmp/handshake_test tests/quic/handshake_fixture.goose

/tmp/handshake_test > /tmp/handshake_srv.log 2>&1 &
SRV_PID=$!

PORT=""
for _ in $(seq 1 50); do
    if grep -q "^PORT=" /tmp/handshake_srv.log 2>/dev/null; then
        PORT=$(grep -A1 "^PORT=" /tmp/handshake_srv.log | tail -n1 | tr -d '[:space:]')
        if [ -n "$PORT" ] && [ "$PORT" != "PORT=" ]; then
            break
        fi
    fi
    sleep 0.05
done

if [ -z "$PORT" ]; then
    kill "$SRV_PID" 2>/dev/null || true
    cat /tmp/handshake_srv.log
    exit 1
fi

(echo "Q"; sleep 0.5) | "$OPENSSL_BIN" s_client -quic -alpn h3 -connect "127.0.0.1:$PORT" >/tmp/handshake_client.log 2>&1 || true
wait "$SRV_PID"
SRV_EXIT=$?
cat /tmp/handshake_srv.log
grep -E "ALPN protocol|TLSv1.3|CONNECTED" /tmp/handshake_client.log || true
exit "$SRV_EXIT"
