#!/usr/bin/env bash
set -euo pipefail

OPENSSL_BIN="${OPENSSL:-/opt/homebrew/opt/openssl@3/bin/openssl}"
CERT="/tmp/silly_quic_fc_cert.pem"
KEY="/tmp/silly_quic_fc_key.pem"

"$OPENSSL_BIN" req -x509 -newkey rsa:2048 -keyout "$KEY" -out "$CERT" -days 1 -nodes -subj "/CN=localhost" 2>/dev/null

goose build -o /tmp/flow_control_test tests/quic/flow_control_test.goose

/tmp/flow_control_test > /tmp/fc_srv.log 2>&1 &
SRV_PID=$!

PORT=""
for _ in $(seq 1 50); do
    if grep -q "^PORT=" /tmp/fc_srv.log 2>/dev/null; then
        PORT=$(grep -A1 "^PORT=" /tmp/fc_srv.log | tail -n1 | tr -d '[:space:]')
        if [ -n "$PORT" ] && [ "$PORT" != "PORT=" ]; then
            break
        fi
    fi
    sleep 0.05
done

if [ -z "$PORT" ]; then
    kill "$SRV_PID" 2>/dev/null || true
    cat /tmp/fc_srv.log
    exit 1
fi

(python3 -c "import sys; sys.stdout.write('A' * 5000); sys.stdout.flush()"; sleep 0.5) | "$OPENSSL_BIN" s_client -quic -alpn h3 -connect "127.0.0.1:$PORT" >/tmp/fc_client.log 2>&1 || true
wait "$SRV_PID"
SRV_EXIT=$?
cat /tmp/fc_srv.log
exit "$SRV_EXIT"
