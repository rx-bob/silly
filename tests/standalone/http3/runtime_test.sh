#!/usr/bin/env bash
set -euo pipefail

BIN="${1:-/Users/bob/repos/silly-http3-over-quic/cmd/silly-server/main}"
OPENSSL="${OPENSSL:-/opt/homebrew/opt/openssl@3/bin/openssl}"

if [[ ! -x "$BIN" ]]; then
    echo "FAIL: binary not found: $BIN"
    exit 1
fi

TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT

# Generate self-signed cert/key for 127.0.0.1
"$OPENSSL" req -x509 -newkey rsa:2048 -nodes \
    -keyout "$TMPDIR/key.pem" -out "$TMPDIR/cert.pem" \
    -days 1 -subj "/CN=127.0.0.1" \
    -addext "subjectAltName=IP:127.0.0.1" >/dev/null 2>&1

mkdir -p "$TMPDIR/www"
echo "hello http3" > "$TMPDIR/www/index.html"

# Pick an unused port
PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"

cat > "$TMPDIR/site.yaml" <<EOF
http3-alt-svc: ON
hosts:
  "127.0.0.1:$PORT":
    listen:
      - host: 127.0.0.1
        port: $PORT
        type: tcp
        ssl:
          certificate-file: $TMPDIR/cert.pem
          key-file: $TMPDIR/key.pem
      - host: 127.0.0.1
        port: $PORT
        type: quic
        ssl:
          certificate-file: $TMPDIR/cert.pem
          key-file: $TMPDIR/key.pem
    paths:
      /:
        file.dir: $TMPDIR/www
EOF

"$BIN" -c "$TMPDIR/site.yaml" >"$TMPDIR/server.out" 2>"$TMPDIR/server.err" &
SERVER_PID=$!

# Wait for TCP+TLS to be ready
READY=0
for _ in $(seq 1 50); do
    if curl -skI "https://127.0.0.1:$PORT/index.html" >"$TMPDIR/headers.txt" 2>/dev/null; then
        READY=1
        break
    fi
    sleep 0.05
done

if [[ "$READY" -ne 1 ]]; then
    echo "FAIL: silly-server did not become ready"
    cat "$TMPDIR/server.err" || true
    kill -TERM "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
    exit 1
fi

# 1. Verify Alt-Svc header on HTTPS response
if ! grep -qi "alt-svc: h3=\":$PORT\"; ma=86400" "$TMPDIR/headers.txt"; then
    echo "FAIL: missing Alt-Svc header in HTTPS response:"
    cat "$TMPDIR/headers.txt"
    kill -TERM "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
    exit 1
fi
echo "PASS: HTTPS + Alt-Svc header verified"

# 2. Verify openssl@3 s_client -quic -alpn h3 handshake
if ! (echo "Q"; sleep 1) | "$OPENSSL" s_client -quic -alpn h3 -connect "127.0.0.1:$PORT" >"$TMPDIR/quic.out" 2>&1; then
    echo "FAIL: openssl s_client -quic -alpn h3 failed:"
    cat "$TMPDIR/quic.out"
    kill -TERM "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
    exit 1
fi

if ! grep -q "ALPN protocol: h3" "$TMPDIR/quic.out"; then
    echo "FAIL: ALPN h3 not negotiated:"
    cat "$TMPDIR/quic.out"
    kill -TERM "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
    exit 1
fi
echo "PASS: openssl@3 s_client -quic -alpn h3 negotiated ALPN h3"

# 3. Verify clean SIGTERM shutdown (< 200 ms when idle)
START_MS="$(python3 -c 'import time; print(int(time.time()*1000))')"
kill -TERM "$SERVER_PID"
wait "$SERVER_PID"
EXIT_CODE=$?
END_MS="$(python3 -c 'import time; print(int(time.time()*1000))')"
ELAPSED_MS=$((END_MS - START_MS))

if [[ "$EXIT_CODE" -ne 0 ]]; then
    echo "FAIL: silly-server exited with $EXIT_CODE on SIGTERM"
    exit 1
fi
if [[ "$ELAPSED_MS" -ge 200 ]]; then
    echo "FAIL: SIGTERM shutdown took ${ELAPSED_MS}ms (>= 200ms)"
    exit 1
fi
echo "PASS: SIGTERM clean exit in ${ELAPSED_MS}ms (< 200ms)"
