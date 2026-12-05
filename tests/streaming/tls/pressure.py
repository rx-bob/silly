"""Hold a small-window TLS reader until OpenSSL reports real backpressure."""
import http.client
import os
import struct
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import time

binary, fixture = sys.argv[1:]
certs = Path(fixture)
context = ssl.create_default_context(cafile=str(certs / "ca.pem"))
context.set_alpn_protocols(["http/1.1"])


def request(conn, path):
    conn.sendall(f"GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n".encode())
    response = http.client.HTTPResponse(conn)
    response.begin()
    assert response.status == 200
    return response


def run(span, action):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.setblocking(False)
        address = listener.getsockname()
        reader, writer = socket.socketpair()
        with reader, writer, subprocess.Popen(
            [binary, certs / "server.pem", certs / "server.key", str(listener.fileno()), str(reader.fileno())],
            pass_fds=(listener.fileno(), reader.fileno()), stdout=subprocess.PIPE, text=True,
            env={**os.environ, "SILLY_TEST_PAUSE_SPAN": span}
        ) as app:
            try:
                with socket.socket() as raw:
                    raw.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8192)
                    raw.settimeout(10)
                    raw.connect(address)
                    with context.wrap_socket(raw, server_hostname="localhost") as slow:
                        slow.sendall(b"GET /flood HTTP/1.1\r\nHost: localhost\r\n\r\n")
                        with context.wrap_socket(socket.create_connection(address, timeout=5), server_hostname="localhost") as probe:
                            if span == "ending":
                                response = http.client.HTTPResponse(slow)
                                response.begin()
                                for seq in range(1, 1025):
                                    assert response.read(4096) == bytes([seq % 251]) * 4096
                            deadline = time.monotonic() + 10
                            while True:
                                value = int(request(probe, "/snapshot").read())
                                if (span and value == -1) or (not span and value > 0):
                                    break
                                assert time.monotonic() < deadline, "provider never reached requested wait"
                            if action == "disconnect":
                                slow.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                                slow.close()
                                # The owner reports /snapshot after the peer reset is delivered.
                                request(probe, "/snapshot").read()
                            elif action == "wake":
                                writer.sendall(b"s")
                                app.wait(timeout=5)
                            else:
                                if span:
                                    slow.sendall(b"GET /snapshot HTTP/1.1\r\nHost: localhost\r\n\r\n")
                                response = http.client.HTTPResponse(slow)
                                response.begin()
                                assert response.status == 200 and response.chunked
                                for seq in range(1, 1025):
                                    assert response.read(4096) == bytes([seq % 251]) * 4096, seq
                                assert response.read() == b""
                                if span:
                                    pipelined = http.client.HTTPResponse(slow)
                                    pipelined.begin()
                                    assert pipelined.read() == b"-1"
                                else:
                                    assert request(slow, "/snapshot").read().isdigit()
            finally:
                if app.poll() is None:
                    writer.sendall(b"s")
                try:
                    status = app.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    app.kill()
                    raise
                assert status == 0
                expected = "delivered" if action == "resume" else "cancelled"
                assert app.stdout.read().strip() == expected


run("", "resume")
run("payload", "resume")
for span in ("head", "payload", "ending"):
    run(span, "disconnect")
run("", "wake")
print("verified blocked TLS output, opposite-direction retry, disconnects and wake")
