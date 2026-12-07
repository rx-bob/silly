"""Drive the two public server entry points with one pair of borrowed loggers."""
import json
import pathlib
import select
import socket
import ssl
import subprocess
import sys
import tempfile


def load(path):
    return [json.loads(line) for line in path.read_text().splitlines()]


def check(binary, certificate, key, ca):
    context = ssl.create_default_context(cafile=ca)
    context.set_alpn_protocols(["http/1.1"])
    with tempfile.TemporaryDirectory(prefix="silly-error-log-") as directory:
        regular = pathlib.Path(directory, "regular.json")
        errors = pathlib.Path(directory, "errors.json")
        with subprocess.Popen(
            [binary, certificate, key, str(regular), str(errors)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        ) as server:
            try:
                assert select.select([server.stdout], [], [], 10)[0], "startup timed out"
                port, system_error = map(int, server.stdout.readline().split())
                address = ("127.0.0.1", port)
                with socket.create_connection(address, timeout=10) as stalled:
                    # Keep one handshake pending while a second connection completes.
                    with socket.create_connection(address, timeout=10) as sock:
                        with context.wrap_socket(sock, server_hostname="localhost") as tls:
                            tls.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                            response = b""
                            while b"\r\n\r\n" not in response or not response.endswith(b"ok"):
                                chunk = tls.recv(4096)
                                assert chunk, response
                                response += chunk
                            assert response.startswith(b"HTTP/1.1 200"), response
                    assert not select.select([stalled], [], [], 0)[0], "control completed after stalled handshake"
                    assert stalled.recv(1) == b"", "pending handshake did not time out"
                # A TLS close notification during a body is an ordinary peer EOF.
                with socket.create_connection(address, timeout=10) as sock:
                    tls = context.wrap_socket(sock, server_hostname="localhost")
                    try:
                        tls.sendall(b"POST / HTTP/1.1\r\nHost: localhost\r\n"
                                    b"Content-Length: 4\r\nConnection: close\r\n\r\nab")
                        try:
                            tls.unwrap().close()
                        except ssl.SSLError:
                            # OpenSSL may reject response bytes following our close notification.
                            # The drained access capture checks the actual proposed response.
                            pass
                    finally:
                        tls.close()
                server.stdin.write(b"x")
                server.stdin.flush()
                server.stdin.close()
                assert server.wait(timeout=10) == 0
            finally:
                if server.poll() is None:
                    server.kill()
                    server.wait(timeout=10)

        access_records = load(regular)
        error_records = load(errors)
        assert len(error_records) == 3, error_records
        by_phase = {row["phase"]: row for row in error_records}
        assert set(by_phase) == {"startup", "handshake", "request"}, error_records
        startup = by_phase["startup"]
        assert startup["level"] == "error" and startup["reason"] == "listen", startup
        assert startup["system_error"] == system_error != 0, startup
        handshake = by_phase["handshake"]
        assert handshake["level"] == "warn" and handshake["reason"] == "timeout", handshake
        assert "transport_code" not in handshake, handshake
        request = by_phase["request"]
        assert request["level"] == "warn" and request["reason"] == "body_truncated", request
        assert request["status"] == 400, request
        assert not any(row.get("phase") in by_phase for row in access_records), access_records
        assert all(row["msg"] != "http access" for row in error_records), error_records
        accesses = [row for row in access_records if row["msg"] == "http access"]
        assert sorted(row["status"] for row in accesses) == [200, 400], accesses
        assert any(row["status"] == 200 and row["outcome"] == "delivered" for row in accesses), accesses


if __name__ == "__main__":
    check(*sys.argv[1:])
    print("split error log capture passed")
