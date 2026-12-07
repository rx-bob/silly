import pathlib
import select
import socket
import subprocess
import sys
import tempfile
import time


def read_head(sock):
    head = bytearray()
    while not head.endswith(b"\r\n\r\n"):
        data = sock.recv(1)
        assert data, bytes(head)
        head.extend(data)
    return bytes(head)


def read_chunked(sock):
    body = bytearray()
    while True:
        line = bytearray()
        while not line.endswith(b"\r\n"):
            data = sock.recv(1)
            assert data, bytes(body)
            line.extend(data)
        size = int(line[:-2], 16)
        if size == 0:
            assert sock.recv(2) == b"\r\n"
            return bytes(body)
        chunk = bytearray()
        while len(chunk) < size + 2:
            data = sock.recv(size + 2 - len(chunk))
            assert data
            chunk.extend(data)
        assert chunk[-2:] == b"\r\n"
        body.extend(chunk[:-2])


def send_request(port, method, target, version):
    with socket.create_connection(("127.0.0.1", port), timeout=10) as sock:
        sock.settimeout(10)
        sock.sendall(
            f"{method} {target} HTTP/1.{version}\r\nHost: localhost\r\nConnection: close\r\n\r\n".encode()
        )
        head = read_head(sock)
        assert head.startswith(f"HTTP/1.{version} 200".encode()), head
        if method == "HEAD":
            assert b"Transfer-Encoding: chunked" not in head, head
            assert sock.recv(1) == b"", "HEAD unexpectedly sent a body"
            return b""
        if version == 1:
            assert b"Transfer-Encoding: chunked" in head, head
            return read_chunked(sock)
        assert b"Transfer-Encoding: chunked" not in head, head
        body = bytearray()
        while data := sock.recv(4096):
            body.extend(data)
        return bytes(body)


def cancel_after_first_chunk(port):
    sock = socket.create_connection(("127.0.0.1", port), timeout=10)
    sock.settimeout(10)
    sock.sendall(b"GET /cancel HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
    head = read_head(sock)
    assert head.startswith(b"HTTP/1.1 200"), head
    assert b"Transfer-Encoding: chunked" in head, head
    first = bytearray()
    while not first.endswith(b"\r\n"):
        first.extend(sock.recv(1))
    assert int(first[:-2], 16) == 5, first
    payload = bytearray()
    while len(payload) < 7:
        payload.extend(sock.recv(7 - len(payload)))
    assert payload == b"first\r\n", payload
    sock.close()
    return b"first"


def check(binary):
    with tempfile.TemporaryDirectory(prefix="silly-stream-access-") as directory:
        log = pathlib.Path(directory, "stream.log")
        with subprocess.Popen(
            [binary, directory], stdin=subprocess.PIPE, stdout=subprocess.PIPE
        ) as server:
            try:
                assert select.select([server.stdout], [], [], 10)[0], "startup timed out"
                port = int(server.stdout.readline())
                assert send_request(port, "GET", "/full", 1) == b"onetwentyend!"
                assert send_request(port, "GET", "/legacy", 0) == b"onetwentyend!"
                assert send_request(port, "HEAD", "/head", 1) == b""
                assert cancel_after_first_chunk(port) == b"first"

                # Cancellation notification can arrive after TCP close; poll the
                # real output file before asking the server to drain.
                deadline = time.monotonic() + 10
                expected = sorted([b"GET 200 13", b"GET 200 13", b"HEAD 200 0", b"GET 200 5"])
                while time.monotonic() < deadline:
                    rows = sorted(log.read_bytes().splitlines()) if log.exists() else []
                    if rows == expected:
                        break
                    time.sleep(0.02)
                assert rows == expected, rows

                server.stdin.write(b"x")
                server.stdin.flush()
                assert server.wait(timeout=15) == 0
            finally:
                if server.poll() is None:
                    server.kill()
                    server.wait()
        rows = sorted(log.read_bytes().splitlines())
        assert rows == sorted([b"GET 200 13", b"GET 200 13", b"HEAD 200 0", b"GET 200 5"]), rows


if __name__ == "__main__":
    check(sys.argv[1])
    print("stream access-log fixture passed")
