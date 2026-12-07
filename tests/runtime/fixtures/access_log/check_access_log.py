import json
import pathlib
import re
import select
import socket
import subprocess
import sys
import tempfile
import threading
import time


def read_head(stream):
    head = b""
    while not head.endswith(b"\r\n\r\n"):
        chunk = stream.recv(1)
        assert chunk, head
        head += chunk
        assert len(head) <= 65536, "unbounded fixture head"
    lines = head.split(b"\r\n")
    status = int(lines[0].split()[1])
    fields = dict(
        (line.split(b":", 1)[0].lower(), line.split(b":", 1)[1].strip())
        for line in lines[1:] if b":" in line
    )
    return status, fields, lines[0]


def read_response(stream, method):
    status, headers, line = read_head(stream)
    expected = int(headers.get(b"content-length", b"0"))
    if method == "HEAD":
        expected = 0
    assert 0 <= expected <= 65536, "unbounded fixture body"
    body = b""
    while len(body) < expected:
        chunk = stream.recv(expected - len(body))
        assert chunk, (status, expected, body)
        body += chunk
    return status, body, headers, line


def request(stream, method, target, close=False, agent="fixture", host="localhost:8000"):
    stream.sendall(
        (f"{method} {target} HTTP/1.1\r\nHost: {host}\r\n"
         f"User-Agent: {agent}\r\nUser-Agent: ignored\r\n"
         f"Connection: {'close' if close else 'keep-alive'}\r\n\r\n").encode()
    )
    status, body, headers, _ = read_response(stream, method)
    assert status == 200
    assert body == (b"" if method == "HEAD" else b"ok")
    return int(headers[b"x-owner"])


def extras(address):
    expected = []
    with socket.create_connection(address, timeout=10) as stream:
        stream.sendall(b"GET / HTTP/1.0\r\n\r\n")
        status, body, _, line = read_response(stream, "GET")
        assert (status, body) == (200, b"ok")
        assert line.startswith(b"HTTP/1.0")
        expected.append(("GET / HTTP/1.0", status, len(body), None, None, ""))
    with socket.create_connection(address, timeout=10) as stream:
        agent = "long" * 150 + '"\\}~'
        request(stream, "GET", "/", True, agent)
        expected.append(("GET / HTTP/1.1", 200, 2, "localhost:8000", agent, ""))
    with socket.create_connection(address, timeout=10) as stream:
        stream.sendall(b"POST / HTTP/1.1\r\nHost: localhost:8000\r\nExpe")
        stream.sendall(b"ct: 100-continue\r\nContent-Length: 4\r\nConnection: close\r\n\r\n")
        status, _, _ = read_head(stream)
        assert status == 100
        stream.sendall(b"ab")
        stream.sendall(b"cd")
        status, body, _, _ = read_response(stream, "POST")
        assert (status, body) == (200, b"ok")
        expected.append(("POST / HTTP/1.1", status, len(body), "localhost:8000", None, ""))
    with socket.create_connection(address, timeout=10) as stream:
        stream.sendall(b"GET /missing HTTP/1.1\r\nHost: localhost:8000\r\nConnection: close\r\n\r\n")
        status, body, _, _ = read_response(stream, "GET")
        assert status == 404
        expected.append(("GET /missing HTTP/1.1", status, len(body), "localhost:8000", None, ""))
    with socket.create_connection(address, timeout=10) as stream:
        stream.sendall(b"POST /closed HTTP/1.1\r\nHost: localhost:8000\r\nContent-Length: 4\r\n\r\nab")
        stream.shutdown(socket.SHUT_WR)
        status, body, _, _ = read_response(stream, "POST")
        assert status == 400
        expected.append(("POST /closed HTTP/1.1", status, len(body), "localhost:8000", None, "body_truncated"))
    with socket.create_connection(address, timeout=10) as stream:
        request(stream, "GET", "/", True, "foreign", "foreign.local")
        expected.append(("GET / HTTP/1.1", 200, 2, "foreign.local", "foreign", ""))
    with socket.create_connection(address, timeout=10) as stream:
        stream.sendall(b"GET /a HTTP/1.1\r\nHost: localhost:8000\r\nInvalid Header\r\n\r\n")
        status, body, _, _ = read_response(stream, "GET")
        assert status == 400
        expected.append(("GET /a HTTP/1.1", status, len(body), None, None, "head_bad_request"))
    with socket.create_connection(address, timeout=10):
        pass
    return expected


def check(binary, mode):
    with tempfile.TemporaryDirectory(prefix="silly-access-") as d:
        root = pathlib.Path(d)
        combined = root / "combined.log"
        combined.write_bytes(b"sentinel\n")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sink:
            sink.bind(str(root / "stream.sock"))
            sink.listen(2)
            sink.settimeout(10)
            records = bytearray()

            def receive():
                with sink.accept()[0] as peer:
                    peer.settimeout(10)
                    while chunk := peer.recv(65536):
                        records.extend(chunk)
                        assert len(records) <= 65536, "unbounded fixture pipe output"

            thread = threading.Thread(target=receive, daemon=True)
            thread.start()
            server = subprocess.Popen([binary, d, mode], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
            try:
                assert select.select([server.stdout], [], [], 10)[0]
                port = int(server.stdout.readline())
                address = ("127.0.0.1", port)
                owners = set()
                with socket.create_connection(address, timeout=10) as a:
                    with socket.create_connection(address, timeout=10) as b:
                        for i in range(50):
                            owners.add(request(a, "GET", "/a?long=" + "x" * 500))
                            owners.add(request(b, "HEAD", "/ab", i == 49))
                            if i == 0:
                                for _ in range(100):
                                    if (root / "launches").exists():
                                        break
                                    time.sleep(0.01)
                                launches_ready = (root / "launches").read_text().splitlines()
                                assert len(launches_ready) == 1, launches_ready
                assert owners == ({0, 1} if mode == "runtime" else {-1}), owners
                extra = extras(address)
                server.stdin.write(b"x")
                server.stdin.flush()
                assert server.wait(timeout=15) == 0
                thread.join(10)
                assert not thread.is_alive(), "destination never received EOF"
                assert not select.select([sink], [], [], 0)[0], "second Unix connection unexpectedly opened"
                assert (root / "launches").read_text().splitlines() == launches_ready
            finally:
                if server.poll() is None:
                    server.kill()
                    server.wait()
            logs = combined.read_bytes().splitlines()
            assert logs[0] == b"sentinel"
            assert len(logs) == 101 + len(extra), len(logs)
            assert sum(b'"HEAD /ab HTTP/1.1" 200 0 "-" "fixture"' in r for r in logs) == 50
            assert sum((b'"GET /a?long=' + b"x" * 500 + b' HTTP/1.1" 200 2 "-" "fixture"') in r for r in logs) == 50
            assert all(re.match(rb"127\.0\.0\.1 - - \[\d\d/\w+/\d{4}:", r) for r in logs[1:])
            assert (root / "a.log").read_bytes().splitlines() == [b"GET 200 2"] * 100
            assert (root / "ab.log").read_bytes().splitlines() == [b"HEAD 200 0"] * 50
            assert (root / "foreign.log").read_bytes().splitlines() == [b"GET 200 2"]
            assert len((root / "primary.log").read_bytes().splitlines()) == 105
            expected_lines = [b"GET 200 2"] * 50 + [b"HEAD 200 0"] * 50
            expected_lines.extend(f"{target.split()[0]} {status} {size}".encode() for target, status, size, *_ in extra)
            for records_bytes in [(root / "simple.log").read_bytes(), (root / "pipe.log").read_bytes(), bytes(records)]:
                lines = records_bytes.splitlines()
                assert sorted(lines) == sorted(expected_lines), lines
            raw = [json.loads(row) for row in (root / "access.json").read_text().splitlines()]
            assert len(raw) == 100 + len(extra)
            assert all(row["duration"] >= 0 for row in raw)
            matching = [(r["request"], r["status"], r["body"], r["authority"], r["agent"], r["error"]) for r in raw]
            for record in extra:
                assert record in matching, (record, matching[-10:])
            assert sum(r["request"].startswith("GET /a?long=") and r["body"] == 2 for r in raw) == 50
            assert sum(r["request"] == "HEAD /ab HTTP/1.1" and r["body"] == 0 for r in raw) == 50


if __name__ == "__main__":
    for mode in ("direct", "runtime"):
        check(sys.argv[1], mode)
        print(f"access-log {mode} fixture passed (107 terminal requests, idle, 100 keep-alive completions)")
