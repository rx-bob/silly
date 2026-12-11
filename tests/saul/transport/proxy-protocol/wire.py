import json
import os
from pathlib import Path
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time


def gen_certs(directory: Path):
    subprocess.run(
        [
            os.environ.get("OPENSSL", "openssl"),
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(directory / "ca.key"),
            "-out",
            str(directory / "ca.pem"),
            "-days",
            "1",
            "-subj",
            "/CN=saul-ca",
        ],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        [
            os.environ.get("OPENSSL", "openssl"),
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(directory / "server.key"),
            "-out",
            str(directory / "server.csr"),
            "-subj",
            "/CN=localhost",
        ],
        check=True,
        capture_output=True,
    )
    ext = directory / "ext.cnf"
    ext.write_text("subjectAltName=DNS:localhost,IP:127.0.0.1\n", encoding="utf-8")
    subprocess.run(
        [
            os.environ.get("OPENSSL", "openssl"),
            "x509",
            "-req",
            "-in",
            str(directory / "server.csr"),
            "-CA",
            str(directory / "ca.pem"),
            "-CAkey",
            str(directory / "ca.key"),
            "-CAcreateserial",
            "-out",
            str(directory / "server.pem"),
            "-days",
            "1",
            "-extfile",
            str(ext),
        ],
        check=True,
        capture_output=True,
    )


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def recv_all(sock: socket.socket) -> bytes:
    out = b""
    while True:
        chunk = sock.recv(4096)
        if not chunk:
            return out
        out += chunk


def verify_tcp_and_tls(binary: str, site: Path):
    port = free_port()
    conf = site / "tcp_proxy.conf"
    conf.write_text(
        json.dumps(
            {
                "listen": {
                    "host": "127.0.0.1",
                    "port": port,
                    "proxy-protocol": "ON",
                    "ssl": {"certificate-file": "server.pem", "key-file": "server.key"},
                },
                "hosts": {"localhost": {"paths": {"/": {"file.dir": "public"}}}},
            }
        ),
        encoding="utf-8",
    )
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(cafile=str(site / "ca.pem"))
    proc = subprocess.Popen(
        [binary, "--conf", str(conf)], cwd=site, stdout=subprocess.PIPE, stderr=subprocess.PIPE
    )
    try:
        deadline = time.monotonic() + 10
        while True:
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
                    inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
                    obj = ctx.wrap_bio(inc, out, server_hostname="localhost")
                    try:
                        obj.do_handshake()
                    except ssl.SSLWantReadError:
                        pass
                    s.sendall(
                        b"PROXY TCP4 203.0.113.5 127.0.0.1 4444 443\r\n" + out.read()
                    )
                    while True:
                        try:
                            obj.do_handshake()
                            break
                        except ssl.SSLWantReadError:
                            data = out.read()
                            if data:
                                s.sendall(data)
                            chunk = s.recv(4096)
                            assert chunk
                            inc.write(chunk)
                    obj.write(b"GET /hello.txt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                    s.sendall(out.read())
                    resp = b""
                    while True:
                        try:
                            chunk = obj.read(4096)
                            if not chunk:
                                break
                            resp += chunk
                        except ssl.SSLWantReadError:
                            wire = s.recv(4096)
                            if not wire:
                                break
                            inc.write(wire)
                        except ssl.SSLEOFError:
                            break
                    assert b"200 OK" in resp and resp.endswith(b"hello\n"), resp
                    break
            except OSError:
                assert time.monotonic() < deadline and proc.poll() is None
                time.sleep(0.05)

        with socket.create_connection(("127.0.0.1", port), timeout=3) as s:
            s.sendall(b"GET /hello.txt HTTP/1.1\r\nHost: localhost\r\n\r\n")
            assert s.recv(4096) == b""
    finally:
        proc.terminate()
        proc.wait(timeout=5)


def verify_unix(binary: str, site: Path):
    sock_path = site / "proxy.sock"
    conf = site / "unix_proxy.conf"
    conf.write_text(
        json.dumps(
            {
                "listen": {"type": "unix", "port": str(sock_path), "proxy-protocol": "ON"},
                "hosts": {"localhost": {"paths": {"/": {"file.dir": "public"}}}},
            }
        ),
        encoding="utf-8",
    )
    proc = subprocess.Popen(
        [binary, "--conf", str(conf)], cwd=site, stdout=subprocess.PIPE, stderr=subprocess.PIPE
    )
    try:
        deadline = time.monotonic() + 10
        while not sock_path.exists():
            assert time.monotonic() < deadline and proc.poll() is None
            time.sleep(0.05)
        v2_hdr = (
            b"\r\n\r\n\x00\r\nQUIT\n"
            + bytes([0x21, 0x11])
            + struct.pack("!H", 12)
            + socket.inet_aton("198.51.100.12")
            + socket.inet_aton("127.0.0.1")
            + struct.pack("!HH", 1234, 80)
        )
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(3)
            s.connect(str(sock_path))
            s.sendall(v2_hdr + b"GET /hello.txt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            data = recv_all(s)
            assert b"200 OK" in data and data.endswith(b"hello\n"), data
    finally:
        proc.terminate()
        proc.wait(timeout=5)


def main():
    binary = sys.argv[1]
    with tempfile.TemporaryDirectory() as raw:
        site = Path(raw)
        public = site / "public"
        public.mkdir()
        (public / "hello.txt").write_bytes(b"hello\n")
        gen_certs(site)
        verify_tcp_and_tls(binary, site)
        verify_unix(binary, site)
    print("ProxyProtocol real wire verification (TCP/TLS/Unix) passed")


if __name__ == "__main__":
    main()
