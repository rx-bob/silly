#!/usr/bin/env python3
import http.client
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer, ThreadingHTTPServer
from pathlib import Path
from socketserver import ThreadingMixIn


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_tcp_port(port: int, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"tcp port {port} did not become ready within {timeout}s")


def wait_tls_port(port: int, ctx: ssl.SSLContext, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5) as raw:
                with ctx.wrap_socket(raw, server_hostname="localhost"):
                    return
        except (OSError, ssl.SSLError):
            time.sleep(0.05)
    raise RuntimeError(f"tls port {port} did not become ready within {timeout}s")


def make_cert(directory: Path) -> tuple[Path, Path]:
    cert = directory / "cert.pem"
    key = directory / "key.pem"
    openssl = os.environ.get("OPENSSL", "openssl")
    subprocess.run(
        [
            openssl, "req", "-x509", "-newkey", "rsa:2048",
            "-keyout", str(key), "-out", str(cert),
            "-days", "1", "-nodes", "-subj", "/CN=localhost",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return cert, key


class RedirectHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    upstream_port = 0

    def log_message(self, *_):
        pass

    def do_GET(self):
        host = self.headers.get("Host", "")
        port = self.server.server_address[1]
        if self.path == "/v1/redirect":
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{port}/v1/auth?next=/app#top")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif self.path == "/v1/relative":
            self.send_response(302)
            self.send_header("Location", "/login?next=/app")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif self.path == "/v1/unrelated":
            self.send_response(302)
            self.send_header("Location", "http://other.example/v1/x")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif self.path == "/v1/boundary":
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{port}/v10/items")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif self.path == "/v1/created":
            self.send_response(201)
            self.send_header("Location", f"http://127.0.0.1:{port}/v1/items/42")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif self.path == "/v1/multi":
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{port}/v1/first")
            self.send_header("Location", "http://other.example/second")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif self.path == "/v1/preserve":
            self.send_response(302)
            self.send_header("Location", f"http://{host}/v1/done")
            self.send_header("X-Saw-Host", host)
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif self.path == "/v1/preserve-stripped":
            host_only = host.split(":", 1)[0]
            self.send_response(302)
            self.send_header("Location", f"http://{host_only}/v1/done")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif self.path == "/v1/unix-redirect":
            self.send_response(302)
            self.send_header("Location", "http://localhost/v1/home#sec")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif self.path == "/v2/failover":
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{port}/v2/ok")
            self.send_header("Content-Length", "0")
            self.end_headers()
        else:
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")


class UnixHTTPServer(ThreadingMixIn, HTTPServer):
    address_family = socket.AF_UNIX


def parse_curl_headers(raw_headers: str) -> tuple[int, list[tuple[str, str]]]:
    blocks = [b for b in raw_headers.strip().split("\r\n\r\n") if b.strip()]
    last = blocks[-1].splitlines()
    status = int(last[0].split()[1])
    hdrs = []
    for line in last[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            hdrs.append((k.strip(), v.strip()))
    return status, hdrs


def run_wire_checks(server_bin: str) -> None:
    upstream = ThreadingHTTPServer(("127.0.0.1", 0), RedirectHandler)
    up_port = upstream.server_address[1]
    t_tcp = threading.Thread(target=upstream.serve_forever, daemon=True)
    t_tcp.start()

    dead_port = free_port()

    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        sock_path = work / "backend.sock"
        unix_server = UnixHTTPServer(str(sock_path), RedirectHandler)
        t_unix = threading.Thread(target=unix_server.serve_forever, daemon=True)
        t_unix.start()

        cert, key = make_cert(work)
        http_port = free_port()
        tls_port = free_port()
        conf = work / "silly_h1.conf"
        conf.write_text(
            f"""listen:
  host: 127.0.0.1
  port: {http_port}
hosts:
  "127.0.0.1:{http_port}":
    paths:
      /app:
        proxy.reverse.url: "http://127.0.0.1:{up_port}/v1"
      /ranked:
        proxy.reverse.url: "http://127.0.0.1:{up_port}/v1"
        header.append: "Location: ; rewritten=yes"
      /unix:
        proxy.reverse.url: "http://[unix:{sock_path}]/v1"
      /failover:
        proxy.reverse.url:
          - "http://127.0.0.1:{dead_port}/dead"
          - "http://127.0.0.1:{up_port}/v2"
"""
        )
        tls_conf = work / "silly_tls.conf"
        tls_conf.write_text(
            f"""listen:
  host: 127.0.0.1
  port: {tls_port}
  ssl:
    certificate-file: {cert}
    key-file: {key}
hosts:
  "localhost:{tls_port}":
    paths:
      /app:
        proxy.reverse.url: "http://127.0.0.1:{up_port}/v1"
      /legacy:
        proxy.preserve-host: ON
        proxy.reverse.url: "http://127.0.0.1:{up_port}/v1"
"""
        )
        proc = subprocess.Popen(
            [server_bin, "-c", str(conf), "-m", "worker"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        tls_proc = subprocess.Popen(
            [server_bin, "-c", str(tls_conf), "-m", "worker"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            wait_tcp_port(http_port)
            ctx = ssl._create_unverified_context()
            wait_tls_port(tls_port, ctx)

            def get_h1(path: str):
                conn = http.client.HTTPConnection("127.0.0.1", http_port, timeout=5)
                conn.request("GET", path, headers={"Host": f"127.0.0.1:{http_port}"})
                resp = conn.getresponse()
                locs = resp.getheaders()
                resp.read()
                conn.close()
                return resp.status, locs

            # 1. HTTP/1.1 mount mapping + ?query#frag
            st, hdrs = get_h1("/app/redirect")
            assert st == 302, st
            locs = [v for k, v in hdrs if k.lower() == "location"]
            assert locs == [f"http://127.0.0.1:{http_port}/app/auth?next=/app#top"], locs

            # 2. Relative, unrelated, and /v10 boundary untouched
            st, hdrs = get_h1("/app/relative")
            assert [v for k, v in hdrs if k.lower() == "location"] == ["/login?next=/app"], hdrs
            st, hdrs = get_h1("/app/unrelated")
            assert [v for k, v in hdrs if k.lower() == "location"] == ["http://other.example/v1/x"], hdrs
            st, hdrs = get_h1("/app/boundary")
            assert [v for k, v in hdrs if k.lower() == "location"] == [f"http://127.0.0.1:{up_port}/v10/items"], hdrs

            # 3. 201 Created and multi-Location order
            st, hdrs = get_h1("/app/created")
            assert st == 201, st
            assert [v for k, v in hdrs if k.lower() == "location"] == [f"http://127.0.0.1:{http_port}/app/items/42"], hdrs
            st, hdrs = get_h1("/app/multi")
            assert [v for k, v in hdrs if k.lower() == "location"] == [
                f"http://127.0.0.1:{http_port}/app/first",
                "http://other.example/second",
            ], hdrs

            # 4. Rank 29 response header.rewrite sees rewritten Location
            st, hdrs = get_h1("/ranked/redirect")
            locs = [v for k, v in hdrs if k.lower() == "location"]
            assert locs == [f"http://127.0.0.1:{http_port}/ranked/auth?next=/app#top, ; rewritten=yes"], locs

            # 5. Unix upstream redirect
            st, hdrs = get_h1("/unix/unix-redirect")
            assert [v for k, v in hdrs if k.lower() == "location"] == [f"http://127.0.0.1:{http_port}/unix/home#sec"], hdrs

            # 6. BackendPool failover retry uses member 1's base path (/v2)
            st, hdrs = get_h1("/failover/failover")
            assert st == 302, st
            assert [v for k, v in hdrs if k.lower() == "location"] == [f"http://127.0.0.1:{http_port}/failover/ok"], hdrs

            # 7. HTTPS/ALPN HTTP/2 mount mapping + proxy.preserve-host scheme upgrade
            raw_h2 = subprocess.check_output(
                [
                    "curl", "-sS", "-D", "-", "-o", "/dev/null", "--http2", "-k",
                    "-H", f"Host: localhost:{tls_port}",
                    f"https://127.0.0.1:{tls_port}/app/redirect",
                ],
                text=True,
            )
            st, hdrs = parse_curl_headers(raw_h2)
            assert st == 302, st
            assert [v for k, v in hdrs if k.lower() == "location"] == [
                f"https://localhost:{tls_port}/app/auth?next=/app#top"
            ], hdrs

            raw_pres = subprocess.check_output(
                [
                    "curl", "-sS", "-D", "-", "-o", "/dev/null", "--http2", "-k",
                    "-H", f"Host: localhost:{tls_port}",
                    f"https://127.0.0.1:{tls_port}/legacy/preserve",
                ],
                text=True,
            )
            st, hdrs = parse_curl_headers(raw_pres)
            assert st == 302, st
            assert [v for k, v in hdrs if k.lower() == "location"] == [
                f"https://localhost:{tls_port}/legacy/done"
            ], hdrs

            raw_stripped = subprocess.check_output(
                [
                    "curl", "-sS", "-D", "-", "-o", "/dev/null", "--http2", "-k",
                    "-H", f"Host: localhost:{tls_port}",
                    f"https://127.0.0.1:{tls_port}/legacy/preserve-stripped",
                ],
                text=True,
            )
            st, hdrs = parse_curl_headers(raw_stripped)
            assert st == 302, st
            assert [v for k, v in hdrs if k.lower() == "location"] == [
                f"https://localhost:{tls_port}/legacy/done"
            ], hdrs

            print("LocationRewrite live H1 + H2 + Unix + failover + preserve-host wire checks passed")
        finally:
            proc.terminate()
            tls_proc.terminate()
            proc.wait(timeout=5)
            tls_proc.wait(timeout=5)
            unix_server.shutdown()
            upstream.shutdown()


if __name__ == "__main__":
    if len(sys.argv) < 2:
        raise SystemExit("usage: wire.py <silly-server>")
    run_wire_checks(sys.argv[1])
