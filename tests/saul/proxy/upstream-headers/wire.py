#!/usr/bin/env python3
import http.client
import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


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


class CaptureHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass

    def do_GET(self):
        captured = [(k, v) for k, v in self.headers.items()]
        body = json.dumps({"path": self.path, "headers": captured}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def header_map(headers_list):
    out = {}
    for k, v in headers_list:
        out.setdefault(k.lower(), []).append(v)
    return out


def run_wire_checks(server_bin: str) -> None:
    upstream = ThreadingHTTPServer(("127.0.0.1", 0), CaptureHandler)
    upstream_port = upstream.server_address[1]
    t = threading.Thread(target=upstream.serve_forever, daemon=True)
    t.start()

    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        cert, key = make_cert(work)
        tls_port = free_port()
        conf = work / "silly.conf"
        conf.write_text(
            f"""listen:
  host: 127.0.0.1
  port: {tls_port}
  ssl:
    certificate-file: {cert}
    key-file: {key}
proxy.header.set: "X-Global: from-global"
hosts:
  "localhost":
    proxy.header.add: "X-Host: from-host"
    paths:
      /v1:
        proxy.reverse.url: "http://127.0.0.1:{upstream_port}"
        proxy.header.append: "Via: edge-rule"
        proxy.header.unset: X-Secret
        proxy.header.cookie.unset:
          - session
      /empty-cookie:
        proxy.reverse.url: "http://127.0.0.1:{upstream_port}"
        proxy.header.cookie.unsetunless:
          - only_this
"""
        )
        proc = subprocess.Popen(
            [server_bin, "-c", str(conf), "-m", "worker"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            ctx = ssl._create_unverified_context()
            wait_tls_port(tls_port, ctx)
            # 1. HTTP/1.1 TLS check
            conn = http.client.HTTPSConnection("127.0.0.1", tls_port, context=ctx, timeout=5)
            conn.request(
                "GET",
                "/v1/items",
                headers={
                    "Host": "localhost",
                    "X-Secret": "drop-me",
                    "Connection": "X-Hop",
                    "X-Hop": "drop-hop",
                    "Cookie": "session=s1; Session=s2; locale=en",
                },
            )
            resp = conn.getresponse()
            assert resp.status == 200, f"unexpected status {resp.status}"
            data = json.loads(resp.read().decode())
            conn.close()
            hmap = header_map(data["headers"])
            assert hmap["x-global"] == ["from-global"], hmap
            assert hmap["x-host"] == ["from-host"], hmap
            assert "x-secret" not in hmap, hmap
            assert "x-hop" not in hmap, hmap
            assert hmap["cookie"] == ["Session=s2; locale=en"], hmap
            assert "edge-rule" in hmap["via"][0], hmap

            # 2. HTTP/2 TLS check via curl --http2
            curl_out = subprocess.check_output(
                [
                    "curl", "-sS", "--http2", "-k",
                    "-H", "Host: localhost",
                    "-H", "X-Secret: drop-me",
                    "-H", "Cookie: session=a; Session=b; theme=dark",
                    f"https://127.0.0.1:{tls_port}/v1/h2",
                ],
                text=True,
            )
            h2_data = json.loads(curl_out)
            h2_map = header_map(h2_data["headers"])
            assert h2_map["cookie"] == ["Session=b; theme=dark"], h2_map
            assert "x-secret" not in h2_map, h2_map

            # 3. Exhausted Cookie line dropped (no empty Cookie header)
            empty_out = subprocess.check_output(
                [
                    "curl", "-sS", "--http2", "-k",
                    "-H", "Host: localhost",
                    "-H", "Cookie: session=only",
                    f"https://127.0.0.1:{tls_port}/empty-cookie/test",
                ],
                text=True,
            )
            empty_data = json.loads(empty_out)
            empty_map = header_map(empty_data["headers"])
            assert "cookie" not in empty_map, empty_map
            print("UpstreamHeaders live H1 + H2 wire checks passed")
        finally:
            proc.terminate()
            proc.wait(timeout=5)
            upstream.shutdown()


if __name__ == "__main__":
    if len(sys.argv) < 2:
        raise SystemExit("usage: wire.py <silly-server>")
    run_wire_checks(sys.argv[1])
