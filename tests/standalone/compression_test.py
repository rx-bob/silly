#!/usr/bin/env python3
import gzip
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import zlib


REPO_ROOT = Path(__file__).resolve().parents[2]
BROTLI_BIN = shutil.which("brotli") or "/opt/homebrew/bin/brotli"
ZSTD_BIN = shutil.which("zstd") or "/opt/homebrew/bin/zstd"


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def decompress_brotli(data: bytes) -> bytes:
    proc = subprocess.run([BROTLI_BIN, "-d", "-c"], input=data, capture_output=True, check=True)
    return proc.stdout


def compress_brotli(data: bytes) -> bytes:
    proc = subprocess.run([BROTLI_BIN, "-q", "4", "-c"], input=data, capture_output=True, check=True)
    return proc.stdout


def decompress_zstd(data: bytes) -> bytes:
    proc = subprocess.run([ZSTD_BIN, "-d", "-c"], input=data, capture_output=True, check=True)
    return proc.stdout


def make_upstream_server(plain_json: bytes, pre_gzipped_json: bytes):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def do_GET(self):
            if self.path.endswith("/plain.json"):
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(plain_json)))
                self.end_headers()
                self.wfile.write(plain_json)
                return
            if self.path.endswith("/pre.json"):
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Encoding", "gzip")
                self.send_header("Content-Length", str(len(pre_gzipped_json)))
                self.end_headers()
                self.wfile.write(pre_gzipped_json)
                return
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, port, thread


def http_get(port: int, path: str, host: str = "localhost", accept_encoding: str | None = None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    headers = {"Host": host}
    if accept_encoding is not None:
        headers["Accept-Encoding"] = accept_encoding
    try:
        conn.request("GET", path, headers=headers)
        resp = conn.getresponse()
        body = resp.read()
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}, body
    finally:
        conn.close()


def wait_for_server(proc: subprocess.Popen, port: int):
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            out, err = proc.communicate()
            raise AssertionError(f"silly-server exited early ({proc.returncode}): {out} {err}")
        try:
            status, _, _ = http_get(port, "/status")
            if status == 200:
                return
        except (OSError, http.client.HTTPException):
            pass
        time.sleep(0.05)
    raise AssertionError("silly-server did not become ready in time")


def run_test(binary: str):
    plain_json = json.dumps({"ok": True, "items": ["compression-test-item"] * 24}).encode("utf-8")
    pre_gzipped_json = gzip.compress(plain_json, compresslevel=6)
    upstream, upstream_port, upstream_thread = make_upstream_server(plain_json, pre_gzipped_json)

    try:
        with tempfile.TemporaryDirectory(prefix="silly-compress-standalone-") as tmp:
            root = Path(tmp)
            public = root / "public"
            public.mkdir()

            hello_bytes = b"hello standalone compression! " * 20
            tiny_bytes = b"tiny-payload"
            png_bytes = b"\x89PNG\r\n\x1a\n" + (b"\x00\x01\x02\x03" * 128)
            sidecar_plain = b"rank51-sidecar-content-" * 24
            sidecar_br = compress_brotli(sidecar_plain)

            (public / "hello.txt").write_bytes(hello_bytes)
            (public / "tiny.txt").write_bytes(tiny_bytes)
            (public / "logo.png").write_bytes(png_bytes)
            (public / "sidecar.txt").write_bytes(sidecar_plain)
            (public / "sidecar.txt.br").write_bytes(sidecar_br)

            port = free_port()
            conf = root / "silly.yaml"
            conf.write_text(
                f"""listen:
  host: 127.0.0.1
  port: {port}
compress: ON
compress-minimum-size: 64
file.send-compressed: ON
hosts:
  off.local:
    compress: OFF
    paths:
      /static:
        file.dir: {public}
  localhost:
    paths:
      /static:
        file.dir: {public}
      /static-high-min:
        file.dir: {public}
        compress-minimum-size: 1024
      /static-gzip:
        file.dir: {public}
        gzip: ON
      /status:
        status: ON
      /status-off:
        status: ON
        compress: OFF
      /proxy:
        proxy.reverse.url: http://127.0.0.1:{upstream_port}
  off-proxy.local:
    compress: OFF
    paths:
      /proxy:
        proxy.reverse.url: http://127.0.0.1:{upstream_port}
""",
                encoding="utf-8",
            )

            proc = subprocess.Popen(
                [binary, "--conf", str(conf)],
                cwd=str(root),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                wait_for_server(proc, port)

                # 1. Generated /status compressed with br
                st, hdrs, body = http_get(port, "/status", accept_encoding="br, gzip")
                assert st == 200, (st, hdrs)
                assert hdrs.get("content-encoding") == "br", hdrs
                assert "accept-encoding" in hdrs.get("vary", "").lower(), hdrs
                decoded_status = decompress_brotli(body)
                assert b"status" in decoded_status or b"connections" in decoded_status, decoded_status

                # 2. Generated /status-off path override compress: OFF
                st, hdrs, body = http_get(port, "/status-off", accept_encoding="br, gzip")
                assert st == 200, (st, hdrs)
                assert "content-encoding" not in hdrs, hdrs

                # 3. Static file compressed on the fly (gzip & zstd)
                st, hdrs, body = http_get(port, "/static/hello.txt", accept_encoding="gzip")
                assert st == 200, (st, hdrs)
                assert hdrs.get("content-encoding") == "gzip", hdrs
                assert "accept-encoding" in hdrs.get("vary", "").lower(), hdrs
                assert zlib.decompress(body, 16 + zlib.MAX_WBITS) == hello_bytes

                st, hdrs, body = http_get(port, "/static/hello.txt", accept_encoding="zstd")
                assert st == 200, (st, hdrs)
                assert hdrs.get("content-encoding") == "zstd", hdrs
                assert decompress_zstd(body) == hello_bytes

                # 4. Static file < min_size skipped
                st, hdrs, body = http_get(port, "/static/tiny.txt", accept_encoding="br, gzip")
                assert st == 200, (st, hdrs)
                assert "content-encoding" not in hdrs, hdrs
                assert body == tiny_bytes

                # 5. Static non-compressible image/png skipped
                st, hdrs, body = http_get(port, "/static/logo.png", accept_encoding="br, gzip")
                assert st == 200, (st, hdrs)
                assert "content-encoding" not in hdrs, hdrs
                assert body == png_bytes

                # 6. Rank 51 .br sidecar served without double compression
                st, hdrs, body = http_get(port, "/static/sidecar.txt", accept_encoding="br, gzip")
                assert st == 200, (st, hdrs)
                assert hdrs.get("content-encoding") == "br", hdrs
                assert body == sidecar_br
                assert decompress_brotli(body) == sidecar_plain

                # 7. Path override compress-minimum-size: 1024 skips 600B hello.txt
                st, hdrs, body = http_get(port, "/static-high-min/hello.txt", accept_encoding="br, gzip")
                assert st == 200, (st, hdrs)
                assert "content-encoding" not in hdrs, hdrs
                assert body == hello_bytes

                # 8. Path override gzip: ON forces gzip even when client sends br, gzip
                st, hdrs, body = http_get(port, "/static-gzip/hello.txt", accept_encoding="br, gzip")
                assert st == 200, (st, hdrs)
                assert hdrs.get("content-encoding") == "gzip", hdrs
                assert zlib.decompress(body, 16 + zlib.MAX_WBITS) == hello_bytes

                # 9. Host override compress: OFF disables static compression
                st, hdrs, body = http_get(port, "/static/hello.txt", host="off.local", accept_encoding="br, gzip")
                assert st == 200, (st, hdrs)
                assert "content-encoding" not in hdrs, hdrs
                assert body == hello_bytes

                # 10. Proxy plain upstream JSON compressed on the fly
                st, hdrs, body = http_get(port, "/proxy/plain.json", accept_encoding="gzip")
                assert st == 200, (st, hdrs)
                assert hdrs.get("content-encoding") == "gzip", hdrs
                assert "accept-encoding" in hdrs.get("vary", "").lower(), hdrs
                assert zlib.decompress(body, 16 + zlib.MAX_WBITS) == plain_json

                # 11. Proxy already-gzipped upstream JSON passed through without double compression
                st, hdrs, body = http_get(port, "/proxy/pre.json", accept_encoding="br, gzip")
                assert st == 200, (st, hdrs)
                assert hdrs.get("content-encoding") == "gzip", hdrs
                assert zlib.decompress(body, 16 + zlib.MAX_WBITS) == plain_json

                # 12. Host override compress: OFF disables proxy compression
                st, hdrs, body = http_get(port, "/proxy/plain.json", host="off-proxy.local", accept_encoding="gzip")
                assert st == 200, (st, hdrs)
                assert "content-encoding" not in hdrs, hdrs
                assert body == plain_json
            except Exception as exc:
                if proc.poll() is not None:
                    out, err = proc.communicate()
                    raise AssertionError(f"silly-server exited ({proc.returncode}) during test: {out}\n{err}") from exc
                raise
            finally:
                if proc.poll() is None:
                    proc.send_signal(signal.SIGTERM)
                    out, err = proc.communicate(timeout=10)
                    assert proc.returncode == 0, (proc.returncode, out, err)
    finally:
        upstream.shutdown()
        upstream.server_close()
        upstream_thread.join(timeout=2)


def main():
    if len(sys.argv) > 1:
        run_test(sys.argv[1])
        return

    with tempfile.TemporaryDirectory(prefix="silly-server-build-") as build_dir:
        binary = str(Path(build_dir) / "silly-server")
        subprocess.run(
            ["goose", "build", "--offline", "-o", binary, str(REPO_ROOT / "cmd/silly-server/main.goose")],
            cwd=str(REPO_ROOT),
            check=True,
        )
        run_test(binary)


if __name__ == "__main__":
    main()
