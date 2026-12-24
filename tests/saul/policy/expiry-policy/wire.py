#!/usr/bin/env python3
import http.client
import http.server
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "tests" / "standalone"))
from fixture_support.directives import expected_directives


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def build_server(out_path):
    env = os.environ.copy()
    env.setdefault("CPATH", "/opt/homebrew/opt/openssl@3/include:/opt/homebrew/include")
    env.setdefault("LIBRARY_PATH", "/opt/homebrew/opt/openssl@3/lib:/opt/homebrew/lib")
    subprocess.run(
        ["goose", "build", "-o", str(out_path), "cmd/silly-server/main.goose", "--offline"],
        cwd=ROOT,
        env=env,
        check=True,
    )


def start_backend(port):
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/public":
                body = b"public-body-" * 64
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Cache-Control", "public")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/notransform":
                body = b"no-transform-body-" * 64
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Cache-Control", "no-transform")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()

        def log_message(self, fmt, *args):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv


def http1_req(port, method, path, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.request(method, path, headers=headers or {})
    resp = conn.getresponse()
    body = resp.read()
    hdrs = {k.lower(): v for k, v in resp.getheaders()}
    conn.close()
    return resp.status, hdrs, body


def wait_port(port):
    for _ in range(100):
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"server did not listen on {port}")


def main():
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        bin_path = td / "silly-server"
        build_server(bin_path)

        out = subprocess.run([str(bin_path), "--list-directives"], capture_output=True, text=True, check=True)
        got = [line.strip() for line in out.stdout.splitlines() if line.strip()]
        assert got == expected_directives(), "list-directives mismatch"

        pub = td / "public"
        pub.mkdir()
        (pub / "hello.txt").write_text("hello world " * 64)

        bad_cfg = td / "bad.yaml"
        bad_cfg.write_text(
            f"listen: 0\nexpires: 1 week\nhosts:\n  localhost:\n    paths:\n      /:\n        file.dir: {pub}\n"
        )
        rc = subprocess.run([str(bin_path), "--mode=test", "-c", str(bad_cfg)], capture_output=True).returncode
        assert rc != 0, "expected invalid expires unit to fail --mode=test"

        backend_port = free_port()
        backend = start_backend(backend_port)
        port = free_port()
        cfg = td / "silly.yaml"
        cfg.write_text(
            f"""listen:
  host: 127.0.0.1
  port: {port}
expires: 1 day
compress: [gzip]
hosts:
  "127.0.0.1:{port}":
    paths:
      /:
        file.dir: {pub}
      /static:
        expires: 2 hours
        file.dir: {pub}
      /off:
        expires: OFF
        file.dir: {pub}
      /override:
        header.set: "Cache-Control: no-store"
        file.dir: {pub}
      /append:
        header.append: "Cache-Control: immutable"
        file.dir: {pub}
      /status:
        expires: OFF
        status: ON
      /metrics:
        expires: OFF
        prometheus: ON
      /proxy:
        proxy.reverse.url: http://127.0.0.1:{backend_port}
"""
        )
        subprocess.run([str(bin_path), "--mode=test", "-c", str(cfg)], check=True, capture_output=True)

        proc = subprocess.Popen([str(bin_path), "-c", str(cfg)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            wait_port(port)

            st, hdrs, _ = http1_req(port, "GET", "/hello.txt")
            assert st == 200 and hdrs.get("cache-control") == "max-age=86400", (st, hdrs)

            st, hdrs, _ = http1_req(port, "HEAD", "/hello.txt")
            assert st == 200 and hdrs.get("cache-control") == "max-age=86400", (st, hdrs)

            st, hdrs, _ = http1_req(port, "GET", "/hello.txt", {"Range": "bytes=0-15"})
            assert st == 206 and hdrs.get("cache-control") == "max-age=86400", (st, hdrs)

            etag = hdrs.get("etag")
            if etag:
                st, hdrs, _ = http1_req(port, "GET", "/hello.txt", {"If-None-Match": etag})
                assert st == 304 and hdrs.get("cache-control") == "max-age=86400", (st, hdrs)

            st, hdrs, _ = http1_req(port, "GET", "/missing.txt")
            assert st == 404 and "cache-control" not in hdrs, (st, hdrs)

            st, hdrs, _ = http1_req(port, "GET", "/static/hello.txt")
            assert st == 200 and hdrs.get("cache-control") == "max-age=7200", (st, hdrs)

            st, hdrs, _ = http1_req(port, "GET", "/off/hello.txt")
            assert st == 200 and "cache-control" not in hdrs, (st, hdrs)

            st, hdrs, _ = http1_req(port, "GET", "/override/hello.txt")
            assert st == 200 and hdrs.get("cache-control") == "no-store", (st, hdrs)

            st, hdrs, _ = http1_req(port, "GET", "/append/hello.txt")
            assert st == 200 and hdrs.get("cache-control") == "max-age=86400, immutable", (st, hdrs)

            st, hdrs, _ = http1_req(port, "GET", "/status")
            assert st == 200 and "max-age=" not in hdrs.get("cache-control", ""), (st, hdrs)

            st, hdrs, _ = http1_req(port, "GET", "/metrics")
            assert st == 200 and "max-age=" not in hdrs.get("cache-control", ""), (st, hdrs)

            st, hdrs, _ = http1_req(port, "GET", "/proxy/public")
            assert st == 200 and hdrs.get("cache-control") == "public, max-age=86400", (st, hdrs)

            st, hdrs, _ = http1_req(port, "GET", "/proxy/notransform", {"Accept-Encoding": "gzip"})
            assert st == 200 and hdrs.get("cache-control") == "no-transform, max-age=86400", (st, hdrs)
            assert "content-encoding" not in hdrs, (st, hdrs)
        finally:
            proc.terminate()
            proc.wait(timeout=5)
            backend.shutdown()

    print("expiry-policy wire gate passed")


if __name__ == "__main__":
    main()
