#!/usr/bin/env python3
import http.client
import http.server
import json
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
            body = b"from-backend"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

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
    conn.close()
    return resp.status, body


def wait_port(port):
    for _ in range(100):
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"server did not listen on {port}")


def wait_lines(path, expected):
    for _ in range(100):
        if path.exists():
            lines = [l for l in path.read_text().splitlines() if l.strip()]
            if len(lines) >= expected:
                return lines
        time.sleep(0.05)
    raise RuntimeError(f"expected {expected} lines in {path}, got {path.read_text() if path.exists() else 'missing'}")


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
        (pub / "hello.txt").write_text("hello env")

        bad_cfg = td / "bad.yaml"
        bad_cfg.write_text(
            f"listen: 0\nsetenv:\n  'A=B': bad\nhosts:\n  localhost:\n    paths:\n      /:\n        file.dir: {pub}\n"
        )
        rc = subprocess.run([str(bin_path), "--mode=test", "-c", str(bad_cfg)], capture_output=True).returncode
        assert rc != 0, "expected invalid setenv name to fail --mode=test"

        backend_port = free_port()
        backend = start_backend(backend_port)
        port = free_port()
        apache_log = td / "apache.log"
        json_log = td / "json.log"
        cfg = td / "silly.yaml"
        cfg.write_text(
            f"""listen:
  host: 127.0.0.1
  port: {port}
setenv:
  GLOBAL_K: g1
  SHARED: from_global
  EMPTY_V: ""
access-log:
  - path: {apache_log}
    format: "%U|%s|%{{GLOBAL_K}}e|%{{SHARED}}e|%{{EMPTY_V}}e|%{{SAME}}e|%{{MISSING}}e"
  - path: {json_log}
    escape: json
    format: '{{"path":"%U","s":%s,"shared":"%{{SHARED}}e","empty":"%{{EMPTY_V}}e","missing":"%{{MISSING}}e"}}'
hosts:
  "127.0.0.1:{port}":
    setenv:
      SHARED: from_host
    paths:
      /:
        file.dir: {pub}
      /unset:
        unsetenv: SHARED
        file.dir: {pub}
      /unset/reset:
        setenv:
          SHARED: from_reset
        file.dir: {pub}
      /same:
        setenv:
          SAME: from_set
        unsetenv:
          - SAME
        file.dir: {pub}
      /fallthrough:
        - setenv:
            SHARED: from_fallthrough
          file.dir: {pub}
        - proxy.reverse.url: http://127.0.0.1:{backend_port}
      /status:
        setenv:
          SHARED: from_status
        status: ON
      /metrics:
        setenv:
          SHARED: from_metrics
        prometheus: ON
"""
        )
        res = subprocess.run([str(bin_path), "--mode=test", "-c", str(cfg)], capture_output=True, text=True)
        assert res.returncode == 0, f"--mode=test failed: {res.stderr}"

        proc = subprocess.Popen([str(bin_path), "-c", str(cfg)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            wait_port(port)

            assert http1_req(port, "GET", "/hello.txt")[0] == 200
            assert http1_req(port, "GET", "/unset/hello.txt")[0] == 200
            assert http1_req(port, "GET", "/unset/reset/hello.txt")[0] == 200
            assert http1_req(port, "GET", "/same/hello.txt")[0] == 200
            st, body = http1_req(port, "GET", "/fallthrough/missing")
            assert st == 200 and body == b"from-backend", (st, body)
            assert http1_req(port, "GET", "/status")[0] == 200
            assert http1_req(port, "GET", "/metrics")[0] == 200
            assert http1_req(port, "GET", "/no-such-file")[0] == 404

            a_lines = wait_lines(apache_log, 8)
            j_lines = wait_lines(json_log, 8)

            assert a_lines[0] == "/hello.txt|200|g1|from_host||-|-", a_lines[0]
            assert a_lines[1] == "/unset/hello.txt|200|g1|-||-|-", a_lines[1]
            assert a_lines[2] == "/unset/reset/hello.txt|200|g1|from_reset||-|-", a_lines[2]
            assert a_lines[3] == "/same/hello.txt|200|g1|from_host||from_set|-", a_lines[3]
            assert a_lines[4] == "/fallthrough/missing|200|g1|from_fallthrough||-|-", a_lines[4]
            assert a_lines[5] == "/status|200|g1|from_status||-|-", a_lines[5]
            assert a_lines[6] == "/metrics|200|g1|from_metrics||-|-", a_lines[6]
            assert a_lines[7] == "/no-such-file|404|g1|from_host||-|-", a_lines[7]

            j0 = json.loads(j_lines[0])
            assert j0["shared"] == "from_host" and j0["empty"] == "" and j0["missing"] is None, j0
            j1 = json.loads(j_lines[1])
            assert j1["shared"] is None and j1["empty"] == "", j1
        finally:
            proc.terminate()
            proc.wait(timeout=5)
            backend.shutdown()

    print("request-env wire gate passed")


if __name__ == "__main__":
    main()
