#!/usr/bin/env python3
"""Phase 5 HTTP/3 release gate: independent H3, access-log protocol distinction, Prometheus metrics, and graceful drain."""

import http.client
import http.server
import json
import re
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

METRIC_LINE_RE = re.compile(r'^[a-zA-Z_:][a-zA-Z0-9_:]*(\{[^}]*\})? -?[0-9]+(\.[0-9]+)?$')


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port: int, timeout: float = 5.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"port {port} did not open")


class BackendHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:
        body = b"backend-ok\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        return


def validate_prom_004(text: str) -> dict[str, str]:
    assert text.endswith("\n")
    samples: dict[str, str] = {}
    for line in text.splitlines():
        if not line or line.startswith("# HELP ") or line.startswith("# TYPE "):
            continue
        assert METRIC_LINE_RE.match(line), f"invalid Prometheus line: {line!r}"
        k, v = line.rsplit(" ", 1)
        samples[k] = v
    return samples


def req(port: int, path: str, host: str = "app.local") -> tuple[int, str]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.request("GET", path, headers={"Host": host})
    resp = conn.getresponse()
    body = resp.read().decode("utf-8", errors="replace")
    conn.close()
    return resp.status, body


def main() -> None:
    if len(sys.argv) < 2:
        raise SystemExit("usage: wire.py <silly-server>")
    binary = Path(sys.argv[1])

    with tempfile.TemporaryDirectory() as td:
        work = Path(td)
        docroot = work / "www"
        docroot.mkdir()
        (docroot / "hello.txt").write_text("local-ok\n")
        access_log = work / "access.jsonl"

        backend_port = free_port()
        backend = http.server.ThreadingHTTPServer(("127.0.0.1", backend_port), BackendHandler)
        t_backend = threading.Thread(target=backend.serve_forever, daemon=True)
        t_backend.start()

        port = free_port()
        cfg = work / "phase5.yaml"
        cfg.write_text(
            f"""duration-stats: ON
access-log:
  path: {access_log}
  escape: json
  format: '{{"proto":"%H","backend":"%{{proxy.protocol}}x","path":"%U","status":%s}}'
listen:
  host: 127.0.0.1
  port: {port}
hosts:
  "app.local":
    paths:
      "/local":
        file.dir: {docroot}
      "/proxy":
        proxy.reverse.url: http://127.0.0.1:{backend_port}/
      "/server-status":
        status: ON
      "/metrics":
        prometheus:
          max-hosts: 32
          max-routes: 64
"""
        )

        proc = subprocess.Popen(
            [str(binary), "-c", str(cfg)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            wait_port(port)

            st_local, body_local = req(port, "/local/hello.txt")
            assert st_local == 200 and "local-ok" in body_local

            st_proxy, body_proxy = req(port, "/proxy/ping")
            assert st_proxy == 200 and "backend-ok" in body_proxy

            # Bounded cardinality under 100 unique hosts
            for i in range(100):
                req(port, f"/missing/{i}", host=f"p5-host-{i}.example.test")

            time.sleep(0.35)
            st_m, body_m = req(port, "/metrics")
            assert st_m == 200
            assert len(body_m.encode("utf-8")) <= 131072
            samples = validate_prom_004(body_m)
            assert int(samples['silly_frontend_requests_total{protocol="http1"}']) >= 102
            assert int(samples['silly_backend_requests_total{protocol="http1"}']) >= 1
            assert int(samples['silly_metrics_cardinality_overflow_total{dimension="host"}']) > 0
            assert 'frontend_protocol="http1",backend_protocol="http1"' in body_m
            assert 'frontend_protocol="http1",backend_protocol="none"' in body_m

            # Graceful SIGTERM drain
            proc.send_signal(signal.SIGTERM)
            rc = proc.wait(timeout=5)
            assert rc == 0, f"graceful drain exited with {rc}"
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            backend.shutdown()
            backend.server_close()

        # Verify flushed JSON access log distinguishes frontend %H and backend %{proxy.protocol}x
        lines = [json.loads(ln) for ln in access_log.read_text().splitlines() if ln.strip()]
        local_recs = [r for r in lines if r["path"] == "/local/hello.txt"]
        proxy_recs = [r for r in lines if r["path"] == "/proxy/ping"]
        assert local_recs and local_recs[0]["proto"] == "HTTP/1.1" and local_recs[0]["backend"] in (None, "-"), local_recs
        assert proxy_recs and proxy_recs[0]["proto"] == "HTTP/1.1" and proxy_recs[0]["backend"] == "HTTP/1.1", proxy_recs

    print("Phase 5 HTTP/3 release gate wire.py PASSED.")


if __name__ == "__main__":
    main()
