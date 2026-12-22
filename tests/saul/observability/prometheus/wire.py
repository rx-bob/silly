#!/usr/bin/env python3
"""Live wire verification for Rank 48 Prometheus export."""

import http.client
import json
import os
import re
import signal
import socket
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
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


def build_server(work: Path) -> Path:
    binary = work / "silly-server"
    env = os.environ.copy()
    env.setdefault("GOOSE_HOME", "/tmp/silly-rank48-impl-goose")
    subprocess.run(
        ["goose", "build", "-O2", str(ROOT / "cmd/silly-server/main.goose"), "-o", str(binary)],
        cwd=ROOT,
        env=env,
        check=True,
    )
    return binary


def validate_prom_004(text: str) -> dict[str, str]:
    assert text.endswith("\n"), "Prometheus body must end with newline"
    seen_help: set[str] = set()
    seen_type: set[str] = set()
    samples: dict[str, str] = {}
    for line in text.splitlines():
        if not line:
            continue
        if line.startswith("# HELP "):
            name = line.split()[2]
            assert name not in seen_help, f"duplicate HELP for {name}"
            seen_help.add(name)
        elif line.startswith("# TYPE "):
            name = line.split()[2]
            assert name not in seen_type, f"duplicate TYPE for {name}"
            seen_type.add(name)
        else:
            assert METRIC_LINE_RE.match(line), f"invalid Prometheus line: {line!r}"
            k, v = line.rsplit(" ", 1)
            samples[k] = v
    return samples


def req(port: int, method: str, path: str, host: str = "admin.local") -> tuple[int, dict[str, str], str]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.request(method, path, headers={"Host": host})
    resp = conn.getresponse()
    body = resp.read().decode("utf-8", errors="replace")
    hdrs = {k.lower(): v for k, v in resp.getheaders()}
    conn.close()
    return resp.status, hdrs, body


def main() -> None:
    with tempfile.TemporaryDirectory() as td:
        work = Path(td)
        docroot = work / "www"
        docroot.mkdir()
        (docroot / "index.html").write_text("hello prometheus\n")

        binary = build_server(work)
        port = free_port()
        cfg = work / "silly.yaml"
        cfg.write_text(
            f"""duration-stats: ON
listen:
  host: 127.0.0.1
  port: {port}
hosts:
  "admin.local":
    paths:
      "/":
        file.dir: {docroot}
      "/server-status":
        status: ON
      "/metrics":
        prometheus:
          max-hosts: 16
          max-routes: 16
"""
        )

        proc = subprocess.Popen(
            [str(binary), "-c", str(cfg)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            wait_port(port)

            # 1. Basic GET /index.html + GET /metrics + /server-status/json parity
            st, _, _ = req(port, "GET", "/index.html")
            assert st == 200
            time.sleep(0.35)

            st, hdrs, body = req(port, "GET", "/metrics")
            assert st == 200, f"GET /metrics returned {st}"
            assert hdrs.get("content-type") == "text/plain; version=0.0.4; charset=utf-8", hdrs
            assert hdrs.get("cache-control") == "no-cache, no-store", hdrs
            assert len(body.encode("utf-8")) <= 131072
            samples = validate_prom_004(body)

            jst, _, jbody = req(port, "GET", "/server-status/json")
            assert jst == 200
            jdata = json.loads(jbody)
            assert int(samples["silly_status_owners_expected"]) == jdata["owners_expected"]
            assert int(samples["silly_workers"]) == jdata["main"]["workers"]
            assert int(samples["silly_duration_stats_enabled"]) == 1

            # 2. HEAD /metrics (200 empty), POST /metrics (405)
            hst, hhdrs, hbody = req(port, "HEAD", "/metrics")
            assert hst == 200 and hbody == ""
            assert hhdrs.get("content-type") == "text/plain; version=0.0.4; charset=utf-8"

            pst, phdrs, _ = req(port, "POST", "/metrics")
            assert pst == 405

            # 3. ?show=main,events filtering & duplicate ?show= (400)
            fst, _, fbody = req(port, "GET", "/metrics?show=main")
            assert fst == 200
            assert "silly_uptime_seconds" in fbody
            assert "silly_tls_handshakes_failed_total" not in fbody

            dst, _, _ = req(port, "GET", "/metrics?show=main&show=events")
            assert dst == 400

            # 4. Cardinality flood: 150 unique hosts + 150 unique /missing/<n> URLs
            for i in range(150):
                req(port, "GET", f"/missing/{i}?q=secret{i}", host=f"flood-{i}.example.test")

            time.sleep(0.35)
            st2, _, body2 = req(port, "GET", "/metrics")
            assert st2 == 200
            assert len(body2.encode("utf-8")) <= 131072
            samples2 = validate_prom_004(body2)
            assert int(samples2['silly_metrics_cardinality_overflow_total{dimension="host"}']) > 0
            assert 'silly_frontend_requests_total{protocol="http1"}' in samples2
            assert int(samples2['silly_frontend_requests_total{protocol="http1"}']) >= 150
            assert "secret0" not in body2, "query string leaked into route label"

            print("Prometheus wire.py PASSED.")
        finally:
            proc.send_signal(signal.SIGTERM)
            proc.wait(timeout=5)


if __name__ == "__main__":
    main()
