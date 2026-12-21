#!/usr/bin/env python3
from __future__ import annotations
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import socket
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.request


def free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_tcp(port: int, timeout: float = 5.0) -> None:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"port {port} did not open")


def http_get(port: int, path: str, host: str = "127.0.0.1") -> bytes:
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", headers={"Host": host})
    with urllib.request.urlopen(req, timeout=10) as resp:
        return resp.read()


def rss_kb(pid: int) -> int:
    out = subprocess.check_output(["ps", "-o", "rss=", "-p", str(pid)], text=True).strip()
    return int(out) if out else 0


def cpu_seconds(pid: int) -> float:
    out = subprocess.check_output(["ps", "-o", "time=", "-p", str(pid)], text=True).strip()
    parts = out.split(":")
    if len(parts) == 2:
        return int(parts[0]) * 60 + float(parts[1])
    if len(parts) == 3:
        return int(parts[0]) * 3600 + int(parts[1]) * 60 + float(parts[2])
    return 0.0


def main() -> None:
    repo = Path(__file__).resolve().parents[4]
    openssl = os.environ.get("OPENSSL", "/opt/homebrew/opt/openssl@3/bin/openssl")
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        cert, key = tmp / "cert.pem", tmp / "key.pem"
        subprocess.run([
            openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(key), "-out", str(cert), "-days", "1",
            "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
        ], check=True, capture_output=True)

        h3_bin = tmp / "fixture_h3_backend"
        subprocess.run([
            "cc", "-O2",
            "-I/opt/homebrew/opt/openssl@3/include", "-I/opt/homebrew/include",
            "-L/opt/homebrew/opt/openssl@3/lib", "-L/opt/homebrew/lib",
            str(repo / "tests/saul/proxy/upstream-http3/fixture_h3_backend.c"),
            "-lngtcp2", "-lngtcp2_crypto_ossl", "-lnghttp3", "-lssl", "-lcrypto",
            "-o", str(h3_bin),
        ], check=True)

        silly_bin = tmp / "silly-server"
        env = os.environ.copy()
        env.setdefault("GOOSE_HOME", str(tmp / "goose"))
        subprocess.run([
            "goose", "build", str(repo / "cmd/silly-server/main.goose"),
            "--offline", "-O2", "-o", str(silly_bin),
        ], check=True, cwd=repo, env=env)

        h3_port = free_udp_port()
        h1_port = free_tcp_port()
        silly_port = free_tcp_port()

        node_h1 = tmp / "h1.js"
        node_h1.write_text(
            "const http = require('http');\n"
            f"http.createServer((req, res) => {{ res.writeHead(200); res.end('ok'); }}).listen({h1_port}, '127.0.0.1');\n"
        )

        procs = []
        try:
            procs.append(subprocess.Popen([str(h3_bin), str(h3_port), str(cert), str(key)]))
            procs.append(subprocess.Popen(["node", str(node_h1)]))
            wait_tcp(h1_port)

            cfg = tmp / "silly.yaml"
            cfg.write_text(f"""listen: {{host: 127.0.0.1, port: {silly_port}}}
hosts:
  off.test:
    paths:
      /:
        proxy.reverse.url: http://127.0.0.1:{h1_port}
  h3.test:
    paths:
      /:
        proxy.reverse.url: https://127.0.0.1:{h3_port}
        proxy.http3.ratio: 100
        proxy.ssl.verify-peer: OFF
""")
            silly_proc = subprocess.Popen([str(silly_bin), "-c", str(cfg)])
            procs.append(silly_proc)
            wait_tcp(silly_port)

            # Gate 1: h3_off_p50 sanity
            for _ in range(10):
                http_get(silly_port, "/status", host="off.test")
            t_off = []
            for _ in range(100):
                t0 = time.perf_counter()
                http_get(silly_port, "/status", host="off.test")
                t_off.append((time.perf_counter() - t0) * 1000.0)
            p50_off = statistics.median(t_off)
            print(f"Gate 1: h3_off_p50 = {p50_off:.3f} ms")

            # Gate 3: 20 concurrent 50ms H3 requests multiplexed
            t0 = time.perf_counter()
            with ThreadPoolExecutor(max_workers=20) as ex:
                list(ex.map(lambda _: http_get(silly_port, "/delay?ms=50", host="h3.test"), range(20)))
            conc_ms = (time.perf_counter() - t0) * 1000.0
            print(f"Gate 3: 20 concurrent 50ms H3 requests = {conc_ms:.1f} ms")
            assert conc_ms < 500.0, f"expected multiplexed speedup (< 500ms), got {conc_ms:.1f}ms"

            # Gate 4: RSS delta <= +16 MiB over 500 sequential H3 requests
            rss_before = rss_kb(silly_proc.pid)
            for _ in range(500):
                http_get(silly_port, "/status", host="h3.test")
            rss_after = rss_kb(silly_proc.pid)
            rss_delta_mb = (rss_after - rss_before) / 1024.0
            print(f"Gate 4: RSS delta = {rss_delta_mb:.2f} MiB")
            assert rss_delta_mb <= 16.0, f"RSS delta {rss_delta_mb:.2f} MiB > 16 MiB"

            # Gate 5: idle_cpu < 0.25s over 2s
            cpu_before = cpu_seconds(silly_proc.pid)
            time.sleep(2.0)
            cpu_after = cpu_seconds(silly_proc.pid)
            idle_cpu = cpu_after - cpu_before
            print(f"Gate 5: idle_cpu = {idle_cpu:.3f}s")
            assert idle_cpu < 0.25, f"idle_cpu {idle_cpu:.3f}s >= 0.25s"

            # Gate 6: idle SIGTERM exit 0 in < 200ms
            t0 = time.perf_counter()
            silly_proc.terminate()
            rc = silly_proc.wait(timeout=2)
            drain_ms = (time.perf_counter() - t0) * 1000.0
            print(f"Gate 6: SIGTERM rc={rc} in {drain_ms:.1f} ms")
            assert rc == 0, f"expected exit 0, got {rc}"
            assert drain_ms < 200.0, f"drain {drain_ms:.1f}ms >= 200ms"

            print("upstream http3 cost checks passed")
        finally:
            for p in procs:
                if p.poll() is None:
                    p.terminate()
            for p in procs:
                try:
                    p.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    p.kill()


if __name__ == "__main__":
    main()
