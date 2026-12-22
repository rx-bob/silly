#!/usr/bin/env python3
"""Cost gate for Rank 48 Prometheus export: disabled p50, RSS delta, idle CPU, SIGTERM drain."""

import http.client
import os
import signal
import socket
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]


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


def rss_kib(pid: int) -> int:
    out = subprocess.check_output(["ps", "-o", "rss=", "-p", str(pid)], text=True).strip()
    return int(out)


def cpu_seconds(pid: int) -> float:
    out = subprocess.check_output(["ps", "-o", "time=", "-p", str(pid)], text=True).strip()
    parts = out.replace("-", ":").split(":")
    if len(parts) == 2:
        return int(parts[0]) * 60.0 + float(parts[1])
    if len(parts) == 3:
        return int(parts[0]) * 3600.0 + int(parts[1]) * 60.0 + float(parts[2])
    return float(parts[0])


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


def measure_keepalive_p50(port: int, warmup: int = 30, count: int = 200) -> float:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.connect()
    conn.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    samples = []
    for i in range(warmup + count):
        t0 = time.perf_counter()
        conn.request("GET", "/index.html", headers={"Host": "app.local"})
        resp = conn.getresponse()
        resp.read()
        assert resp.status == 200
        dt = time.perf_counter() - t0
        if i >= warmup:
            samples.append(dt)
    conn.close()
    return statistics.median(samples)


def main() -> None:
    with tempfile.TemporaryDirectory() as td:
        work = Path(td)
        docroot = work / "www"
        docroot.mkdir()
        (docroot / "index.html").write_text("ok\n")
        binary = build_server(work)

        # 1. Baseline (Prometheus disabled)
        p_base = free_port()
        cfg_base = work / "base.yaml"
        cfg_base.write_text(
            f"""listen:
  host: 127.0.0.1
  port: {p_base}
hosts:
  "app.local":
    paths:
      "/":
        file.dir: {docroot}
"""
        )
        proc_base = subprocess.Popen([str(binary), "-c", str(cfg_base)],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            wait_port(p_base)
            p50_base = measure_keepalive_p50(p_base)
        finally:
            proc_base.send_signal(signal.SIGTERM)
            proc_base.wait(timeout=5)

        # 2. Prometheus mounted
        p_prom = free_port()
        cfg_prom = work / "prom.yaml"
        cfg_prom.write_text(
            f"""listen:
  host: 127.0.0.1
  port: {p_prom}
hosts:
  "app.local":
    paths:
      "/":
        file.dir: {docroot}
      "/metrics":
        prometheus: ON
"""
        )
        proc_prom = subprocess.Popen([str(binary), "-c", str(cfg_prom)],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            wait_port(p_prom)
            p50_prom = measure_keepalive_p50(p_prom)
            ratio = p50_prom / max(p50_base, 1e-9)
            print(f"p50 baseline={p50_base*1e6:.1f}us prom={p50_prom*1e6:.1f}us ratio={ratio:.3f}x")
            assert ratio <= 1.25, f"p50 ratio {ratio:.3f}x exceeded bound"

            # Warm up worker pages before RSS sampling
            rss_before = rss_kib(proc_prom.pid)

            # High-cardinality burst: 500 requests across 200 distinct Host headers + 100 scrapes
            conn = http.client.HTTPConnection("127.0.0.1", p_prom, timeout=5)
            for i in range(500):
                conn.request("GET", "/index.html", headers={"Host": f"host-{i % 200}.example.test"})
                resp = conn.getresponse()
                resp.read()
            max_scrape = 0
            for _ in range(100):
                conn.request("GET", "/metrics", headers={"Host": "app.local"})
                resp = conn.getresponse()
                body = resp.read()
                assert resp.status == 200
                max_scrape = max(max_scrape, len(body))
            conn.close()

            rss_after = rss_kib(proc_prom.pid)
            rss_delta = max(0, rss_after - rss_before)
            print(f"RSS delta={rss_delta} KiB (<= 8192 KiB), max_scrape={max_scrape} B (<= 131072 B)")
            assert rss_delta <= 8192, f"RSS delta {rss_delta} KiB > 8192 KiB"
            assert max_scrape <= 131072, f"scrape payload {max_scrape} > 131072"

            # Idle CPU over 2s
            c0 = cpu_seconds(proc_prom.pid)
            time.sleep(2.0)
            c1 = cpu_seconds(proc_prom.pid)
            cpu_delta = max(0.0, c1 - c0)
            print(f"Idle CPU over 2s={cpu_delta:.3f}s (< 0.25s)")
            assert cpu_delta < 0.25, f"Idle CPU {cpu_delta:.3f}s >= 0.25s"

            # Clean SIGTERM drain < 200ms
            t0 = time.perf_counter()
            proc_prom.send_signal(signal.SIGTERM)
            rc = proc_prom.wait(timeout=5)
            drain_ms = (time.perf_counter() - t0) * 1000.0
            print(f"SIGTERM drain={drain_ms:.1f}ms (< 200ms), rc={rc}")
            assert rc == 0, f"SIGTERM exit code {rc} != 0"
            assert drain_ms < 200.0, f"SIGTERM drain {drain_ms:.1f}ms >= 200ms"
        finally:
            if proc_prom.poll() is None:
                proc_prom.kill()
                proc_prom.wait()

    print("Prometheus cost.py PASSED.")


if __name__ == "__main__":
    main()
