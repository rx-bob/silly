#!/usr/bin/env python3
"""Cost gate for Ordered Index-File Search: static scan, p50 latency, RSS, idle CPU, SIGTERM drain."""

import http.client
import os
import re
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
    env.setdefault("GOOSE_HOME", "/tmp/silly-rank50-impl-goose")
    subprocess.run(
        ["goose", "build", "-O2", str(ROOT / "cmd/silly-server/main.goose"), "--offline", "-o", str(binary)],
        cwd=ROOT,
        env=env,
        check=True,
    )
    return binary


def check_static_probe_allocs() -> None:
    src = (ROOT / "src/files/index/index_probe.goose").read_text()
    assert "[>..]" not in src, "src/files/index/index_probe.goose must not contain [>..] allocations"
    assert not re.search(r"\bstr\s*\(", src), "src/files/index/index_probe.goose must not contain str() calls"
    print("static scan of src/files/index/index_probe.goose: 0 [>..] allocations, 0 str() calls")


def measure_keepalive_p50_round(port: int, path: str, warmup: int = 50, count: int = 500) -> float:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.connect()
    conn.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    samples = []
    for i in range(warmup + count):
        t0 = time.perf_counter()
        conn.request("GET", path, headers={"Host": "app.local"})
        resp = conn.getresponse()
        resp.read()
        assert resp.status == 200
        dt = time.perf_counter() - t0
        if i >= warmup:
            samples.append(dt)
    conn.close()
    return statistics.median(samples)


def measure_keepalive_p50(port: int, path: str) -> float:
    rounds = [measure_keepalive_p50_round(port, path) for _ in range(3)]
    return statistics.median(rounds)


def main() -> None:
    check_static_probe_allocs()

    with tempfile.TemporaryDirectory() as td:
        work = Path(td)
        docroot = work / "www"
        (docroot / "sub").mkdir(parents=True)
        (docroot / "empty").mkdir(parents=True)
        (docroot / "regular.txt").write_text("regular-file-fast-path\n")
        (docroot / "sub" / "index.html").write_text("sub-index\n")

        binary = build_server(work)

        # 1. Baseline: file.index: []
        p_base = free_port()
        cfg_base = work / "base.yaml"
        cfg_base.write_text(
            f"""listen:
  host: 127.0.0.1
  port: {p_base}
file.index: []
hosts:
  "app.local":
    paths:
      "/":
        file.dir: {docroot}
"""
        )
        proc_base = subprocess.Popen([str(binary), "-c", str(cfg_base)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            wait_port(p_base)
            p50_base = measure_keepalive_p50(p_base, "/regular.txt")
        finally:
            proc_base.send_signal(signal.SIGTERM)
            assert proc_base.wait(timeout=5) == 0

        # 2. Candidate: 8-candidate custom file.index across Global/Host/Path
        p_cand = free_port()
        cfg_cand = work / "cand.yaml"
        cfg_cand.write_text(
            f"""listen:
  host: 127.0.0.1
  port: {p_cand}
file.index: ["a.html", "b.html", "c.html", "d.html", "e.html", "f.html", "g.html", "index.html"]
hosts:
  "app.local":
    file.index: ["x1.html", "x2.html", "x3.html", "x4.html", "x5.html", "x6.html", "x7.html", "index.html"]
    paths:
      "/":
        file.dir: {docroot}
  "other.local":
    paths:
      "/":
        file.dir: {docroot}
"""
        )
        proc_cand = subprocess.Popen([str(binary), "-c", str(cfg_cand)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            wait_port(p_cand)
            p50_cand = measure_keepalive_p50(p_cand, "/regular.txt")
            ratio = p50_cand / p50_base if p50_base > 0 else 1.0
            print(f"regular-file p50: base={p50_base*1e6:.1f}us cand={p50_cand*1e6:.1f}us ratio={ratio:.3f}x")
            assert ratio <= 1.05, f"regular-file p50 regression: {ratio:.3f}x > 1.05x"

            # 3. 1000 mixed requests: RSS delta <= 4096 KiB
            rss_before = rss_kib(proc_cand.pid)
            conn = http.client.HTTPConnection("127.0.0.1", p_cand, timeout=5)
            paths = ["/regular.txt", "/sub/", "/sub", "/empty/"]
            for i in range(1000):
                p = paths[i % len(paths)]
                conn.request("GET", p, headers={"Host": "app.local"})
                resp = conn.getresponse()
                resp.read()
                assert resp.status in (200, 301, 404), (p, resp.status)
            conn.close()
            rss_after = rss_kib(proc_cand.pid)
            rss_delta = rss_after - rss_before
            print(f"RSS delta after 1000 mixed requests: {rss_delta} KiB (limit <= 4096 KiB)")
            assert rss_delta <= 4096, f"RSS delta {rss_delta} KiB > 4096 KiB"

            # 4. Idle CPU over 2.0s < 0.25s
            cpu_before = cpu_seconds(proc_cand.pid)
            time.sleep(2.0)
            cpu_after = cpu_seconds(proc_cand.pid)
            cpu_delta = cpu_after - cpu_before
            print(f"Idle CPU over 2.0s: {cpu_delta:.3f}s (limit < 0.25s)")
            assert cpu_delta < 0.25, f"Idle CPU {cpu_delta:.3f}s >= 0.25s"

            # 5. SIGTERM drain < 200ms
            t0 = time.perf_counter()
            proc_cand.send_signal(signal.SIGTERM)
            rc = proc_cand.wait(timeout=5)
            drain_ms = (time.perf_counter() - t0) * 1000.0
            print(f"SIGTERM drain: {drain_ms:.1f}ms rc={rc} (limit < 200ms)")
            assert rc == 0, f"expected rc=0, got {rc}"
            assert drain_ms < 200.0, f"SIGTERM drain {drain_ms:.1f}ms >= 200ms"
        except Exception:
            if proc_cand.poll() is None:
                proc_cand.terminate()
                proc_cand.wait(timeout=5)
            raise

    print("cost.py PASSED")


if __name__ == "__main__":
    main()
