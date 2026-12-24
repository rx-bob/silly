#!/usr/bin/env python3
"""Cost gate for Rank 52 Compression: static scan, p50 latency, RSS, idle CPU, SIGTERM drain."""

from __future__ import annotations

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
    env.setdefault("GOOSE_HOME", "/tmp/silly-rank52-impl-goose")
    subprocess.run(
        ["goose", "build", "-O2", str(ROOT / "cmd/silly-server/main.goose"), "--offline", "-o", str(binary)],
        cwd=ROOT,
        env=env,
        check=True,
    )
    return binary


def check_static_allocs() -> None:
    for rel in (
        "src/policy/compression/compression_types.goose",
        "src/policy/compression/compression_negotiate.goose",
        "src/policy/compression/compression_hints.goose",
    ):
        src = (ROOT / rel).read_text()
        assert "[>..]" not in src, f"{rel} must not contain [>..] allocations"
        assert not re.search(r"\bstr\s*\(", src), f"{rel} must not contain str() calls"
        print(f"static scan of {rel}: 0 [>..] allocations, 0 str() calls")


def measure_keepalive_p50_round(port: int, path: str, headers: dict[str, str], warmup: int = 50, count: int = 400) -> float:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.connect()
    conn.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    samples = []
    for i in range(warmup + count):
        t0 = time.perf_counter()
        conn.request("GET", path, headers=headers)
        resp = conn.getresponse()
        resp.read()
        assert resp.status == 200
        dt = time.perf_counter() - t0
        if i >= warmup:
            samples.append(dt)
    conn.close()
    return statistics.median(samples)


def measure_keepalive_p50(port: int, path: str, headers: dict[str, str]) -> float:
    rounds = [measure_keepalive_p50_round(port, path, headers) for _ in range(3)]
    return statistics.median(rounds)


def main() -> None:
    check_static_allocs()

    with tempfile.TemporaryDirectory() as td:
        work = Path(td)
        docroot = work / "www"
        docroot.mkdir(parents=True)
        (docroot / "hello.txt").write_bytes(b"Hello compression world! " * 80)
        (docroot / "tiny.txt").write_bytes(b"tiny")
        (docroot / "pic.png").write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 512)

        binary = build_server(work)

        port = free_port()
        cfg = work / "cost.yaml"
        cfg.write_text(f"""listen:
  host: 127.0.0.1
  port: {port}
hosts:
  "off.local":
    compress: OFF
    paths:
      "/":
        file.dir: {docroot}
  "on.local":
    compress: ON
    compress-minimum-size: 256
    paths:
      "/":
        file.dir: {docroot}
      "/hint-off":
        header.set: "X-Compress-Hint: off"
        file.dir: {docroot}
""")

        proc = subprocess.Popen([str(binary), "-c", str(cfg)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            wait_port(port)

            p50_off = measure_keepalive_p50(port, "/hello.txt", {"Host": "off.local"})
            p50_on_no_ae = measure_keepalive_p50(port, "/hello.txt", {"Host": "on.local"})
            p50_on_png = measure_keepalive_p50(port, "/pic.png", {"Host": "on.local", "Accept-Encoding": "gzip"})
            p50_on_tiny = measure_keepalive_p50(port, "/tiny.txt", {"Host": "on.local", "Accept-Encoding": "gzip"})
            p50_on_hint_off = measure_keepalive_p50(
                port, "/hint-off/hello.txt", {"Host": "on.local", "Accept-Encoding": "gzip"}
            )

            for label, val in [
                ("no-AE", p50_on_no_ae),
                ("png+AE", p50_on_png),
                ("tiny+AE", p50_on_tiny),
                ("hint-off+AE", p50_on_hint_off),
            ]:
                ratio = val / p50_off
                print(f"keep-alive p50 ({label}): off={p50_off*1e3:.3f}ms on={val*1e3:.3f}ms ratio={ratio:.3f}x")
                assert ratio <= 1.05, f"p50 ratio {ratio:.3f}x exceeds 1.05x for {label}"

            # 1000-request mixed compressed (gzip/br/zstd) + uncompressed workload
            rss_before = rss_kib(proc.pid)
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            encodings = ["gzip", "br", "zstd", ""]
            for i in range(1000):
                enc = encodings[i % len(encodings)]
                hdrs = {"Host": "on.local"}
                if enc:
                    hdrs["Accept-Encoding"] = enc
                conn.request("GET", "/hello.txt", headers=hdrs)
                resp = conn.getresponse()
                resp.read()
                assert resp.status == 200
            conn.close()
            rss_after = rss_kib(proc.pid)
            rss_delta = rss_after - rss_before
            print(f"RSS delta over 1000 mixed requests: {rss_delta} KiB (before={rss_before}, after={rss_after})")
            assert rss_delta <= 4096, f"RSS delta {rss_delta} KiB exceeds 4096 KiB"

            # 2.0s idle CPU
            cpu_before = cpu_seconds(proc.pid)
            time.sleep(2.0)
            cpu_after = cpu_seconds(proc.pid)
            cpu_delta = cpu_after - cpu_before
            print(f"2.0s idle CPU: {cpu_delta:.3f}s")
            assert cpu_delta < 0.25, f"idle CPU {cpu_delta:.3f}s exceeds 0.25s"

            # SIGTERM drain
            t0 = time.perf_counter()
            proc.send_signal(signal.SIGTERM)
            rc = proc.wait(timeout=5)
            drain_ms = (time.perf_counter() - t0) * 1000.0
            print(f"SIGTERM drain: {drain_ms:.1f}ms, exit={rc}")
            assert rc == 0, f"expected exit code 0, got {rc}"
            assert drain_ms < 200.0, f"SIGTERM drain {drain_ms:.1f}ms exceeds 200ms"
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()

    print("cost.py passed")


if __name__ == "__main__":
    main()
