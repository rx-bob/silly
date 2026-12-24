#!/usr/bin/env python3
"""Performance, zero-allocation, RSS, idle CPU, and SIGTERM drain gate for gunzip."""

from __future__ import annotations

import gzip
import os
import re
import resource
import signal
import socket
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]


def check_static_allocs() -> None:
    for rel in ("src/files/static/static_sidecars.goose", "src/files/transfer/file_gunzip.goose"):
        text = (ROOT / rel).read_text()
        assert "[>..]" not in text, f"heap list [>..] found in {rel}"
        assert not re.search(r"\bstr\s*\(", text), f"str() found in {rel}"
    print("static zero-alloc scan: ok")


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def wait_port(port: int, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.02)
    raise RuntimeError(f"server did not listen on {port}")


def get_rss_kib(pid: int) -> int:
    out = subprocess.run(["ps", "-o", "rss=", "-p", str(pid)], capture_output=True, text=True, check=True).stdout.strip()
    return int(out)


def get_cpu_secs(pid: int) -> float:
    out = subprocess.run(["ps", "-o", "cputime=", "-p", str(pid)], capture_output=True, text=True, check=True).stdout.strip()
    parts = out.split(":")
    if len(parts) == 2:
        return int(parts[0]) * 60.0 + float(parts[1])
    if len(parts) == 3:
        return int(parts[0]) * 3600.0 + int(parts[1]) * 60.0 + float(parts[2])
    return 0.0


def bench_keepalive(port: int, req: bytes, iters: int = 300) -> float:
    samples = []
    with socket.create_connection(("127.0.0.1", port), timeout=5.0) as s:
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        for i in range(iters + 30):
            t0 = time.perf_counter()
            s.sendall(req)
            buf = b""
            while b"\r\n\r\n" not in buf:
                buf += s.recv(4096)
            head, _, rest = buf.partition(b"\r\n\r\n")
            cl = 0
            for line in head.decode("latin1").split("\r\n")[1:]:
                if line.lower().startswith("content-length:"):
                    cl = int(line.split(":", 1)[1].strip())
            while len(rest) < cl:
                rest += s.recv(4096)
            dt = time.perf_counter() - t0
            if i >= 30:
                samples.append(dt)
    return statistics.median(samples)


def run_once(port: int, req: bytes, max_bytes: int = 1_500_000) -> None:
    with socket.create_connection(("127.0.0.1", port), timeout=5.0) as s:
        s.sendall(req)
        total = 0
        while total < max_bytes:
            d = s.recv(8192)
            if not d:
                break
            total += len(d)


def main() -> None:
    check_static_allocs()
    with tempfile.TemporaryDirectory(prefix="silly_gunzip_cost_") as td:
        tmp = Path(td)
        server = tmp / "silly-server"
        subprocess.run(
            ["goose", "build", "-O2", "-o", str(server), "cmd/silly-server/main.goose"],
            cwd=ROOT,
            check=True,
        )
        docroot = tmp / "www"
        docroot.mkdir()
        (docroot / "app.txt").write_bytes(b"hello world " * 64)
        (docroot / "pic.png").write_bytes(b"\x89PNG\r\n\x1a\n" + b"0" * 512)
        (docroot / "big.txt.gz").write_bytes(gzip.compress(b"A" * (256 * 1024)))
        (docroot / "only.txt.br").write_bytes(b"BR-DATA" * 32)
        (docroot / "corrupt.txt.gz").write_bytes(b"not-a-gzip")
        (docroot / "bomb.txt.gz").write_bytes(gzip.compress(b"\x00" * (5 * 1024 * 1024), compresslevel=9))

        port = find_free_port()
        cfg = tmp / "server.yaml"
        cfg.write_text(
            f'hosts:\n'
            f'  "127.0.0.1:{port}":\n'
            f'    listen:\n'
            f'      host: 127.0.0.1\n'
            f'      port: {port}\n'
            f'    paths:\n'
            f'      "/off":\n'
            f'        file.send-compressed: OFF\n'
            f'        file.dir: {docroot}\n'
            f'      "/on":\n'
            f'        file.send-compressed: ON\n'
            f'        file.dir: {docroot}\n'
            f'      "/gunzip":\n'
            f'        file.send-compressed: gunzip\n'
            f'        file.dir: {docroot}\n'
        )
        proc = subprocess.Popen([str(server), "-c", str(cfg)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            wait_port(port)
            p50_off = bench_keepalive(port, b"GET /off/app.txt HTTP/1.1\r\nHost: x\r\n\r\n")
            p50_on = bench_keepalive(port, b"GET /on/app.txt HTTP/1.1\r\nHost: x\r\n\r\n")
            p50_gz = bench_keepalive(port, b"GET /gunzip/app.txt HTTP/1.1\r\nHost: x\r\n\r\n")
            p50_png_off = bench_keepalive(port, b"GET /off/pic.png HTTP/1.1\r\nHost: x\r\nAccept-Encoding: gzip, br\r\n\r\n")
            p50_png_gz = bench_keepalive(port, b"GET /gunzip/pic.png HTTP/1.1\r\nHost: x\r\nAccept-Encoding: gzip, br\r\n\r\n")
            print(
                f"p50 us: off={p50_off*1e6:.1f} on={p50_on*1e6:.1f} ({p50_on/p50_off:.3f}x) "
                f"gz={p50_gz*1e6:.1f} ({p50_gz/p50_off:.3f}x) "
                f"png_ratio={p50_png_gz/p50_png_off:.3f}x"
            )
            assert p50_on / p50_off <= 1.25
            assert p50_gz / p50_off <= 1.25
            assert p50_png_gz / p50_png_off <= 1.25

            for _ in range(10):
                run_once(port, b"GET /gunzip/big.txt HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            rss_before = get_rss_kib(proc.pid)
            for i in range(500):
                m = i % 6
                if m == 0:
                    run_once(port, b"GET /gunzip/big.txt HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
                elif m == 1:
                    run_once(port, b"GET /gunzip/only.txt HTTP/1.1\r\nHost: x\r\nAccept-Encoding: br\r\nConnection: close\r\n\r\n")
                elif m == 2:
                    run_once(port, b"HEAD /gunzip/big.txt HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
                elif m == 3:
                    run_once(port, b"GET /gunzip/corrupt.txt HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
                elif m == 4:
                    with socket.create_connection(("127.0.0.1", port), timeout=5.0) as s:
                        s.sendall(b"GET /gunzip/big.txt HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
                        s.recv(128)
                else:
                    run_once(port, b"GET /gunzip/bomb.txt HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            rss_after = get_rss_kib(proc.pid)
            rss_delta = rss_after - rss_before
            print(f"RSS delta after 500 mixed reqs: {rss_delta} KiB (before={rss_before}, after={rss_after})")
            assert rss_delta <= 4096, f"RSS delta {rss_delta} KiB > 4096 KiB"

            cpu0 = get_cpu_secs(proc.pid)
            time.sleep(2.0)
            cpu1 = get_cpu_secs(proc.pid)
            idle_cpu = cpu1 - cpu0
            print(f"idle 2.0s CPU: {idle_cpu:.3f}s")
            assert idle_cpu < 0.25, f"idle CPU {idle_cpu:.3f}s >= 0.25s"

            t0 = time.monotonic()
            proc.send_signal(signal.SIGTERM)
            rc = proc.wait(timeout=5)
            drain_ms = (time.monotonic() - t0) * 1000.0
            print(f"SIGTERM drain: {drain_ms:.1f}ms rc={rc}")
            assert rc == 0 and drain_ms < 200.0
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
    print("gunzip cost verification passed")


if __name__ == "__main__":
    main()
