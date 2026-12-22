#!/usr/bin/env python3
"""Cost gate for Rank 51 Sidecars: static scan, p50 latency, RSS, idle CPU, SIGTERM drain."""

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
    env.setdefault("GOOSE_HOME", "/tmp/silly-rank51-impl-goose")
    subprocess.run(
        ["goose", "build", "-O2", str(ROOT / "cmd/silly-server/main.goose"), "--offline", "-o", str(binary)],
        cwd=ROOT,
        env=env,
        check=True,
    )
    return binary


def check_static_allocs() -> None:
    for rel in ("src/http/core/accept_encoding.goose", "src/files/static/static_sidecars.goose"):
        src = (ROOT / rel).read_text()
        assert "[>..]" not in src, f"{rel} must not contain [>..] allocations"
        assert not re.search(r"\bstr\s*\(", src), f"{rel} must not contain str() calls"
        print(f"static scan of {rel}: 0 [>..] allocations, 0 str() calls")


def measure_keepalive_p50_round(port: int, path: str, headers: dict[str, str], warmup: int = 50, count: int = 500) -> float:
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
        (docroot / "app.txt").write_bytes(b"regular-file-fast-path\n")
        (docroot / "app.txt.br").write_bytes(b"compressed-br\n")
        (docroot / "pic.png").write_bytes(b"non-compressible-png\n")
        (docroot / "pic.png.br").write_bytes(b"unused-png-br\n")

        binary = build_server(work)

        p_off = free_port()
        cfg_off = work / "off.yaml"
        cfg_off.write_text(
            f"listen:\n  host: 127.0.0.1\n  port: {p_off}\nfile.send-compressed: OFF\nhosts:\n  \"app.local\":\n    paths:\n      \"/\":\n        file.dir: {docroot}\n"
        )
        p_on = free_port()
        cfg_on = work / "on.yaml"
        cfg_on.write_text(
            f"listen:\n  host: 127.0.0.1\n  port: {p_on}\nfile.send-compressed: ON\nhosts:\n  \"app.local\":\n    paths:\n      \"/\":\n        file.dir: {docroot}\n"
        )

        proc_off = subprocess.Popen([str(binary), "-c", str(cfg_off)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        proc_on = subprocess.Popen([str(binary), "-c", str(cfg_on)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            wait_port(p_off)
            wait_port(p_on)

            # (a) ON without Accept-Encoding vs OFF
            p50_off_a = measure_keepalive_p50(p_off, "/app.txt", {"Host": "app.local"})
            p50_on_a = measure_keepalive_p50(p_on, "/app.txt", {"Host": "app.local"})
            ratio_a = p50_on_a / p50_off_a
            print(f"p50 (no AE): off={p50_off_a*1e6:.1f}us on={p50_on_a*1e6:.1f}us ratio={ratio_a:.3f}x")
            assert ratio_a <= 1.05, f"no-AE p50 ratio {ratio_a:.3f}x > 1.05x"

            # (b) ON on non-compressible .png with Accept-Encoding: br, zstd, gzip vs OFF
            ae_hdrs = {"Host": "app.local", "Accept-Encoding": "br, zstd, gzip"}
            p50_off_b = measure_keepalive_p50(p_off, "/pic.png", ae_hdrs)
            p50_on_b = measure_keepalive_p50(p_on, "/pic.png", ae_hdrs)
            ratio_b = p50_on_b / p50_off_b
            print(f"p50 (.png + AE): off={p50_off_b*1e6:.1f}us on={p50_on_b*1e6:.1f}us ratio={ratio_b:.3f}x")
            assert ratio_b <= 1.05, f".png p50 ratio {ratio_b:.3f}x > 1.05x"

            # 1000-request mixed workload RSS delta <= 4096 KiB
            rss_before = rss_kib(proc_on.pid)
            conn = http.client.HTTPConnection("127.0.0.1", p_on, timeout=5)
            for i in range(1000):
                p = "/app.txt" if i % 2 == 0 else "/pic.png"
                conn.request("GET", p, headers=ae_hdrs)
                r = conn.getresponse()
                r.read()
                assert r.status == 200
            conn.close()
            rss_after = rss_kib(proc_on.pid)
            rss_delta = rss_after - rss_before
            print(f"RSS delta (1000 mixed): {rss_delta} KiB")
            assert rss_delta <= 4096, f"RSS delta {rss_delta} KiB > 4096 KiB"

            # 2.0s idle CPU < 0.25s
            cpu_before = cpu_seconds(proc_on.pid)
            time.sleep(2.0)
            cpu_after = cpu_seconds(proc_on.pid)
            cpu_delta = cpu_after - cpu_before
            print(f"idle CPU (2.0s): {cpu_delta:.3f}s")
            assert cpu_delta < 0.25, f"idle CPU {cpu_delta:.3f}s >= 0.25s"

            # SIGTERM drain < 200ms with rc 0
            t0 = time.perf_counter()
            proc_on.send_signal(signal.SIGTERM)
            rc = proc_on.wait(timeout=5)
            drain_ms = (time.perf_counter() - t0) * 1000.0
            print(f"SIGTERM drain: {drain_ms:.1f}ms rc={rc}")
            assert rc == 0 and drain_ms < 200.0, f"drain {drain_ms:.1f}ms rc={rc}"
        finally:
            if proc_off.poll() is None:
                proc_off.send_signal(signal.SIGTERM)
                proc_off.wait(timeout=5)
            if proc_on.poll() is None:
                proc_on.send_signal(signal.SIGTERM)
                proc_on.wait(timeout=5)
    print("sidecars cost gate passed")


if __name__ == "__main__":
    main()
