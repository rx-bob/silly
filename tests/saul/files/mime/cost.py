#!/usr/bin/env python3
"""Cost gate for Configurable MIME Database: static lookup scan, p50 latency, RSS, idle CPU, SIGTERM drain."""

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
    env.setdefault("GOOSE_HOME", "/tmp/silly-rank49-impl-goose")
    subprocess.run(
        ["goose", "build", "-O2", str(ROOT / "cmd/silly-server/main.goose"), "-o", str(binary)],
        cwd=ROOT,
        env=env,
        check=True,
    )
    return binary


def check_static_lookup_allocs() -> None:
    src = (ROOT / "src/files/mime/mime_lookup.goose").read_text()
    assert "[>..]" not in src, "src/files/mime/mime_lookup.goose must not contain [>..] allocations"
    assert not re.search(r"\bstr\s*\(", src), "src/files/mime/mime_lookup.goose must not contain str() calls"
    print("static scan of src/files/mime/mime_lookup.goose: 0 [>..] allocations, 0 str() calls")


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
    check_static_lookup_allocs()

    with tempfile.TemporaryDirectory() as td:
        work = Path(td)
        docroot = work / "www"
        docroot.mkdir()
        (docroot / "sub").mkdir()
        for rel in ["index.html", "style.css", "app.js", "data.json", "sub/app.wasm", "sub/note.txt"]:
            (docroot / rel).write_text("ok\n")

        binary = build_server(work)

        # 1. Baseline (unmodified defaults)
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
        proc_base = subprocess.Popen(
            [str(binary), "-c", str(cfg_base)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            wait_port(p_base)
            p50_base = measure_keepalive_p50(p_base, "/index.html")
        finally:
            proc_base.send_signal(signal.SIGTERM)
            proc_base.wait(timeout=5)

        # 2. Full inherited Global/Host/Path customized MIME config
        p_mime = free_port()
        cfg_mime = work / "mime.yaml"
        cfg_mime.write_text(
            f"""listen:
  host: 127.0.0.1
  port: {p_mime}
file.mime.addtypes:
  "application/x-silly": ".silly"
hosts:
  "app.local":
    file.mime.addtypes:
      "application/wasm": ".wasm"
    file.mime.removetypes:
      - ".png"
    file.mime.setdefaulttype: "application/x-host"
    paths:
      "/":
        file.dir: {docroot}
      "/sub":
        file.mime.addtypes:
          "text/plain; charset=utf-8": ".txt"
        file.dir: {docroot / "sub"}
"""
        )
        proc_mime = subprocess.Popen(
            [str(binary), "-c", str(cfg_mime)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            wait_port(p_mime)
            p50_mime = measure_keepalive_p50(p_mime, "/sub/app.wasm")
            ratio = p50_mime / max(p50_base, 1e-9)
            print(f"p50 baseline={p50_base*1e6:.1f}us mime={p50_mime*1e6:.1f}us ratio={ratio:.3f}x")
            assert ratio <= 1.05, f"p50 ratio {ratio:.3f}x exceeded 1.05x bound"

            # Warm up before RSS sampling
            rss_before = rss_kib(proc_mime.pid)
            paths = ["/index.html", "/style.css", "/app.js", "/data.json", "/sub/app.wasm", "/sub/note.txt"]
            conn = http.client.HTTPConnection("127.0.0.1", p_mime, timeout=5)
            for i in range(1000):
                conn.request("GET", paths[i % len(paths)], headers={"Host": "app.local"})
                resp = conn.getresponse()
                resp.read()
                assert resp.status == 200
            conn.close()
            rss_after = rss_kib(proc_mime.pid)
            rss_delta = rss_after - rss_before
            print(f"RSS delta after 1000 mixed-extension requests: {rss_delta} KiB")
            assert rss_delta <= 4096, f"RSS delta {rss_delta} KiB > 4096 KiB"

            # Idle CPU over 2s
            cpu_before = cpu_seconds(proc_mime.pid)
            time.sleep(2.0)
            cpu_after = cpu_seconds(proc_mime.pid)
            cpu_delta = cpu_after - cpu_before
            print(f"Idle CPU over 2.0s: {cpu_delta:.3f}s")
            assert cpu_delta < 0.25, f"Idle CPU {cpu_delta:.3f}s >= 0.25s"

            # Clean SIGTERM drain < 200ms with exit code 0
            t0 = time.perf_counter()
            proc_mime.send_signal(signal.SIGTERM)
            rc = proc_mime.wait(timeout=5)
            drain_ms = (time.perf_counter() - t0) * 1000.0
            print(f"SIGTERM drain: {drain_ms:.1f}ms, exit={rc}")
            assert rc == 0, f"expected exit code 0, got {rc}"
            assert drain_ms < 200.0, f"SIGTERM drain {drain_ms:.1f}ms >= 200ms"
        finally:
            if proc_mime.poll() is None:
                proc_mime.kill()
                proc_mime.wait(timeout=5)

    print("Configurable MIME database cost gate PASSED.")


if __name__ == "__main__":
    main()
