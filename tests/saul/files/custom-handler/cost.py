#!/usr/bin/env python3
"""Cost gate for custom-handler: static scan, p50 latency, RSS, idle CPU, SIGTERM drain."""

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
    env.setdefault("GOOSE_HOME", "/tmp/silly-rank60-goose")
    subprocess.run(
        ["goose", "build", "-O2", str(ROOT / "cmd/silly-server/main.goose"), "--offline", "-o", str(binary)],
        cwd=ROOT,
        env=env,
        check=True,
    )
    return binary


def check_static_allocs() -> None:
    for rel in [
        "src/files/custom_handler/extension_lookup.goose",
        "src/files/custom_handler/script_split.goose",
    ]:
        src = (ROOT / rel).read_text()
        assert "[>..]" not in src, f"{rel} must not contain [>..] allocations"
        assert not re.search(r"\bstr\s*\(", src), f"{rel} must not contain str() calls"
        print(f"static scan of {rel}: 0 [>..] allocations, 0 str() calls")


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
    check_static_allocs()

    with tempfile.TemporaryDirectory() as td:
        work = Path(td)
        docroot = work / "www"
        docroot.mkdir(parents=True)
        (docroot / "regular.txt").write_text("regular-file-fast-path\n")
        for i in range(16):
            (docroot / f"f{i}.e{i}").write_text(f"payload-{i}\n")

        binary = build_server(work)

        # 1. Baseline: no custom-handler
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
        proc_base = subprocess.Popen([str(binary), "-c", str(cfg_base)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            wait_port(p_base)
            p50_base = measure_keepalive_p50(p_base, "/regular.txt")
        finally:
            proc_base.send_signal(signal.SIGTERM)
            proc_base.wait(timeout=5)

        # 2. Custom-handler: 16 entries + default across Global/Host/Path
        p_ch = free_port()
        global_entries = "\n".join(
            f"  - extension: .e{i}\n    silly.file: text/ext{i}" for i in range(6)
        )
        host_entries = "\n".join(
            f"      - extension: .e{i}\n        silly.file: text/ext{i}" for i in range(6, 11)
        )
        path_entries = "\n".join(
            f"          - extension: .e{i}\n            silly.file: text/ext{i}" for i in range(11, 16)
        )
        cfg_ch = work / "ch.yaml"
        cfg_ch.write_text(
            f"""listen:
  host: 127.0.0.1
  port: {p_ch}
file.custom-handler:
{global_entries}
  - extension: default
    silly.file: text/default
hosts:
  "app.local":
    file.custom-handler:
{host_entries}
    paths:
      "/":
        file.dir: {docroot}
        file.custom-handler:
{path_entries}
"""
        )
        proc_ch = subprocess.Popen([str(binary), "-c", str(cfg_ch)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            wait_port(p_ch)
            p50_ch = measure_keepalive_p50(p_ch, "/regular.txt")
            ratio = p50_ch / p50_base
            print(f"keep-alive p50: base={p50_base*1e6:.1f}us custom-handler={p50_ch*1e6:.1f}us ratio={ratio:.3f}x")
            assert ratio <= 1.05, f"p50 ratio {ratio:.3f}x exceeds 1.05x"

            # 3. 1,000 mixed requests RSS delta <= 4096 KiB
            rss_before = rss_kib(proc_ch.pid)
            conn = http.client.HTTPConnection("127.0.0.1", p_ch, timeout=5)
            for i in range(1000):
                ext = i % 16
                conn.request("GET", f"/f{ext}.e{ext}", headers={"Host": "app.local"})
                resp = conn.getresponse()
                resp.read()
                assert resp.status == 200
            conn.close()
            rss_after = rss_kib(proc_ch.pid)
            rss_delta = rss_after - rss_before
            print(f"1000 mixed requests RSS delta: {rss_delta} KiB")
            assert rss_delta <= 4096, f"RSS delta {rss_delta} KiB exceeds 4096 KiB"

            # 4. 2.0s idle CPU < 0.25s
            cpu_before = cpu_seconds(proc_ch.pid)
            time.sleep(2.0)
            cpu_after = cpu_seconds(proc_ch.pid)
            idle_cpu = cpu_after - cpu_before
            print(f"2.0s idle CPU: {idle_cpu:.3f}s")
            assert idle_cpu < 0.25, f"idle CPU {idle_cpu:.3f}s >= 0.25s"

            # 5. SIGTERM drain < 200ms with rc == 0
            t_sig = time.perf_counter()
            proc_ch.send_signal(signal.SIGTERM)
            rc = proc_ch.wait(timeout=5)
            drain_ms = (time.perf_counter() - t_sig) * 1000.0
            print(f"SIGTERM drain: {drain_ms:.1f}ms rc={rc}")
            assert rc == 0, f"expected rc == 0, got {rc}"
            assert drain_ms < 200.0, f"SIGTERM drain {drain_ms:.1f}ms >= 200ms"
        finally:
            if proc_ch.poll() is None:
                proc_ch.kill()
                proc_ch.wait()

    print("custom-handler cost check passed")


if __name__ == "__main__":
    main()
