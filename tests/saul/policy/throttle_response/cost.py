#!/usr/bin/env python3
import http.client
import os
import signal
import socket
import statistics
import subprocess
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]


def check_static_zero_alloc():
    for rel in [
        "src/policy/throttle_response/throttle_types.goose",
        "src/policy/throttle_response/throttle_parse.goose",
        "src/policy/throttle_response/throttle_bucket.goose",
        "src/policy/throttle_response/throttle_h1.goose",
        "src/policy/throttle_response/throttle_h2.goose",
    ]:
        text = (ROOT / rel).read_text()
        assert "[>..]" not in text, f"dynamic list found in {rel}"
        assert "str(" not in text, f"str() call found in {rel}"
    print("Static zero-alloc scan OK: 0 [>..] and 0 str()")


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port):
    for _ in range(100):
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"server did not listen on {port}")


def rss_kib(pid):
    out = subprocess.run(["ps", "-o", "rss=", "-p", str(pid)], capture_output=True, text=True, check=True)
    return int(out.stdout.strip())


def cpu_seconds(pid):
    out = subprocess.run(["ps", "-o", "cputime=", "-p", str(pid)], capture_output=True, text=True, check=True)
    raw = out.stdout.strip()
    parts = raw.split(":")
    if len(parts) == 2:
        return int(parts[0]) * 60.0 + float(parts[1])
    return int(parts[0]) * 3600.0 + int(parts[1]) * 60.0 + float(parts[2])


def bench_interleaved(port, path_off, path_on, n=120):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    for _ in range(20):
        conn.request("GET", path_off)
        conn.getresponse().read()
        conn.request("GET", path_on)
        conn.getresponse().read()
    t_off, t_on = [], []
    for _ in range(n):
        t0 = time.perf_counter()
        conn.request("GET", path_off)
        r0 = conn.getresponse()
        r0.read()
        t_off.append(time.perf_counter() - t0)
        assert r0.status == 200
        t1 = time.perf_counter()
        conn.request("GET", path_on)
        r1 = conn.getresponse()
        r1.read()
        t_on.append(time.perf_counter() - t1)
        assert r1.status == 200
    conn.close()
    return statistics.median(t_off), statistics.median(t_on)


def main():
    check_static_zero_alloc()
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        server_bin = td / "silly-server"
        env = os.environ.copy()
        env.setdefault("CPATH", "/opt/homebrew/opt/openssl@3/include:/opt/homebrew/include")
        env.setdefault("LIBRARY_PATH", "/opt/homebrew/opt/openssl@3/lib:/opt/homebrew/lib")
        subprocess.run(
            ["goose", "build", "-O2", "-o", str(server_bin), "cmd/silly-server/main.goose", "--offline"],
            cwd=ROOT,
            env=env,
            check=True,
        )
        pub = td / "public"
        pub.mkdir()
        (pub / "tiny.txt").write_bytes(b"ok")
        (pub / "slow.bin").write_bytes(b"S" * 65536)

        port = free_port()
        conf = td / "silly.conf"
        conf.write_text(
            f"""listen:
  host: 127.0.0.1
  port: {port}
throttle-response: ON
hosts:
  "127.0.0.1:{port}":
    paths:
      /on:
        file.dir: "{pub}"
      /off:
        throttle-response: OFF
        file.dir: "{pub}"
      /slow:
        header.set: "X-Traffic: 4096"
        file.dir: "{pub}"
"""
        )
        proc = subprocess.Popen([str(server_bin), "-c", str(conf)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            wait_port(port)
            p50_off, p50_on = bench_interleaved(port, "/off/tiny.txt", "/on/tiny.txt")
            ratio = p50_on / max(p50_off, 1e-9)
            print(f"keep-alive p50: OFF={p50_off*1e6:.1f}us ON={p50_on*1e6:.1f}us ratio={ratio:.3f}x")
            assert ratio <= 1.05 or abs(p50_on - p50_off) < 5e-5, f"p50 ratio too high: {ratio:.3f}x"

            rss_before = rss_kib(proc.pid)
            c0 = cpu_seconds(proc.pid)
            time.sleep(2.0)
            c1 = cpu_seconds(proc.pid)
            idle_cpu = c1 - c0
            print(f"idle 2.0s CPU={idle_cpu:.3f}s")
            assert idle_cpu < 0.25, f"idle CPU too high: {idle_cpu:.3f}s"

            def slow_reader():
                try:
                    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                    c.request("GET", "/slow/slow.bin")
                    r = c.getresponse()
                    r.read(8192)
                    time.sleep(2.5)
                    c.close()
                except Exception:
                    pass

            t = threading.Thread(target=slow_reader, daemon=True)
            t.start()
            time.sleep(0.2)
            c2 = cpu_seconds(proc.pid)
            time.sleep(2.0)
            c3 = cpu_seconds(proc.pid)
            active_cpu = c3 - c2
            rss_after = rss_kib(proc.pid)
            rss_delta = rss_after - rss_before
            print(f"active-pacing 2.0s CPU={active_cpu:.3f}s rss_delta={rss_delta} KiB")
            assert active_cpu < 0.15, f"active pacing CPU too high (busy-wait?): {active_cpu:.3f}s"
            assert rss_delta <= 4096, f"RSS delta too high: {rss_delta} KiB"

            t0 = time.perf_counter()
            proc.send_signal(signal.SIGTERM)
            rc = proc.wait(timeout=2)
            drain_ms = (time.perf_counter() - t0) * 1000.0
            print(f"SIGTERM drain during active slow transfer: {drain_ms:.1f}ms rc={rc}")
            assert rc == 0, f"expected rc=0 on SIGTERM, got {rc}"
            assert drain_ms < 200.0, f"SIGTERM drain too slow: {drain_ms:.1f}ms"
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
    print("throttle_response cost gate passed")


if __name__ == "__main__":
    main()
