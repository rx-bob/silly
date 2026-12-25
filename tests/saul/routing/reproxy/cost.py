#!/usr/bin/env python3
import http.client
import os
import re
import signal
import socket
import statistics
import subprocess
import tempfile
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../../.."))


def check_hot_path_zero_alloc():
    hot_files = [
        "src/routing/reproxy/reproxy_types.goose",
        "src/routing/reproxy/reproxy_lookup.goose",
        "src/routing/reproxy/reproxy_headers.goose",
    ]
    for rel in hot_files:
        with open(os.path.join(ROOT, rel)) as f:
            text = f.read()
        if "[>..]" in text:
            raise AssertionError(f"heap array [>..] forbidden in hot-path {rel}")
        if re.search(r"\bstr\s*\(", text):
            raise AssertionError(f"str() allocation forbidden in hot-path {rel}")


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"server did not listen on {port}")


def proc_rss_kib(pid):
    out = subprocess.check_output(["ps", "-o", "rss=", "-p", str(pid)], text=True).strip()
    return int(out) if out else 0


def proc_cpu_sec(pid):
    out = subprocess.check_output(["ps", "-o", "cputime=", "-p", str(pid)], text=True).strip()
    if not out:
        return 0.0
    parts = out.split(":")
    if len(parts) == 2:
        return int(parts[0]) * 60.0 + float(parts[1])
    if len(parts) == 3:
        return int(parts[0]) * 3600.0 + int(parts[1]) * 60.0 + float(parts[2])
    return 0.0


def bench_200_p50(server_bin, docroot, td, with_reproxy):
    port = free_port()
    cfg_path = os.path.join(td, f"bench_{'on' if with_reproxy else 'off'}.yaml")
    rp_line = "reproxy: ON\n" if with_reproxy else ""
    with open(cfg_path, "w") as f:
        f.write(f"""listen:
  host: 127.0.0.1
  port: {port}
{rp_line}hosts:
  "127.0.0.1:{port}":
    paths:
      /:
        file.dir: {docroot}
""")
    proc = subprocess.Popen([server_bin, "-c", cfg_path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        wait_port(port)
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        for _ in range(50):
            conn.request("GET", "/index.txt")
            r = conn.getresponse()
            r.read()
            assert r.status == 200
        samples = []
        for _ in range(3):
            lat = []
            for _ in range(200):
                t0 = time.perf_counter()
                conn.request("GET", "/index.txt")
                r = conn.getresponse()
                r.read()
                lat.append(time.perf_counter() - t0)
            samples.append(statistics.median(lat))
        rss_before = proc_rss_kib(proc.pid)
        for _ in range(500):
            conn.request("GET", "/index.txt")
            r = conn.getresponse()
            r.read()
        rss_after = proc_rss_kib(proc.pid)
        conn.close()
        cpu_before = proc_cpu_sec(proc.pid)
        time.sleep(2.0)
        cpu_after = proc_cpu_sec(proc.pid)
        t_sig = time.perf_counter()
        proc.send_signal(signal.SIGTERM)
        rc = proc.wait(timeout=5)
        drain_ms = (time.perf_counter() - t_sig) * 1000.0
        return min(samples), rss_after - rss_before, cpu_after - cpu_before, drain_ms, rc
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()


def main():
    check_hot_path_zero_alloc()
    with tempfile.TemporaryDirectory() as td:
        server_bin = os.path.join(td, "silly-server-o2")
        env = os.environ.copy()
        env.setdefault("CPATH", "/opt/homebrew/opt/openssl@3/include:/opt/homebrew/include")
        env.setdefault("LIBRARY_PATH", "/opt/homebrew/opt/openssl@3/lib:/opt/homebrew/lib")
        p = subprocess.run(
            ["goose", "build", "-O2", "cmd/silly-server/main.goose", "--offline", "-o", server_bin],
            cwd=ROOT, env=env, capture_output=True, text=True,
        )
        if p.returncode != 0:
            raise RuntimeError(f"build -O2 failed:\n{p.stderr}")
        docroot = os.path.join(td, "docroot")
        os.makedirs(docroot)
        with open(os.path.join(docroot, "index.txt"), "w") as f:
            f.write("ok")
        p50_off, _, _, _, rc_off = bench_200_p50(server_bin, docroot, td, False)
        p50_on, rss_delta, idle_cpu, drain_ms, rc_on = bench_200_p50(server_bin, docroot, td, True)
        ratio = p50_on / p50_off if p50_off > 0 else 1.0
        print(f"reproxy cost: p50_off={p50_off*1e6:.1f}us p50_on={p50_on*1e6:.1f}us ratio={ratio:.3f}x "
              f"rss_delta={rss_delta}KiB idle_cpu={idle_cpu:.3f}s drain={drain_ms:.1f}ms rc={rc_on}")
        assert rc_off == 0 and rc_on == 0
        assert ratio <= 1.05, f"p50 ratio {ratio:.3f}x > 1.05x"
        assert rss_delta <= 4096, f"RSS delta {rss_delta} KiB > 4096 KiB"
        assert idle_cpu < 0.25, f"idle CPU {idle_cpu:.3f}s >= 0.25s"
        assert drain_ms < 200.0, f"SIGTERM drain {drain_ms:.1f}ms >= 200ms"


if __name__ == "__main__":
    main()
