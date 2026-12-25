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
        "src/routing/error_doc/error_doc_types.goose",
        "src/routing/error_doc/error_doc_lookup.goose",
        "src/routing/error_doc/error_doc_merge.goose",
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


def bench_200_p50(server_bin, docroot, td, with_error_doc):
    port = free_port()
    cfg_path = os.path.join(td, f"bench_{'on' if with_error_doc else 'off'}.yaml")
    ed_block = "error-doc:\n  status: 404\n  url: /404.html\n" if with_error_doc else ""
    with open(cfg_path, "w") as f:
        f.write(f"""listen:
  host: 127.0.0.1
  port: {port}
{ed_block}hosts:
  "127.0.0.1:{port}":
    paths:
      /status:
        status: ON
      /:
        file.dir: {docroot}
""")
    proc = subprocess.Popen([server_bin, "-c", cfg_path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        wait_port(port)
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        for _ in range(100):
            conn.request("GET", "/status")
            conn.getresponse().read()
        samples = []
        for _ in range(500):
            t0 = time.perf_counter()
            conn.request("GET", "/status")
            r = conn.getresponse()
            r.read()
            assert r.status == 200
            samples.append(time.perf_counter() - t0)
        rss_before = proc_rss_kib(proc.pid)
        if with_error_doc:
            for i in range(500):
                conn.request("GET", "/missing" if (i % 2 == 0) else "/index.html")
                conn.getresponse().read()
        rss_after = proc_rss_kib(proc.pid)
        conn.close()
        idle_cpu_before = proc_cpu_sec(proc.pid)
        if with_error_doc:
            time.sleep(2.0)
        idle_cpu_after = proc_cpu_sec(proc.pid)
        t_sig = time.perf_counter()
        proc.send_signal(signal.SIGTERM)
        rc = proc.wait(timeout=5)
        drain_ms = (time.perf_counter() - t_sig) * 1000.0
        return statistics.median(samples), rss_after - rss_before, idle_cpu_after - idle_cpu_before, drain_ms, rc
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()


def main():
    check_hot_path_zero_alloc()
    with tempfile.TemporaryDirectory() as td:
        server_bin = os.path.join(td, "silly-server-o2")
        env = os.environ.copy()
        env["CPATH"] = "/opt/homebrew/opt/openssl@3/include:/opt/homebrew/include"
        env["LIBRARY_PATH"] = "/opt/homebrew/opt/openssl@3/lib:/opt/homebrew/lib"
        subprocess.run(
            ["goose", "build", "-O2", "cmd/silly-server/main.goose", "--offline", "-o", server_bin],
            cwd=ROOT, env=env, check=True,
        )
        docroot = os.path.join(td, "www")
        os.makedirs(docroot, exist_ok=True)
        with open(os.path.join(docroot, "index.html"), "w") as f:
            f.write("OK")
        with open(os.path.join(docroot, "404.html"), "w") as f:
            f.write("CUSTOM-404")

        p50_offs = []
        p50_ons = []
        rss_delta = 0
        idle_cpu = 0.0
        drain_ms = 0.0
        rc_off = 0
        rc_on = 0
        for round_idx in range(3):
            p_off, _, _, _, rc_off = bench_200_p50(server_bin, docroot, td, False)
            p_on, rd, ic, dm, rc_on = bench_200_p50(server_bin, docroot, td, True)
            p50_offs.append(p_off)
            p50_ons.append(p_on)
            if round_idx == 0:
                rss_delta, idle_cpu, drain_ms = rd, ic, dm
        p50_off = min(p50_offs)
        p50_on = min(p50_ons)
        ratio = p50_on / p50_off if p50_off > 0 else 1.0
        print(
            f"p50_off={p50_off*1e6:.1f}us p50_on={p50_on*1e6:.1f}us ratio={ratio:.3f}x "
            f"rss_delta={rss_delta}KiB idle_cpu={idle_cpu:.3f}s drain={drain_ms:.1f}ms rc={rc_on}"
        )
        assert rc_off == 0 and rc_on == 0, f"unexpected SIGTERM rc: off={rc_off} on={rc_on}"
        assert ratio <= 1.05, f"p50 ratio {ratio:.3f}x exceeds 1.05x"
        assert rss_delta <= 4096, f"RSS delta {rss_delta} KiB exceeds 4096 KiB"
        assert idle_cpu < 0.25, f"idle CPU {idle_cpu:.3f}s exceeds 0.25s"
        assert drain_ms < 200.0, f"SIGTERM drain {drain_ms:.1f}ms exceeds 200ms"
    print("error-doc cost gate passed")


if __name__ == "__main__":
    main()
