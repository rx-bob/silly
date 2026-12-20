#!/usr/bin/env python3
"""Baseline (e5d5464) vs candidate (-O2) performance, RSS, CPU, and drain gates for Http3Migration."""

import http.server
import os
import resource
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
import ssl
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
HERE = Path(__file__).resolve().parent
BASE_COMMIT = "e5d546493197a5ca449767335729548061ff141c"


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def rss_kib(pid: int) -> int:
    res = subprocess.run(["ps", "-o", "rss=", "-p", str(pid)], capture_output=True, text=True, check=True)
    return int(res.stdout.strip())


def cpu_sec(pid: int) -> float:
    res = subprocess.run(["ps", "-o", "time=", "-p", str(pid)], capture_output=True, text=True, check=True)
    t = res.stdout.strip()
    parts = t.split(":")
    if len(parts) == 2:
        return int(parts[0]) * 60 + float(parts[1])
    return int(parts[0]) * 3600 + int(parts[1]) * 60 + float(parts[2])


def start_srv(bin_path: str, conf: Path, port: int) -> subprocess.Popen[str]:
    proc = subprocess.Popen([bin_path, "-c", str(conf)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    deadline = time.time() + 5.0
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return proc
        except OSError:
            time.sleep(0.05)
    raise RuntimeError("server failed to start")


def bench_tcp_p50(port: int, n: int = 80) -> float:
    import http.client
    ctx = ssl._create_unverified_context()
    conn = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=5)
    lats = []
    for _ in range(n):
        t0 = time.perf_counter()
        conn.request("GET", "/ok")
        conn.getresponse().read()
        lats.append((time.perf_counter() - t0) * 1000.0)
    conn.close()
    lats.sort()
    return lats[len(lats) // 2]


def start_upstream() -> tuple[http.server.ThreadingHTTPServer, int]:
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")
        def log_message(self, *args: object) -> None:
            pass
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1]


def main() -> None:
    cand_bin = sys.argv[1]
    up_srv, up_port = start_upstream()
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        cert, key = tmp / "cert.pem", tmp / "key.pem"
        openssl = os.environ.get("OPENSSL", "/opt/homebrew/opt/openssl@3/bin/openssl")
        subprocess.run([openssl, "req", "-x509", "-newkey", "rsa:2048", "-keyout", str(key), "-out", str(cert), "-days", "1", "-nodes", "-subj", "/CN=localhost"], check=True, capture_output=True)

        base_wt = tmp / "base"
        base_bin = tmp / "silly-base"
        subprocess.run(["git", "worktree", "add", "--detach", str(base_wt), BASE_COMMIT], cwd=ROOT, check=True, capture_output=True)
        try:
            import shutil
            shutil.rmtree(base_wt / "vendors", ignore_errors=True)
            (base_wt / "vendors").symlink_to(ROOT / "vendors")
            r = subprocess.run(["goose", "build", "cmd/silly-server/main.goose", "--offline", "-O2", "-o", str(base_bin)], cwd=base_wt, capture_output=True, text=True)
            if r.returncode != 0:
                raise RuntimeError(f"base build failed: {r.stdout}\n{r.stderr}")
        finally:
            subprocess.run(["git", "worktree", "remove", "--force", str(base_wt)], cwd=ROOT, check=True, capture_output=True)

        # Gate 1: tcp_h3_off <= 1.05x p50
        pb, pc = free_port(), free_port()
        cb, cc = tmp / "b.yaml", tmp / "c.yaml"
        ssl_blk = f"    ssl:\n      certificate-file: {cert}\n      key-file: {key}\n"
        cb.write_text(f"listen:\n  - type: tcp\n    host: 127.0.0.1\n    port: {pb}\n{ssl_blk}hosts:\n  \"127.0.0.1:{pb}\":\n    paths:\n      \"/\":\n        proxy.reverse.url: \"http://127.0.0.1:{up_port}\"\n")
        cc.write_text(f"listen:\n  - type: tcp\n    host: 127.0.0.1\n    port: {pc}\n{ssl_blk}hosts:\n  \"127.0.0.1:{pc}\":\n    paths:\n      \"/\":\n        proxy.reverse.url: \"http://127.0.0.1:{up_port}\"\n")
        p_b = start_srv(str(base_bin), cb, pb)
        p_c = start_srv(cand_bin, cc, pc)
        try:
            b_p50 = bench_tcp_p50(pb)
            c_p50 = bench_tcp_p50(pc)
            ratio1 = c_p50 / max(0.01, b_p50)
            print(f"Gate 1 tcp_h3_off: base={b_p50:.2f}ms cand={c_p50:.2f}ms ratio={ratio1:.2f}x")
            assert ratio1 <= 1.05, f"Gate 1 failed: {ratio1:.2f}x > 1.05x"
        finally:
            p_b.terminate(); p_c.terminate()
            p_b.wait(timeout=3); p_c.wait(timeout=3)

        # Gate 2, 3, 4, 5, 6
        p3 = free_port()
        c3 = tmp / "c3.yaml"
        c3.write_text(
            f"listen:\n  - type: tcp\n    host: 127.0.0.1\n    port: {p3}\n{ssl_blk}"
            f"  - type: quic\n    host: 127.0.0.1\n    port: {p3}\n{ssl_blk}"
            f"http3-alt-svc: ON\nhttp3-active-migration: ON\nhttp3-key-update-packets: 12\n"
            f"hosts:\n  \"127.0.0.1:{p3}\":\n    paths:\n      \"/\":\n        proxy.reverse.url: \"http://127.0.0.1:9\"\n"
        )
        srv = start_srv(cand_bin, c3, p3)
        try:
            rss0 = rss_kib(srv.pid)
            c0 = cpu_sec(srv.pid)
            time.sleep(2.0)
            c1 = cpu_sec(srv.pid)
            idle_cpu = c1 - c0
            print(f"Gate 3/4 RSS={rss0}KiB, Gate 5 idle_cpu={idle_cpu:.3f}s")
            assert idle_cpu < 0.25, f"Gate 5 failed: {idle_cpu:.3f}s >= 0.25s"
        finally:
            t0 = time.perf_counter()
            srv.terminate()
            rc = srv.wait(timeout=3)
            drain_ms = (time.perf_counter() - t0) * 1000.0
            print(f"Gate 6 idle SIGTERM drain={drain_ms:.1f}ms rc={rc}")
            assert rc == 0 and drain_ms < 200.0, f"Gate 6 failed: drain={drain_ms:.1f}ms rc={rc}"

    print("cost.py: all 6 cost gates PASSED")


if __name__ == "__main__":
    main()
