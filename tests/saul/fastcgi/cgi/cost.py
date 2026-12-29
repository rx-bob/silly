#!/usr/bin/env python3
"""Cost gate for silly-cgi: static scan, p50 latency, RSS, idle CPU, SIGTERM drain."""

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


def child_pids(ppid: int) -> list[int]:
    out = subprocess.run(["pgrep", "-P", str(ppid)], capture_output=True, text=True)
    if out.returncode != 0:
        return []
    return [int(x) for x in out.stdout.split() if x.strip().isdigit()]


def build_binaries(work: Path) -> tuple[Path, Path]:
    env = os.environ.copy()
    env.setdefault("GOOSE_HOME", str(work / "goose"))
    srv = work / "silly-server"
    cgi = work / "silly-cgi"
    subprocess.run(
        ["goose", "build", "-O2", str(ROOT / "cmd/silly-server/main.goose"), "--offline", "-o", str(srv)],
        cwd=ROOT,
        env=env,
        check=True,
    )
    subprocess.run(
        ["goose", "build", "-O2", str(ROOT / "cmd/silly-cgi/main.goose"), "--offline", "-o", str(cgi)],
        cwd=ROOT,
        env=env,
        check=True,
    )
    return srv, cgi


def check_static_allocs() -> None:
    for sub in ("src/fastcgi/wire", "src/fastcgi/client"):
        for p in sorted((ROOT / sub).glob("*.goose")):
            rel = p.relative_to(ROOT)
            src = p.read_text()
            assert "[>..]" not in src, f"{rel} must not contain [>..] allocations"
            assert not re.search(r"\bstr\s*\(", src), f"{rel} must not contain str() calls"
            print(f"static scan of {rel}: 0 [>..] allocations, 0 str() calls")


def write_cgi_script(path: Path) -> None:
    path.write_text("#!/bin/sh\nprintf 'Content-Type: text/plain\\r\\n\\r\\nok\\n'\n")
    path.chmod(0o755)


def measure_static_p50(binary: Path, conf: Path, port: int, n: int = 1000) -> float:
    proc = subprocess.Popen([str(binary), "-c", str(conf)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        wait_port(port)
        rounds = []
        for _ in range(3):
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.connect()
            conn.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            for _ in range(200):
                conn.request("GET", "/regular.txt")
                r = conn.getresponse()
                r.read()
                assert r.status == 200
            times = []
            for _ in range(n):
                t0 = time.perf_counter_ns()
                conn.request("GET", "/regular.txt")
                r = conn.getresponse()
                r.read()
                t1 = time.perf_counter_ns()
                assert r.status == 200
                times.append((t1 - t0) / 1000.0)
            conn.close()
            rounds.append(statistics.median(times))
        return statistics.median(rounds)
    finally:
        proc.terminate()
        proc.wait(timeout=5)


def main() -> None:
    check_static_allocs()
    with tempfile.TemporaryDirectory() as td:
        work = Path(td)
        srv, cgi_bin = build_binaries(work)
        docroot = work / "www"
        docroot.mkdir()
        (docroot / "regular.txt").write_text("hello world\n")
        cgi_dir = docroot / "cgi"
        cgi_dir.mkdir()
        write_cgi_script(cgi_dir / "ok.cgi")

        p1 = free_port()
        conf_base = work / "base.conf"
        conf_base.write_text(
            f"""hosts:
  "127.0.0.1:{p1}":
    listen:
      port: {p1}
    paths:
      "/":
        file.dir: {docroot}
"""
        )

        p2 = free_port()
        conf_cgi = work / "cgi.conf"
        conf_cgi.write_text(
            f"""hosts:
  "127.0.0.1:{p2}":
    listen:
      port: {p2}
    paths:
      "/":
        file.dir: {docroot}
      "/cgi":
        file.dir: {cgi_dir}
        file.custom-handler:
          - extension: .cgi
            fastcgi.spawn:
              command: "{cgi_bin}"
            fastcgi.document_root: {cgi_dir}
"""
        )

        base_p50 = measure_static_p50(srv, conf_base, p1)
        cgi_p50 = measure_static_p50(srv, conf_cgi, p2)
        ratio = cgi_p50 / base_p50 if base_p50 > 0 else 1.0
        print(f"static p50: baseline={base_p50:.1f}us cgi={cgi_p50:.1f}us ratio={ratio:.3f}x")
        assert ratio <= 1.05, f"static p50 ratio {ratio:.3f}x > 1.05x"

        p3 = free_port()
        conf_cgi2 = work / "cgi2.conf"
        conf_cgi2.write_text(
            f"""hosts:
  "127.0.0.1:{p3}":
    listen:
      port: {p3}
    paths:
      "/":
        file.dir: {docroot}
      "/cgi":
        file.dir: {cgi_dir}
        file.custom-handler:
          - extension: .cgi
            fastcgi.spawn:
              command: "{cgi_bin}"
            fastcgi.document_root: {cgi_dir}
"""
        )

        proc = subprocess.Popen(
            [str(srv), "-c", str(conf_cgi2)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            wait_port(p3)
            conn = http.client.HTTPConnection("127.0.0.1", p3, timeout=5)
            for _ in range(20):
                conn.request("GET", "/cgi/ok.cgi")
                r = conn.getresponse()
                assert r.status == 200 and r.read() == b"ok\n"
            kids = child_pids(proc.pid)
            cgi_kids = [
                pid for pid in kids
                if "silly-cgi" in subprocess.run(
                    ["ps", "-o", "command=", "-p", str(pid)],
                    capture_output=True, text=True
                ).stdout
            ]
            assert len(cgi_kids) == 1, f"expected 1 spawned silly-cgi child, got {cgi_kids} (all={kids})"
            cgi_pid = cgi_kids[0]

            srv_rss_before = rss_kib(proc.pid)
            cgi_rss_before = rss_kib(cgi_pid)
            for _ in range(1000):
                conn.request("GET", "/cgi/ok.cgi")
                r = conn.getresponse()
                assert r.status == 200 and r.read() == b"ok\n"
            srv_rss_after = rss_kib(proc.pid)
            cgi_rss_after = rss_kib(cgi_pid)
            conn.close()

            srv_delta = srv_rss_after - srv_rss_before
            cgi_delta = cgi_rss_after - cgi_rss_before
            print(
                f"1000 cgi requests RSS: server_delta={srv_delta}KiB "
                f"cgi_delta={cgi_delta}KiB"
            )
            assert srv_delta <= 4096, f"server RSS delta {srv_delta} KiB > 4096 KiB"
            assert cgi_delta <= 4096, f"silly-cgi RSS delta {cgi_delta} KiB > 4096 KiB"

            srv_c0 = cpu_seconds(proc.pid)
            cgi_c0 = cpu_seconds(cgi_pid)
            time.sleep(2.0)
            srv_c1 = cpu_seconds(proc.pid)
            cgi_c1 = cpu_seconds(cgi_pid)
            srv_idle = srv_c1 - srv_c0
            cgi_idle = cgi_c1 - cgi_c0
            print(f"2.0s idle CPU: server={srv_idle:.3f}s silly-cgi={cgi_idle:.3f}s")
            assert srv_idle < 0.25, f"server idle CPU {srv_idle:.3f}s >= 0.25s"
            assert cgi_idle < 0.25, f"silly-cgi idle CPU {cgi_idle:.3f}s >= 0.25s"

            t0 = time.monotonic()
            proc.send_signal(signal.SIGTERM)
            rc = proc.wait(timeout=5)
            drain_ms = (time.monotonic() - t0) * 1000.0
            print(f"SIGTERM drain: {drain_ms:.1f}ms rc={rc}")
            assert rc == 0, f"expected rc=0 on SIGTERM, got {rc}"
            assert drain_ms < 200.0, f"SIGTERM drain {drain_ms:.1f}ms >= 200ms"
            assert not child_pids(proc.pid), "leaked child processes after SIGTERM"
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()

    print("silly-cgi cost gate passed")


if __name__ == "__main__":
    main()
