#!/usr/bin/env python3
"""Cost gate for fastcgi-managed: static scan, p50 latency, RSS, idle CPU, SIGTERM drain."""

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
    env.setdefault("GOOSE_HOME", str(work / "goose"))
    subprocess.run(
        ["goose", "build", "-O2", str(ROOT / "cmd/silly-server/main.goose"), "--offline", "-o", str(binary)],
        cwd=ROOT,
        env=env,
        check=True,
    )
    return binary


def check_static_allocs() -> None:
    for sub in ("src/fastcgi/wire", "src/fastcgi/client"):
        for p in sorted((ROOT / sub).glob("*.goose")):
            rel = p.relative_to(ROOT)
            src = p.read_text()
            assert "[>..]" not in src, f"{rel} must not contain [>..] allocations"
            assert not re.search(r"\bstr\s*\(", src), f"{rel} must not contain str() calls"
            print(f"static scan of {rel}: 0 [>..] allocations, 0 str() calls")


def write_responder(path: Path) -> None:
    path.write_text(
        """#!/usr/bin/env python3
import os, socket, struct, sys

FCGI_VERSION_1 = 1
FCGI_BEGIN_REQUEST = 1
FCGI_END_REQUEST = 3
FCGI_STDIN = 5
FCGI_STDOUT = 6
FCGI_KEEP_CONN = 1
FCGI_REQUEST_COMPLETE = 0

def rec(rt, rid, data):
    pad = (8 - (len(data) % 8)) % 8
    return struct.pack("!BBHHBB", FCGI_VERSION_1, rt, rid, len(data), pad, 0) + data + b"\\x00" * pad

def recv_exact(s, n):
    buf = bytearray()
    while len(buf) < n:
        c = s.recv(n - len(buf))
        if not c:
            raise EOFError
        buf.extend(c)
    return bytes(buf)

lsock = socket.fromfd(0, socket.AF_UNIX, socket.SOCK_STREAM)
lsock.listen(32)
while True:
    conn, _ = lsock.accept()
    try:
        while True:
            hdr = recv_exact(conn, 8)
            _, rt, rid, cl, pl, _ = struct.unpack("!BBHHBB", hdr)
            content = recv_exact(conn, cl) if cl else b""
            if pl:
                recv_exact(conn, pl)
            if rt == FCGI_BEGIN_REQUEST:
                keep = bool(content[2] & FCGI_KEEP_CONN) if len(content) >= 3 else False
                while True:
                    h2 = recv_exact(conn, 8)
                    _, rt2, _, cl2, pl2, _ = struct.unpack("!BBHHBB", h2)
                    if cl2:
                        recv_exact(conn, cl2)
                    if pl2:
                        recv_exact(conn, pl2)
                    if rt2 == FCGI_STDIN and cl2 == 0:
                        break
                body = b"Content-Type: text/plain\\r\\n\\r\\nok\\n"
                end = struct.pack("!IBBBB", 0, FCGI_REQUEST_COMPLETE, 0, 0, 0)
                conn.sendall(rec(FCGI_STDOUT, rid, body) + rec(FCGI_STDOUT, rid, b"") + rec(FCGI_END_REQUEST, rid, end))
                if not keep:
                    break
    except (EOFError, OSError):
        pass
    finally:
        conn.close()
"""
    )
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
        binary = build_server(work)
        docroot = work / "www"
        docroot.mkdir()
        (docroot / "regular.txt").write_text("hello world\n")

        responder = work / "responder.py"
        write_responder(responder)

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
        conf_fcgi = work / "fcgi.conf"
        conf_fcgi.write_text(
            f"""hosts:
  "127.0.0.1:{p2}":
    listen:
      port: {p2}
    paths:
      "/":
        file.dir: {docroot}
      "/fcgi":
        fastcgi.spawn:
          command: "python3 {responder}"
        fastcgi.document_root: {docroot}
        fastcgi.send-delegated-uri: ON
"""
        )

        base_p50 = measure_static_p50(binary, conf_base, p1)
        fcgi_p50 = measure_static_p50(binary, conf_fcgi, p2)
        ratio = fcgi_p50 / base_p50 if base_p50 > 0 else 1.0
        print(f"static p50: baseline={base_p50:.1f}us managed_fcgi={fcgi_p50:.1f}us ratio={ratio:.3f}x")
        assert ratio <= 1.05, f"static p50 ratio {ratio:.3f}x > 1.05x"

        proc = subprocess.Popen(
            [str(binary), "-c", str(conf_fcgi)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            wait_port(p2)
            conn = http.client.HTTPConnection("127.0.0.1", p2, timeout=5)
            for _ in range(20):
                conn.request("GET", "/fcgi/test")
                r = conn.getresponse()
                assert r.status == 200 and r.read() == b"ok\n"
            rss_before = rss_kib(proc.pid)
            for _ in range(1000):
                conn.request("GET", "/fcgi/test")
                r = conn.getresponse()
                assert r.status == 200 and r.read() == b"ok\n"
            rss_after = rss_kib(proc.pid)
            conn.close()
            delta = rss_after - rss_before
            print(f"1000 managed fastcgi requests RSS: before={rss_before}KiB after={rss_after}KiB delta={delta}KiB")
            assert delta <= 4096, f"RSS delta {delta} KiB > 4096 KiB"

            c0 = cpu_seconds(proc.pid)
            time.sleep(2.0)
            c1 = cpu_seconds(proc.pid)
            idle_cpu = c1 - c0
            print(f"2.0s idle CPU: {idle_cpu:.3f}s")
            assert idle_cpu < 0.25, f"idle CPU {idle_cpu:.3f}s >= 0.25s"

            t0 = time.monotonic()
            proc.send_signal(signal.SIGTERM)
            rc = proc.wait(timeout=5)
            drain_ms = (time.monotonic() - t0) * 1000.0
            print(f"SIGTERM drain: {drain_ms:.1f}ms rc={rc}")
            assert rc == 0, f"expected rc=0 on SIGTERM, got {rc}"
            assert drain_ms < 200.0, f"SIGTERM drain {drain_ms:.1f}ms >= 200ms"
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()

    print("fastcgi-managed cost gate passed")


if __name__ == "__main__":
    main()
