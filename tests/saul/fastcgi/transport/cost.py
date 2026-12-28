#!/usr/bin/env python3
"""Cost gate for fastcgi-transport: static scan, p50 latency, RSS, idle CPU, SIGTERM drain."""

import http.client
import os
import re
import signal
import socket
import statistics
import struct
import subprocess
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]

FCGI_VERSION_1 = 1
FCGI_BEGIN_REQUEST = 1
FCGI_END_REQUEST = 3
FCGI_PARAMS = 4
FCGI_STDIN = 5
FCGI_STDOUT = 6
FCGI_KEEP_CONN = 1
FCGI_REQUEST_COMPLETE = 0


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


def fcgi_record(rec_type: int, req_id: int, content: bytes) -> bytes:
    pad_len = (8 - (len(content) % 8)) % 8
    header = struct.pack("!BBHHBB", FCGI_VERSION_1, rec_type, req_id, len(content), pad_len, 0)
    return header + content + (b"\x00" * pad_len)


def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("unexpected EOF")
        buf.extend(chunk)
    return bytes(buf)


def start_fcgi_echo_server(port: int, stop_ev: threading.Event) -> threading.Thread:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(16)
    srv.settimeout(0.2)

    def handle_conn(conn: socket.socket) -> None:
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        try:
            while not stop_ev.is_set():
                try:
                    hdr = recv_exact(conn, 8)
                except (EOFError, OSError):
                    break
                _, rec_type, req_id, clen, plen, _ = struct.unpack("!BBHHBB", hdr)
                content = recv_exact(conn, clen) if clen else b""
                if plen:
                    recv_exact(conn, plen)
                if rec_type == FCGI_BEGIN_REQUEST:
                    flags = content[2] if len(content) >= 3 else 0
                    keep = bool(flags & FCGI_KEEP_CONN)
                    while True:
                        h2 = recv_exact(conn, 8)
                        _, rt2, _, cl2, pl2, _ = struct.unpack("!BBHHBB", h2)
                        if cl2:
                            recv_exact(conn, cl2)
                        if pl2:
                            recv_exact(conn, pl2)
                        if rt2 == FCGI_STDIN and cl2 == 0:
                            break
                    body = b"Content-Type: text/plain\r\n\r\nok\n"
                    end_body = struct.pack("!IBBBB", 0, FCGI_REQUEST_COMPLETE, 0, 0, 0)
                    resp = (
                        fcgi_record(FCGI_STDOUT, req_id, body)
                        + fcgi_record(FCGI_STDOUT, req_id, b"")
                        + fcgi_record(FCGI_END_REQUEST, req_id, end_body)
                    )
                    conn.sendall(resp)
                    if not keep:
                        break
        except (EOFError, OSError):
            pass
        finally:
            conn.close()

    def accept_loop() -> None:
        while not stop_ev.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=handle_conn, args=(conn,), daemon=True)
            t.start()
        srv.close()

    t = threading.Thread(target=accept_loop, daemon=True)
    t.start()
    return t


def measure_keepalive_p50_round(port: int, path: str, warmup: int = 200, count: int = 1000) -> float:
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


def measure_baseline(binary: Path, work: Path, docroot: Path) -> float:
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
    proc = subprocess.Popen([str(binary), "-c", str(cfg_base)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        wait_port(p_base)
        return measure_keepalive_p50(p_base, "/regular.txt")
    finally:
        proc.send_signal(signal.SIGTERM)
        proc.wait(timeout=5)


def check_fastcgi_budget(binary: Path, work: Path, docroot: Path, p50_base: float) -> None:
    fcgi_port = free_port()
    stop_ev = threading.Event()
    start_fcgi_echo_server(fcgi_port, stop_ev)

    p_fcgi = free_port()
    cfg_fcgi = work / "fcgi.yaml"
    cfg_fcgi.write_text(
        f"""listen:
  host: 127.0.0.1
  port: {p_fcgi}
hosts:
  "app.local":
    paths:
      "/fcgi":
        fastcgi.connect: {fcgi_port}
        fastcgi.timeout.keepalive: 5000
      "/":
        file.dir: {docroot}
"""
    )
    proc = subprocess.Popen([str(binary), "-c", str(cfg_fcgi)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        wait_port(p_fcgi)
        p50_fcgi = measure_keepalive_p50(p_fcgi, "/regular.txt")
        ratio = p50_fcgi / p50_base
        print(f"keep-alive p50: base={p50_base*1e6:.1f}us fastcgi-configured={p50_fcgi*1e6:.1f}us ratio={ratio:.3f}x")
        assert ratio <= 1.05, f"p50 ratio {ratio:.3f}x exceeds 1.05x"

        rss_before = rss_kib(proc.pid)
        conn = http.client.HTTPConnection("127.0.0.1", p_fcgi, timeout=5)
        for _ in range(1000):
            conn.request("GET", "/fcgi/hello", headers={"Host": "app.local"})
            resp = conn.getresponse()
            body = resp.read()
            assert resp.status == 200, f"expected 200, got {resp.status}"
            assert body == b"ok\n", f"unexpected body: {body!r}"
        conn.close()
        rss_delta = rss_kib(proc.pid) - rss_before
        print(f"1000 FastCGI keep-alive requests RSS delta: {rss_delta} KiB")
        assert rss_delta <= 4096, f"RSS delta {rss_delta} KiB exceeds 4096 KiB"

        cpu_before = cpu_seconds(proc.pid)
        time.sleep(2.0)
        idle_cpu = cpu_seconds(proc.pid) - cpu_before
        print(f"2.0s idle CPU: {idle_cpu:.3f}s")
        assert idle_cpu < 0.25, f"idle CPU {idle_cpu:.3f}s >= 0.25s"

        t_sig = time.perf_counter()
        proc.send_signal(signal.SIGTERM)
        rc = proc.wait(timeout=5)
        drain_ms = (time.perf_counter() - t_sig) * 1000.0
        print(f"SIGTERM drain: {drain_ms:.1f}ms rc={rc}")
        assert rc == 0, f"expected rc == 0, got {rc}"
        assert drain_ms < 200.0, f"SIGTERM drain {drain_ms:.1f}ms >= 200ms"
    finally:
        stop_ev.set()
        if proc.poll() is None:
            proc.kill()
            proc.wait()


def main() -> None:
    check_static_allocs()
    with tempfile.TemporaryDirectory() as td:
        work = Path(td)
        docroot = work / "www"
        docroot.mkdir(parents=True)
        (docroot / "regular.txt").write_text("regular-file-fast-path\n")
        binary = build_server(work)
        p50_base = measure_baseline(binary, work, docroot)
        check_fastcgi_budget(binary, work, docroot, p50_base)
    print("fastcgi-transport cost check passed")


if __name__ == "__main__":
    main()
