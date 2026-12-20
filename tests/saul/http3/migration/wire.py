#!/usr/bin/env python3
"""Live wire suite for HTTP/3 connection migration, NAT rebinding, anti-amplification, and key updates."""

import http.server
import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
HERE = Path(__file__).resolve().parent


def free_port(kind: int = socket.SOCK_STREAM) -> int:
    with socket.socket(socket.AF_INET, kind) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class UpstreamHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path == "/blob32k":
            body = b"M" * 32768
        elif self.path == "/blob64k":
            body = b"K" * 65536
        else:
            body = b"ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt: str, *args: object) -> None:
        pass


def start_upstream() -> tuple[http.server.ThreadingHTTPServer, int]:
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), UpstreamHandler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, srv.server_address[1]


def make_cert(work: Path) -> tuple[Path, Path]:
    cert = work / "cert.pem"
    key = work / "key.pem"
    openssl = os.environ.get("OPENSSL", "/opt/homebrew/opt/openssl@3/bin/openssl")
    subprocess.run(
        [
            openssl, "req", "-x509", "-newkey", "rsa:2048",
            "-keyout", str(key), "-out", str(cert),
            "-days", "1", "-nodes", "-subj", "/CN=localhost",
        ],
        check=True, capture_output=True,
    )
    return cert, key


def build_fixture(work: Path) -> Path:
    exe = work / "fixture_migration"
    cpath = os.environ.get("CPATH", "/opt/homebrew/opt/openssl@3/include:/opt/homebrew/include")
    lpath = os.environ.get("LIBRARY_PATH", "/opt/homebrew/opt/openssl@3/lib:/opt/homebrew/lib")
    env = os.environ.copy()
    env["CPATH"] = cpath
    env["LIBRARY_PATH"] = lpath
    subprocess.run(
        [
            "clang", "-Wall", "-Wextra", "-Werror", "-std=c11", "-O2",
            str(HERE / "fixture_migration.c"),
            "-lngtcp2", "-lngtcp2_crypto_ossl", "-lnghttp3", "-lssl", "-lcrypto",
            "-o", str(exe),
        ],
        check=True, env=env,
    )
    return exe


def start_server(
    silly_bin: str, work: Path, name: str, up_port: int, cert: Path, key: Path,
    active_migration: str = "ON", key_update_packets: int = 0,
) -> tuple[subprocess.Popen[str], int]:
    port = free_port(socket.SOCK_STREAM)
    conf = work / f"{name}.yaml"
    ssl_blk = f"    ssl:\n      certificate-file: {cert}\n      key-file: {key}\n"
    ku_line = f"http3-key-update-packets: {key_update_packets}\n" if key_update_packets > 0 else ""
    conf.write_text(
        f"listen:\n"
        f"  - type: tcp\n    host: 127.0.0.1\n    port: {port}\n{ssl_blk}"
        f"  - type: quic\n    host: 127.0.0.1\n    port: {port}\n{ssl_blk}"
        f"http3-alt-svc: ON\n"
        f"http3-active-migration: {active_migration}\n"
        f"{ku_line}"
        f"hosts:\n"
        f'  "localhost":\n'
        f"    paths:\n"
        f'      "/":\n'
        f'        proxy.reverse.url: "http://127.0.0.1:{up_port}"\n'
        f'  "127.0.0.1:{port}":\n'
        f"    paths:\n"
        f'      "/":\n'
        f'        proxy.reverse.url: "http://127.0.0.1:{up_port}"\n'
    )
    proc = subprocess.Popen(
        [silly_bin, "-c", str(conf)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    deadline = time.time() + 5.0
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return proc, port
        except OSError:
            time.sleep(0.05)
    err = proc.stderr.read() if proc.stderr else ""
    raise RuntimeError(f"server {name} failed to start: {err}")


def run_fixture(exe: Path, port: int, mode: str, path: str = "/blob32k") -> dict[str, int]:
    res = subprocess.run(
        [str(exe), "127.0.0.1", str(port), mode, path],
        capture_output=True, text=True, timeout=15,
    )
    if res.returncode != 0:
        raise RuntimeError(f"fixture {mode} rc={res.returncode} stdout={res.stdout!r} stderr={res.stderr!r}")
    return json.loads(res.stdout.strip())


def main() -> None:
    silly_bin = sys.argv[1]
    with tempfile.TemporaryDirectory() as td:
        work = Path(td)
        cert, key = make_cert(work)
        exe = build_fixture(work)
        up_srv, up_port = start_upstream()
        procs: list[subprocess.Popen[str]] = []
        try:
            p1, port1 = start_server(silly_bin, work, "s1", up_port, cert, key, "ON", 0)
            procs.append(p1)

            # (1) Active connection migration mid-32KiB + follow-up GET
            r1 = run_fixture(exe, port1, "migrate", "/blob32k")
            assert r1["status1"] == 200 and r1["len1"] >= 1024, r1
            assert r1["status2"] == 200 and r1["len2"] >= 2, r1
            assert r1["disable_mig"] == 0, r1

            # (2) NAT rebinding mid-32KiB + follow-up GET
            r2 = run_fixture(exe, port1, "nat_rebind", "/blob32k")
            assert r2["status1"] == 200 and r2["len1"] >= 1024, r2
            assert r2["status2"] == 200 and r2["len2"] >= 2, r2

            # (3) Spoofed/blackholed probe from socket C capped by amp_limit and fallback to A
            r3 = run_fixture(exe, port1, "blackhole", "/blob32k")
            assert r3["status1"] == 200 and r3["len1"] >= 1024, r3
            assert r3["status2"] == 200 and r3["len2"] >= 2, r3
            assert r3["c_recv"] <= 3 * max(1, r3["c_sent"]), r3

            # (4) http3-active-migration: OFF advertises disable_active_migration == 1
            p_off, port_off = start_server(silly_bin, work, "s_off", up_port, cert, key, "OFF", 0)
            procs.append(p_off)
            r4 = run_fixture(exe, port_off, "none", "/ok")
            assert r4["disable_mig"] == 1, r4
            assert r4["status1"] == 200 and r4["len1"] >= 2, r4

            # (5) Client-initiated & server-initiated key updates while 64 KiB streams
            p_ku, port_ku = start_server(silly_bin, work, "s_ku", up_port, cert, key, "ON", 12)
            procs.append(p_ku)
            r5 = run_fixture(exe, port_ku, "key_update", "/blob64k")
            assert r5["status1"] == 200 and r5["len1"] >= 1024, r5
            assert r5["key_flips"] >= 2, r5

            # (6) Combined migration + key update + session resumption
            r6 = run_fixture(exe, port_ku, "combo", "/blob64k")
            assert r6["status1"] == 200 and r6["len1"] >= 1024, r6
            assert r6["status2"] == 200 and r6["len2"] >= 2, r6

            # (7) TCP HTTPS regression + openssl@3 s_client -quic -alpn h3
            ctx = ssl._create_unverified_context()
            with urllib.request.urlopen(f"https://127.0.0.1:{port1}/ok", context=ctx, timeout=5) as resp:
                assert resp.status == 200 and resp.read() == b"ok"
            openssl = os.environ.get("OPENSSL", "/opt/homebrew/opt/openssl@3/bin/openssl")
            sc = subprocess.run(
                [openssl, "s_client", "-quic", "-alpn", "h3", "-connect", f"127.0.0.1:{port1}"],
                input=b"", capture_output=True, timeout=5,
            )
            assert sc.returncode == 0 or b"ALPN protocol: h3" in sc.stdout + sc.stderr

            print("wire.py: all 7 migration/key-update wire checks PASSED")
        finally:
            for p in procs:
                p.terminate()
                p.wait(timeout=3)
            up_srv.shutdown()


if __name__ == "__main__":
    main()
