#!/usr/bin/env python3
"""Live wire verification for Silly HTTP/3 RFC 9218 priority scheduling."""
import argparse
import os
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.request

OPENSSL = os.environ.get("OPENSSL", "/opt/homebrew/opt/openssl@3/bin/openssl")
HERE = os.path.dirname(os.path.abspath(__file__))
HTTP3_DIR = os.path.abspath(os.path.join(HERE, ".."))
SESSION_DIR = os.path.join(HTTP3_DIR, "session")


def pick_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def gen_cert(tmpdir):
    cert = os.path.join(tmpdir, "cert.pem")
    key = os.path.join(tmpdir, "key.pem")
    subprocess.run(
        [OPENSSL, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-keyout", key, "-out", cert, "-days", "1", "-subj", "/CN=localhost"],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    return cert, key


def build_fixture(tmpdir):
    out = os.path.join(tmpdir, "h3_fixture_priority")
    cmd = [
        "cc", "-Wall", "-Wextra", "-Werror", "-std=c11",
        "-I/opt/homebrew/opt/openssl@3/include", "-I/opt/homebrew/include",
        os.path.join(HERE, "fixture_priority.c"),
        os.path.join(SESSION_DIR, "fixture_client.c"),
        os.path.join(SESSION_DIR, "client", "h3_ops.c"),
        "-L/opt/homebrew/opt/openssl@3/lib", "-L/opt/homebrew/lib",
        "-Wl,-rpath,/opt/homebrew/opt/openssl@3/lib", "-Wl,-rpath,/opt/homebrew/lib",
        "-lngtcp2", "-lngtcp2_crypto_ossl", "-lnghttp3", "-lssl", "-lcrypto",
        "-o", out,
    ]
    subprocess.run(cmd, check=True)
    return out


def write_cfg(tmpdir, name, port, cert, key, docroot):
    cfg = os.path.join(tmpdir, f"{name}.yaml")
    with open(cfg, "w") as f:
        f.write(
            f"listen:\n"
            f"  - type: tcp\n"
            f"    host: 127.0.0.1\n"
            f"    port: {port}\n"
            f"    ssl:\n"
            f"      certificate-file: {cert}\n"
            f"      key-file: {key}\n"
            f"  - type: quic\n"
            f"    host: 127.0.0.1\n"
            f"    port: {port}\n"
            f"    ssl:\n"
            f"      certificate-file: {cert}\n"
            f"      key-file: {key}\n"
            f"hosts:\n"
            f"  \"localhost:{port}\":\n"
            f"    paths:\n"
            f"      \"/\":\n"
            f"        file.dir: {docroot}\n"
            f"  \"localhost\":\n"
            f"    paths:\n"
            f"      \"/\":\n"
            f"        file.dir: {docroot}\n"
        )
    return cfg


def wait_tcp(port, timeout=5.0):
    dl = time.time() + timeout
    while time.time() < dl:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                time.sleep(0.1)
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"server did not listen on TCP {port}")


def check_s_client(port):
    p = subprocess.run(
        [OPENSSL, "s_client", "-quic", "-alpn", "h3", "-connect", f"127.0.0.1:{port}"],
        input=b"Q\n", stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=8,
    )
    out = p.stdout.decode("utf-8", errors="replace")
    assert "ALPN protocol: h3" in out, f"s_client -quic -alpn h3 failed:\n{out}"


def check_tcp_get(port):
    ctx = ssl._create_unverified_context()
    req = urllib.request.Request(f"https://127.0.0.1:{port}/index.html", headers={"Host": f"localhost:{port}"})
    with urllib.request.urlopen(req, context=ctx, timeout=5) as resp:
        assert resp.status == 200, f"TCP GET status {resp.status}"


def run_mode(fixture, *args):
    p = subprocess.run([fixture, *args], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=15)
    if p.returncode != 0:
        out = p.stdout.decode("utf-8", errors="replace")
        raise AssertionError(f"fixture {args[0]} failed (rc={p.returncode}):\n{out}")


def stop_server(srv):
    if srv.poll() is not None:
        return srv.returncode
    srv.send_signal(signal.SIGTERM)
    try:
        return srv.wait(timeout=5)
    except subprocess.TimeoutExpired:
        srv.kill()
        srv.wait()
        raise AssertionError("server hung on SIGTERM")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("server", help="path to silly-server binary")
    ap.add_argument("--skip-regression", action="store_true")
    args = ap.parse_args()

    with tempfile.TemporaryDirectory() as tmpdir:
        cert, key = gen_cert(tmpdir)
        docroot = os.path.join(tmpdir, "docroot")
        os.makedirs(docroot)
        with open(os.path.join(docroot, "index.html"), "wb") as f:
            f.write(b"ok")
        with open(os.path.join(docroot, "large_a.bin"), "wb") as f:
            f.write(b"A" * 32768)
        with open(os.path.join(docroot, "large_b.bin"), "wb") as f:
            f.write(b"B" * 32768)
        with open(os.path.join(docroot, "urgent.bin"), "wb") as f:
            f.write(b"U" * 4096)

        fixture = build_fixture(tmpdir)
        port = pick_port()
        cfg = write_cfg(tmpdir, "priority", port, cert, key, docroot)
        srv = subprocess.Popen(
            [args.server, "-c", cfg],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        )
        try:
            wait_tcp(port)
            check_s_client(port)
            check_tcp_get(port)
            for mode in (
                "urgency_preempt",
                "non_inc_fifo",
                "inc_fairness",
                "priority_update_dynamic",
                "priority_errors",
            ):
                run_mode(fixture, mode, "127.0.0.1", str(port))
                print(f"PASS {mode}")
        finally:
            rc = stop_server(srv)
        assert rc == 0, f"server SIGTERM rc={rc}"
        print("PASS clean_sigterm (rc=0)")

    if not args.skip_regression:
        for suite in ("control", "session", "handshake", "admission"):
            wire = os.path.join(HTTP3_DIR, suite, "wire.py")
            if os.path.exists(wire):
                p = subprocess.run([sys.executable, wire, args.server], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
                if p.returncode != 0:
                    out = p.stdout.decode("utf-8", errors="replace")
                    raise AssertionError(f"regression {suite}/wire.py failed (rc={p.returncode}):\n{out}")
                print(f"PASS regression {suite}/wire.py")

    print("ALL HTTP/3 PRIORITY WIRE TESTS PASSED")


if __name__ == "__main__":
    main()
