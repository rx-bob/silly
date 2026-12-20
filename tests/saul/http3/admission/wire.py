#!/usr/bin/env python3
"""Live wire verification for Silly HTTP/3 flow control, concurrency, and shutdown."""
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
SESSION_DIR = os.path.abspath(os.path.join(HERE, "..", "session"))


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
    out = os.path.join(tmpdir, "h3_fixture_flow")
    cmd = [
        "cc", "-Wall", "-Wextra", "-Werror", "-std=c11",
        "-I/opt/homebrew/opt/openssl@3/include", "-I/opt/homebrew/include",
        os.path.join(HERE, "fixture_flow.c"),
        os.path.join(HERE, "fixture_flow_drain.c"),
        os.path.join(SESSION_DIR, "fixture_client.c"),
        os.path.join(SESSION_DIR, "client", "h3_ops.c"),
        "-L/opt/homebrew/opt/openssl@3/lib", "-L/opt/homebrew/lib",
        "-Wl,-rpath,/opt/homebrew/opt/openssl@3/lib", "-Wl,-rpath,/opt/homebrew/lib",
        "-lngtcp2", "-lngtcp2_crypto_ossl", "-lnghttp3", "-lssl", "-lcrypto",
        "-o", out,
    ]
    subprocess.run(cmd, check=True)
    return out


def write_cfg(tmpdir, name, port, cert, key, docroot, extra=""):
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
            f"{extra}"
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
    srv.send_signal(signal.SIGTERM)
    rc = srv.wait(timeout=8)
    assert rc == 0, f"expected SIGTERM rc=0, got {rc}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("server", help="path to silly-server binary")
    args = ap.parse_args()

    with tempfile.TemporaryDirectory() as tmpdir:
        cert, key = gen_cert(tmpdir)
        docroot = os.path.join(tmpdir, "docroot")
        os.makedirs(docroot)
        with open(os.path.join(docroot, "index.html"), "w") as f:
            f.write("hello rank43\n")
        fixture = build_fixture(tmpdir)

        # 1. Main flow-control & concurrency server
        port = pick_port()
        cfg = write_cfg(
            tmpdir, "main", port, cert, key, docroot,
            "http3-input-window-size: 16384\n"
            "http3-max-concurrent-streaming-requests-per-connection: 1\n"
            "max-quic-connections: 8\n"
            "num-quic-threads: 2\n",
        )
        srv = subprocess.Popen([args.server, "-c", cfg], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        try:
            wait_tcp(port)
            check_s_client(port)
            run_mode(fixture, "multi_conn", "127.0.0.1", str(port))
            run_mode(fixture, "transport_params", "127.0.0.1", str(port), "100", "16384")
            run_mode(fixture, "flow_window_stall_resume", "127.0.0.1", str(port), "49152")
            run_mode(fixture, "stream_cap", "127.0.0.1", str(port), "100")
            run_mode(fixture, "streaming_bypass", "127.0.0.1", str(port))
            run_mode(fixture, "reset_sibling_progress", "127.0.0.1", str(port), "49152")
            stop_server(srv)
        finally:
            if srv.poll() is None:
                srv.kill()
                srv.wait()

        # 2. max_quic_conns + TCP isolation
        port2 = pick_port()
        cfg2 = write_cfg(tmpdir, "cap", port2, cert, key, docroot, "max-quic-connections: 2\n")
        srv2 = subprocess.Popen([args.server, "-c", cfg2], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        try:
            wait_tcp(port2)
            run_mode(fixture, "max_quic_conns", "127.0.0.1", str(port2), "2")
            check_tcp_get(port2)
            stop_server(srv2)
        finally:
            if srv2.poll() is None:
                srv2.kill()
                srv2.wait()

        # 3. idle_timeout
        port3 = pick_port()
        cfg3 = write_cfg(tmpdir, "idle", port3, cert, key, docroot, "http3-idle-timeout: 1000\n")
        srv3 = subprocess.Popen([args.server, "-c", cfg3], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        try:
            wait_tcp(port3)
            run_mode(fixture, "idle_timeout", "127.0.0.1", str(port3), "1500")
            stop_server(srv3)
        finally:
            if srv3.poll() is None:
                srv3.kill()
                srv3.wait()

        # 4. active_goaway_drain
        port4 = pick_port()
        cfg4 = write_cfg(tmpdir, "drain", port4, cert, key, docroot, "http3-graceful-shutdown-timeout: 2000\n")
        srv4 = subprocess.Popen([args.server, "-c", cfg4], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        try:
            wait_tcp(port4)
            cli = subprocess.Popen(
                [fixture, "active_goaway_drain", "127.0.0.1", str(port4)],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
            )
            line = cli.stdout.readline().strip()
            assert line == "READY", f"expected READY, got {line!r}"
            srv4.send_signal(signal.SIGTERM)
            cli_rc = cli.wait(timeout=8)
            assert cli_rc == 0, f"active_goaway_drain failed (rc={cli_rc})"
            srv_rc = srv4.wait(timeout=8)
            assert srv_rc == 0, f"expected server rc=0 after drain, got {srv_rc}"
        finally:
            if srv4.poll() is None:
                srv4.kill()
                srv4.wait()

    print("admission/wire.py: all 9 modes + s_client + num-quic-threads + SIGTERM passed")


if __name__ == "__main__":
    main()
