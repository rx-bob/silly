#!/usr/bin/env python3
"""Live wire verification for Silly HTTP/3 QPACK over QUIC."""
import json
import os
import socket
import subprocess
import sys
import tempfile
import time

OPENSSL = os.environ.get("OPENSSL", "/opt/homebrew/opt/openssl@3/bin/openssl")
HERE = os.path.dirname(os.path.abspath(__file__))
SESSION_DIR = os.path.normpath(os.path.join(HERE, "..", "session"))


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
    out = os.path.join(tmpdir, "qpack_fixture")
    cmd = [
        "cc", "-Wall", "-Wextra", "-Werror", "-std=c11",
        "-I/opt/homebrew/opt/openssl@3/include", "-I/opt/homebrew/include",
        os.path.join(HERE, "fixture_qpack.c"),
        os.path.join(SESSION_DIR, "fixture_client.c"),
        os.path.join(SESSION_DIR, "client", "h3_ops.c"),
        "-L/opt/homebrew/opt/openssl@3/lib", "-L/opt/homebrew/lib",
        "-Wl,-rpath,/opt/homebrew/opt/openssl@3/lib", "-Wl,-rpath,/opt/homebrew/lib",
        "-lngtcp2", "-lngtcp2_crypto_ossl", "-lnghttp3", "-lssl", "-lcrypto",
        "-o", out,
    ]
    subprocess.run(cmd, check=True)
    return out


def write_cfg(tmpdir, tag, port, cert, key, docroot, enc_cap=4096, dec_cap=4096, blocked=16):
    cfg = os.path.join(tmpdir, f"silly_{tag}.yaml")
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
            f"http3-qpack-encoder-table-capacity: {enc_cap}\n"
            f"http3-qpack-decoder-table-capacity: {dec_cap}\n"
            f"http3-qpack-blocked-streams: {blocked}\n"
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
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                time.sleep(0.1)
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"server did not listen on TCP {port}")


def check_s_client(port):
    res = subprocess.run(
        [OPENSSL, "s_client", "-quic", "-alpn", "h3", "-connect", f"127.0.0.1:{port}"],
        input=b"", stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=5,
    )
    out = res.stdout.decode(errors="replace")
    assert "ALPN protocol: h3" in out, f"s_client ALPN h3 failed:\n{out}"


def run_mode(fixture, mode, port):
    res = subprocess.run(
        [fixture, mode, "127.0.0.1", str(port)],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=15,
    )
    print(res.stdout.strip())
    assert res.returncode == 0, f"mode {mode} failed (rc={res.returncode}): {res.stdout}"
    data = json.loads(res.stdout.strip().splitlines()[-1])
    assert data["ok"] is True, f"mode {mode} not ok: {data}"


def stop_server(proc):
    proc.terminate()
    rc = proc.wait(timeout=5)
    assert rc == 0, f"server SIGTERM rc={rc} != 0"


def main():
    if len(sys.argv) < 2:
        print(f"usage: {sys.argv[0]} <silly-server>", file=sys.stderr)
        sys.exit(2)
    server_bin = sys.argv[1]
    with tempfile.TemporaryDirectory() as tmpdir:
        cert, key = gen_cert(tmpdir)
        docroot = os.path.join(tmpdir, "docroot")
        os.makedirs(docroot)
        with open(os.path.join(docroot, "index.html"), "w") as f:
            f.write("x" * 1024)
        fixture = build_fixture(tmpdir)

        # 1. Default 4096/4096/16 config
        port1 = pick_port()
        cfg1 = write_cfg(tmpdir, "default", port1, cert, key, docroot, 4096, 4096, 16)
        p1 = subprocess.Popen([server_bin, "-c", cfg1], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            wait_tcp(port1)
            for m in ("settings_qpack", "dynamic_roundtrip", "blocked_unblock",
                      "encoder_stream_err", "decoder_stream_err", "closed_critical_qpack"):
                run_mode(fixture, m, port1)
            check_s_client(port1)
        finally:
            stop_server(p1)

        # 2. Blocked streams = 1 overflow check
        port2 = pick_port()
        cfg2 = write_cfg(tmpdir, "b1", port2, cert, key, docroot, 4096, 4096, 1)
        p2 = subprocess.Popen([server_bin, "-c", cfg2], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            wait_tcp(port2)
            run_mode(fixture, "blocked_overflow", port2)
        finally:
            stop_server(p2)

        # 3. Static-only 0/0/0 config
        port3 = pick_port()
        cfg3 = write_cfg(tmpdir, "zero", port3, cert, key, docroot, 0, 0, 0)
        p3 = subprocess.Popen([server_bin, "-c", cfg3], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            wait_tcp(port3)
            run_mode(fixture, "blocked_overflow", port3)
        finally:
            stop_server(p3)

    print("ALL QPACK WIRE TESTS PASSED")


if __name__ == "__main__":
    main()
