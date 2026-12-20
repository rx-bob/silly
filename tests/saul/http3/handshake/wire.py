#!/usr/bin/env python3
"""Live wire verification for Silly HTTP/3 address validation & handshake bounds."""
import argparse
import os
import socket
import subprocess
import sys
import tempfile
import time

OPENSSL = os.environ.get("OPENSSL", "/opt/homebrew/opt/openssl@3/bin/openssl")
HERE = os.path.dirname(os.path.abspath(__file__))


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
    out = os.path.join(tmpdir, "retry_fixture")
    src = os.path.join(HERE, "fixture_retry.c")
    cmd = [
        "cc", "-Wall", "-Wextra", "-Werror", "-std=c11",
        "-I/opt/homebrew/opt/openssl@3/include", "-I/opt/homebrew/include",
        src,
        "-L/opt/homebrew/opt/openssl@3/lib", "-L/opt/homebrew/lib",
        "-Wl,-rpath,/opt/homebrew/opt/openssl@3/lib", "-Wl,-rpath,/opt/homebrew/lib",
        "-lngtcp2", "-lngtcp2_crypto_ossl", "-lnghttp3", "-lssl", "-lcrypto",
        "-o", out,
    ]
    subprocess.run(cmd, check=True)
    return out


def write_cfg(tmpdir, name, port, cert, key, docroot, extra_yaml):
    cfg = os.path.join(tmpdir, f"silly_{name}.yaml")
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
            f"{extra_yaml}"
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
    p = subprocess.run(
        [OPENSSL, "s_client", "-quic", "-alpn", "h3", "-connect", f"127.0.0.1:{port}"],
        input=b"Q\n", stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=8,
    )
    out = p.stdout.decode("utf-8", errors="replace")
    assert "ALPN protocol: h3" in out, f"s_client -quic -alpn h3 failed:\n{out}"


def run_scenario(server, tmpdir, cert, key, docroot, fixture, name, extra_yaml, modes, with_s_client=False):
    port = pick_port()
    cfg = write_cfg(tmpdir, name, port, cert, key, docroot, extra_yaml)
    srv = subprocess.Popen([server, "-c", cfg], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        wait_tcp(port)
        if with_s_client:
            check_s_client(port)
            print("PASS: openssl@3 s_client -quic -alpn h3 (http3-retry: ON)")
        for mode in modes:
            r = subprocess.run([fixture, "127.0.0.1", str(port), mode], timeout=15)
            if r.returncode == 0:
                print(f"PASS: fixture {mode}")
            else:
                print(f"FAIL: fixture {mode} (rc={r.returncode})")
                return False
    finally:
        srv.terminate()
        _, err = srv.communicate(timeout=5)
        rc = srv.returncode
        if rc != 0:
            print(f"server stderr ({name}):\n{err.decode('utf-8', errors='replace')}", file=sys.stderr)
        assert rc == 0, f"server SIGTERM ({name}) exited {rc}"
        print(f"PASS: {name} clean SIGTERM (rc=0)")
    return True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("server", help="Path to silly-server binary")
    args = ap.parse_args()

    with tempfile.TemporaryDirectory() as tmpdir:
        docroot = os.path.join(tmpdir, "www")
        os.makedirs(docroot)
        with open(os.path.join(docroot, "index.html"), "w") as f:
            f.write("ok\n")
        cert, key = gen_cert(tmpdir)
        fixture = build_fixture(tmpdir)

        ok = True
        ok &= run_scenario(
            args.server, tmpdir, cert, key, docroot, fixture, "retry_on",
            "http3-retry: ON\n",
            ["retry_handshake", "tokenless_flood", "bad_token"],
            with_s_client=True,
        )
        ok &= run_scenario(
            args.server, tmpdir, cert, key, docroot, fixture, "expired_tok",
            "http3-retry: ON\nhttp3-retry-token-lifetime: 1000\n",
            ["expired_token"],
        )
        ok &= run_scenario(
            args.server, tmpdir, cert, key, docroot, fixture, "retry_off",
            "http3-retry: OFF\n",
            ["retry_off_direct"],
        )
        ok &= run_scenario(
            args.server, tmpdir, cert, key, docroot, fixture, "amp_1",
            "http3-retry: OFF\nhttp3-amp-limit: 1\n",
            ["amp_limit_1"],
        )
        ok &= run_scenario(
            args.server, tmpdir, cert, key, docroot, fixture, "amp_3",
            "http3-retry: OFF\nhttp3-amp-limit: 3\n",
            ["amp_limit_3"],
        )
        ok &= run_scenario(
            args.server, tmpdir, cert, key, docroot, fixture, "init_cap",
            "http3-retry: OFF\nhttp3-max-initial-handshake-packets: 8\n",
            ["initial_pkt_cap"],
        )
        ok &= run_scenario(
            args.server, tmpdir, cert, key, docroot, fixture, "hs_timeout",
            "http3-retry: OFF\nhttp3-handshake-timeout-rtt-multiplier: 2\n",
            ["handshake_timeout"],
        )
        ok &= run_scenario(
            args.server, tmpdir, cert, key, docroot, fixture, "slot_budget",
            "http3-retry: OFF\nhttp3-max-concurrent-handshakes: 2\n",
            ["handshake_slot_budget"],
        )
        return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
