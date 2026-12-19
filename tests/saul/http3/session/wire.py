#!/usr/bin/env python3
"""Live wire verification for Silly HTTP/3 over QUIC."""
import argparse
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.request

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
    out = os.path.join(tmpdir, "h3_fixture")
    src1 = os.path.join(HERE, "fixture.c")
    src2 = os.path.join(HERE, "fixture_client.c")
    cmd = [
        "cc", "-Wall", "-Wextra", "-Werror", "-std=c11",
        "-I/opt/homebrew/opt/openssl@3/include", "-I/opt/homebrew/include",
        src1, src2,
        "-L/opt/homebrew/opt/openssl@3/lib", "-L/opt/homebrew/lib",
        "-Wl,-rpath,/opt/homebrew/opt/openssl@3/lib", "-Wl,-rpath,/opt/homebrew/lib",
        "-lngtcp2", "-lngtcp2_crypto_ossl", "-lnghttp3", "-lssl", "-lcrypto",
        "-o", out,
    ]
    subprocess.run(cmd, check=True)
    return out


def write_cfg(tmpdir, port, cert, key, docroot, alt_svc="ON"):
    cfg = os.path.join(tmpdir, f"silly_{alt_svc}.yaml")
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
            f"http3-alt-svc: {alt_svc}\n"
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
                return True
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"server did not listen on TCP {port}")


def check_alt_svc(port, expect_present):
    ctx = ssl._create_unverified_context()
    req = urllib.request.Request(f"https://127.0.0.1:{port}/index.html", headers={"Host": f"localhost:{port}"})
    with urllib.request.urlopen(req, context=ctx, timeout=5) as resp:
        assert resp.status == 200
        alt = resp.headers.get("Alt-Svc")
        if expect_present:
            expected = f'h3=":{port}"; ma=86400'
            assert alt == expected, f"expected Alt-Svc {expected!r}, got {alt!r}"
        else:
            assert alt is None, f"expected no Alt-Svc, got {alt!r}"


def check_s_client(port):
    p = subprocess.run(
        [OPENSSL, "s_client", "-quic", "-alpn", "h3", "-connect", f"127.0.0.1:{port}"],
        input=b"Q\n", stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=8,
    )
    out = p.stdout.decode("utf-8", errors="replace")
    assert "ALPN protocol: h3" in out, f"s_client -quic -alpn h3 failed:\n{out}"


def find_independent_client():
    env_cli = os.environ.get("H3_CLIENT")
    if env_cli and shutil.which(env_cli):
        return ("env", env_cli)
    curl = shutil.which("curl")
    if curl:
        v = subprocess.run([curl, "--version"], stdout=subprocess.PIPE, text=True).stdout
        if "HTTP3" in v or "http3" in v.lower():
            return ("curl", curl)
    for name in ("aioquic-client", "h2o", "quiche-client"):
        p = shutil.which(name)
        if p:
            return (name, p)
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("server", help="Path to silly-server binary")
    ap.add_argument("--require-independent-client", action="store_true")
    args = ap.parse_args()

    with tempfile.TemporaryDirectory() as tmpdir:
        docroot = os.path.join(tmpdir, "www")
        os.makedirs(docroot)
        with open(os.path.join(docroot, "index.html"), "w") as f:
            f.write("ok\n")
        cert, key = gen_cert(tmpdir)
        fixture = build_fixture(tmpdir)

        # 1. Alt-Svc OFF check
        p_off = pick_port()
        cfg_off = write_cfg(tmpdir, p_off, cert, key, docroot, "OFF")
        srv_off = subprocess.Popen([args.server, "-c", cfg_off], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            wait_tcp(p_off)
            check_alt_svc(p_off, False)
            print("PASS: Alt-Svc omitted when http3-alt-svc: OFF")
        finally:
            srv_off.terminate()
            srv_off.wait(timeout=5)

        # 2. Main live wire suite
        port = pick_port()
        cfg = write_cfg(tmpdir, port, cert, key, docroot, "ON")
        srv = subprocess.Popen([args.server, "-c", cfg], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            wait_tcp(port)
            check_alt_svc(port, True)
            print("PASS: Alt-Svc parity")

            check_s_client(port)
            print("PASS: openssl@3 s_client -quic -alpn h3")

            failed = []
            for mode in ("positive", "reset_isolation", "grease", "dup_settings", "h2_setting",
                         "dup_control_stream", "missing_settings", "oversized_field_section",
                         "data_before_headers", "dyn_qpack"):
                r = subprocess.run([fixture, "127.0.0.1", str(port), mode], timeout=10)
                if r.returncode == 0:
                    print(f"PASS: fixture {mode}")
                else:
                    print(f"FAIL: fixture {mode} (rc={r.returncode})")
                    failed.append(mode)
            assert not failed, f"fixture modes failed: {failed}"

            cli = find_independent_client()
            if cli is None:
                msg = (
                    "No independent HTTP/3 client found (checked H3_CLIENT, curl --http3, "
                    "aioquic-client, h2o, quiche-client). Install e.g. `brew install curl` "
                    "with HTTP/3 support or set H3_CLIENT."
                )
                if args.require_independent_client:
                    print(f"FAIL: {msg}", file=sys.stderr)
                    return 1
                print(f"SKIP: {msg}")
            else:
                kind, path = cli
                if kind == "curl":
                    subprocess.run(
                        [path, "--http3-only", "-k", "-sS", f"https://127.0.0.1:{port}/index.html"],
                        check=True, timeout=10,
                    )
                elif kind == "aioquic-client":
                    subprocess.run(
                        [path, "--insecure", f"https://127.0.0.1:{port}/index.html"],
                        check=True, timeout=10,
                    )
                elif kind == "quiche-client":
                    subprocess.run(
                        [path, "--no-verify", f"https://127.0.0.1:{port}/index.html"],
                        check=True, timeout=10,
                    )
                else:
                    subprocess.run(
                        [path, f"https://127.0.0.1:{port}/index.html"],
                        check=True, timeout=10,
                    )
                print(f"PASS: independent HTTP/3 client ({kind})")
        finally:
            goaway_proc = subprocess.Popen([fixture, "127.0.0.1", str(port), "goaway_drain"])
            time.sleep(0.2)
            srv.terminate()
            _, err = srv.communicate(timeout=5)
            rc = srv.returncode
            gw_rc = goaway_proc.wait(timeout=5)
            if rc != 0:
                print(f"server stderr:\n{err.decode('utf-8', errors='replace')}", file=sys.stderr)
            assert rc == 0, f"server SIGTERM drain exited {rc}"
            assert gw_rc == 0, f"goaway_drain exited {gw_rc}"
            print("PASS: fixture goaway_drain + graceful SIGTERM drain")
    return 0


if __name__ == "__main__":
    sys.exit(main())
