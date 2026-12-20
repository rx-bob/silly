#!/usr/bin/env python3
"""Live wire verification for Silly HTTP/3 session resumption and 0-RTT."""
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
    out = os.path.join(tmpdir, "fixture_resumption")
    src = os.path.join(HERE, "fixture_resumption.c")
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
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                time.sleep(0.1)
                return True
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"server did not listen on TCP {port}")


def start_server(server_bin, cfg, port, mode=None):
    cmd = [server_bin]
    if mode:
        cmd.extend(["-m", mode])
    cmd.extend(["-c", cfg])
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        wait_tcp(port)
    except Exception:
        proc.kill()
        out, _ = proc.communicate(timeout=2)
        raise RuntimeError(f"server failed to start:\n{out}")
    return proc


def stop_server(proc):
    proc.terminate()
    try:
        proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=2)


def run_fixture(fixture, port, *args):
    res = subprocess.run(
        [fixture, "--port", str(port), *args],
        capture_output=True, text=True, timeout=10,
    )
    if res.returncode != 0:
        raise RuntimeError(f"fixture failed ({res.returncode}): {res.stderr}\n{res.stdout}")
    kv = {}
    for tok in res.stdout.strip().split():
        if "=" in tok:
            k, v = tok.split("=", 1)
            kv[k] = v
    return kv


def write_ticket_file(path):
    name = "0102030405060708090a0b0c0d0e0f10"
    key = "11" * 96
    with open(path, "w") as f:
        f.write(
            f"- name: {name}\n"
            f"  cipher: aes-256-cbc\n"
            f"  hash: sha256\n"
            f"  not_before: 1\n"
            f"  not_after: 2000000000000\n"
            f"  key: {key}\n"
        )
    os.chmod(path, 0o600)


def test_resumption_and_0rtt(server_bin, fixture, tmpdir, cert, key, docroot):
    port = pick_port()
    tfile = os.path.join(tmpdir, "tickets.key")
    write_ticket_file(tfile)
    pidfile = os.path.join(tmpdir, "early.pid")
    errlog = os.path.join(tmpdir, "early.log")
    cfg = write_cfg(
        tmpdir, "early", port, cert, key, docroot,
        f"pid-file: {pidfile}\n"
        f"error-log: {errlog}\n"
        "http3-allow-early-data: ON\n"
        "ssl-session-resumption:\n"
        "  mode: ticket\n"
        "  lifetime: 3600\n"
        "  ticket-store: file\n"
        f"  ticket-file: {tfile}\n",
    )
    proc = start_server(server_bin, cfg, port, mode="master")
    try:
        sess = os.path.join(tmpdir, "sess1.pem")
        r0 = run_fixture(fixture, port, "--sess-out", sess)
        assert r0["status"] == "200" and r0["ticket_saved"] == "1", r0

        # (1) 1-RTT resumption
        r1 = run_fixture(fixture, port, "--sess-in", sess)
        assert r1["reused"] == "1" and r1["status"] == "200", r1

        # (2a) 0-RTT GET accepted
        r2 = run_fixture(fixture, port, "--sess-in", sess, "--early-data", "--method", "GET")
        assert r2["reused"] == "1" and r2["early_data"] == "accepted" and r2["status"] == "200", r2

        # (2b) 0-RTT POST rejected 425, followed by 1-RTT GET 200
        r3 = run_fixture(
            fixture, port, "--sess-in", sess, "--early-data",
            "--method", "POST", "--then-get", "/index.html",
        )
        assert r3["reused"] == "1" and r3["status"] == "425" and r3["then_status"] == "200", r3
    finally:
        stop_server(proc)
    return port, tfile, sess


def test_decreased_tp(server_bin, fixture, tmpdir, cert, key, docroot, port, tfile, sess):
    pidfile = os.path.join(tmpdir, "dec.pid")
    errlog = os.path.join(tmpdir, "dec.log")
    cfg = write_cfg(
        tmpdir, "decreased_tp", port, cert, key, docroot,
        f"pid-file: {pidfile}\n"
        f"error-log: {errlog}\n"
        "http3-allow-early-data: ON\n"
        "http3-max-streams: 10\n"
        "ssl-session-resumption:\n"
        "  mode: ticket\n"
        "  lifetime: 3600\n"
        "  ticket-store: file\n"
        f"  ticket-file: {tfile}\n",
    )
    proc = start_server(server_bin, cfg, port, mode="master")
    try:
        r = run_fixture(fixture, port, "--sess-in", sess, "--early-data", "--method", "GET")
        assert r["reused"] == "1" and r["early_data"] == "rejected" and r["status"] == "200", r
    finally:
        stop_server(proc)


def test_early_data_off_default(server_bin, fixture, tmpdir, cert, key, docroot):
    port = pick_port()
    cfg = write_cfg(tmpdir, "ed_off", port, cert, key, docroot, "")
    proc = start_server(server_bin, cfg, port)
    try:
        sess = os.path.join(tmpdir, "sess_off.pem")
        r0 = run_fixture(fixture, port, "--sess-out", sess)
        assert r0["status"] == "200" and r0["ticket_saved"] == "1", r0
        r1 = run_fixture(fixture, port, "--sess-in", sess, "--early-data", "--method", "GET")
        assert r1["reused"] == "1" and r1["early_data"] != "accepted" and r1["status"] == "200", r1
    finally:
        stop_server(proc)


def test_mode_off_and_workers(server_bin, fixture, tmpdir, cert, key, docroot):
    # (5) mode: off disables tickets
    port_off = pick_port()
    cfg_off = write_cfg(
        tmpdir, "mode_off", port_off, cert, key, docroot,
        "ssl-session-resumption:\n  mode: off\n",
    )
    proc_off = start_server(server_bin, cfg_off, port_off)
    try:
        sess_no = os.path.join(tmpdir, "sess_no.pem")
        r = run_fixture(fixture, port_off, "--sess-out", sess_no)
        assert r["status"] == "200" and r["ticket_saved"] == "0", r
    finally:
        stop_server(proc_off)

    # (6) num-quic-threads: 2 multi-worker resumption
    port_w = pick_port()
    cfg_w = write_cfg(tmpdir, "workers2", port_w, cert, key, docroot, "num-quic-threads: 2\n")
    proc_w = start_server(server_bin, cfg_w, port_w)
    try:
        sess_w = os.path.join(tmpdir, "sess_w.pem")
        r0 = run_fixture(fixture, port_w, "--sess-out", sess_w)
        assert r0["status"] == "200" and r0["ticket_saved"] == "1", r0
        r1 = run_fixture(fixture, port_w, "--sess-in", sess_w)
        assert r1["reused"] == "1" and r1["status"] == "200", r1
    finally:
        stop_server(proc_w)


def test_openssl_s_client(server_bin, tmpdir, cert, key, docroot):
    port = pick_port()
    cfg = write_cfg(tmpdir, "sclient", port, cert, key, docroot, "")
    proc = start_server(server_bin, cfg, port)
    try:
        sess = os.path.join(tmpdir, "sclient.sess")
        p1 = subprocess.Popen(
            [OPENSSL, "s_client", "-connect", f"127.0.0.1:{port}", "-quic", "-alpn", "h3", "-sess_out", sess],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        time.sleep(0.3)
        _, err1 = p1.communicate(b"Q\n", timeout=10)
        assert os.path.exists(sess) and os.path.getsize(sess) > 0, err1.decode("utf-8", errors="replace")
        p2 = subprocess.run(
            [OPENSSL, "s_client", "-connect", f"127.0.0.1:{port}", "-quic", "-alpn", "h3", "-sess_in", sess],
            input=b"Q\n", capture_output=True, timeout=10,
        )
        combined = (p2.stdout + b"\n" + p2.stderr).decode("utf-8", errors="replace")
        assert "Reused, TLSv1.3" in combined, combined
    finally:
        stop_server(proc)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("server_bin")
    args = ap.parse_args()
    with tempfile.TemporaryDirectory() as tmpdir:
        docroot = os.path.join(tmpdir, "www")
        os.makedirs(docroot)
        with open(os.path.join(docroot, "index.html"), "w") as f:
            f.write("hello h3 resumption\n")
        cert, key = gen_cert(tmpdir)
        fixture = build_fixture(tmpdir)
        port, tfile, sess = test_resumption_and_0rtt(args.server_bin, fixture, tmpdir, cert, key, docroot)
        test_decreased_tp(args.server_bin, fixture, tmpdir, cert, key, docroot, port, tfile, sess)
        test_early_data_off_default(args.server_bin, fixture, tmpdir, cert, key, docroot)
        test_mode_off_and_workers(args.server_bin, fixture, tmpdir, cert, key, docroot)
        test_openssl_s_client(args.server_bin, tmpdir, cert, key, docroot)
    print("http3 resumption wire suite: ALL PASSED")


if __name__ == "__main__":
    main()
