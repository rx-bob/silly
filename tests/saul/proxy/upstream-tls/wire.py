import http.client
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import time


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port, proc, timeout=10.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"process exited early with {proc.returncode}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"port {port} did not open within {timeout}s")


def http_get(port, path):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request("GET", path, headers={"Host": "a.test"})
        resp = conn.getresponse()
        body = resp.read()
        return resp.status, body
    finally:
        conn.close()


def make_ca_and_cert(directory: Path, prefix: str, openssl_bin: str):
    ca_key = directory / f"{prefix}-ca.key"
    ca_pem = directory / f"{prefix}-ca.pem"
    srv_key = directory / f"{prefix}-srv.key"
    srv_csr = directory / f"{prefix}-srv.csr"
    srv_pem = directory / f"{prefix}-srv.pem"
    ext = directory / f"{prefix}-ext.cnf"
    subprocess.run(
        [openssl_bin, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-keyout", str(ca_key), "-out", str(ca_pem), "-days", "1",
         "-subj", f"/CN=silly-{prefix}-ca"],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    subprocess.run(
        [openssl_bin, "req", "-newkey", "rsa:2048", "-nodes",
         "-keyout", str(srv_key), "-out", str(srv_csr),
         "-subj", "/CN=localhost"],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    ext.write_text("subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n")
    subprocess.run(
        [openssl_bin, "x509", "-req", "-in", str(srv_csr),
         "-CA", str(ca_pem), "-CAkey", str(ca_key), "-CAcreateserial",
         "-out", str(srv_pem), "-days", "1", "-extfile", str(ext)],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    return ca_pem, srv_pem, srv_key


def start_s_server(openssl_bin: str, port: int, srv_pem: Path, srv_key: Path, log_path: Path):
    args = [
        openssl_bin, "s_server",
        "-accept", f"127.0.0.1:{port}",
        "-cert", str(srv_pem),
        "-key", str(srv_key),
        "-www",
        "-state",
    ]
    if sys.platform == "darwin":
        args.append("-no_tls1_3")
    log_file = open(log_path, "w")
    proc = subprocess.Popen(args, stdout=log_file, stderr=subprocess.STDOUT, text=True)
    wait_port(port, proc)
    return proc, log_file


def count_handshakes(log_path: Path):
    text = log_path.read_text(errors="replace")
    total = text.count("SSL_accept:SSLv3/TLS write server hello")
    new = text.count("SSL_accept:SSLv3/TLS write certificate")
    reused = max(0, total - new)
    return new, reused


def main():
    binary = Path(sys.argv[1]).resolve()
    openssl_bin = os.environ.get("OPENSSL", "openssl")

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        ca1, srv1_pem, srv1_key = make_ca_and_cert(tmp, "ca1", openssl_bin)
        ca2, _, _ = make_ca_and_cert(tmp, "ca2", openssl_bin)

        p1, p2, p3 = free_port(), free_port(), free_port()
        l1, l2, l3 = tmp / "s1.log", tmp / "s2.log", tmp / "s3.log"
        s1, f1 = start_s_server(openssl_bin, p1, srv1_pem, srv1_key, l1)
        s2, f2 = start_s_server(openssl_bin, p2, srv1_pem, srv1_key, l2)
        s3, f3 = start_s_server(openssl_bin, p3, srv1_pem, srv1_key, l3)

        proxy_port = free_port()
        conf = tmp / "silly.yaml"
        conf.write_text(f"""listen: {{host: 127.0.0.1, port: {proxy_port}}}
hosts:
  a.test:
    paths:
      /default:
        proxy.reverse.url: https://127.0.0.1:{p1}
      /wrong-ca:
        proxy.reverse.url: https://127.0.0.1:{p1}
        proxy.ssl.cafile: {ca2}
      /ca1-cached:
        proxy.reverse.url: https://127.0.0.1:{p1}
        proxy.ssl.cafile: {ca1}
        proxy.timeout.keepalive: 0
        proxy.ssl.session-cache:
          lifetime: 60
          capacity: 2
      /ca1-nocache:
        proxy.reverse.url: https://127.0.0.1:{p1}
        proxy.ssl.cafile: {ca1}
        proxy.timeout.keepalive: 0
        proxy.ssl.session-cache: OFF
      /skip:
        proxy.reverse.url: https://127.0.0.1:{p1}
        proxy.ssl.verify-peer: OFF
        proxy.timeout.keepalive: 0
      /skip-ca1:
        proxy.reverse.url: https://127.0.0.1:{p1}
        proxy.ssl.verify-peer: OFF
        proxy.ssl.cafile: {ca1}
        proxy.timeout.keepalive: 0
        proxy.ssl.session-cache: ON
      /cap-o1:
        proxy.reverse.url: https://127.0.0.1:{p1}
        proxy.ssl.cafile: {ca1}
        proxy.timeout.keepalive: 0
        proxy.ssl.session-cache:
          lifetime: 60
          capacity: 2
      /cap-o2:
        proxy.reverse.url: https://127.0.0.1:{p2}
        proxy.ssl.cafile: {ca1}
        proxy.timeout.keepalive: 0
      /cap-o3:
        proxy.reverse.url: https://127.0.0.1:{p3}
        proxy.ssl.cafile: {ca1}
        proxy.timeout.keepalive: 0
""")
        # Inherit cap=2 from host for /cap-o1, /cap-o2, /cap-o3 by setting host-level session-cache
        conf.write_text(f"""listen: {{host: 127.0.0.1, port: {proxy_port}}}
hosts:
  a.test:
    proxy.ssl.session-cache:
      lifetime: 60
      capacity: 2
    paths:
      /default:
        proxy.reverse.url: https://127.0.0.1:{p1}
      /wrong-ca:
        proxy.reverse.url: https://127.0.0.1:{p1}
        proxy.ssl.cafile: {ca2}
      /ca1-cached:
        proxy.reverse.url: https://127.0.0.1:{p1}
        proxy.ssl.cafile: {ca1}
        proxy.timeout.keepalive: 0
      /ca1-nocache:
        proxy.reverse.url: https://127.0.0.1:{p1}
        proxy.ssl.cafile: {ca1}
        proxy.timeout.keepalive: 0
        proxy.ssl.session-cache: OFF
      /skip:
        proxy.reverse.url: https://127.0.0.1:{p1}
        proxy.ssl.verify-peer: OFF
        proxy.timeout.keepalive: 0
      /skip-ca1:
        proxy.reverse.url: https://127.0.0.1:{p1}
        proxy.ssl.verify-peer: OFF
        proxy.ssl.cafile: {ca1}
        proxy.timeout.keepalive: 0
      /cap-o2:
        proxy.reverse.url: https://127.0.0.1:{p2}
        proxy.ssl.cafile: {ca1}
        proxy.timeout.keepalive: 0
      /cap-o3:
        proxy.reverse.url: https://127.0.0.1:{p3}
        proxy.ssl.cafile: {ca1}
        proxy.timeout.keepalive: 0
""")
        srv_proc = subprocess.Popen(
            [str(binary), "-c", str(conf)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            wait_port(proxy_port, srv_proc)

            # (1) Default verified rejection of untrusted upstream -> 502
            st, _ = http_get(proxy_port, "/default")
            assert st == 502, f"expected 502 for /default, got {st}"

            # (2) Wrong CA -> 502
            st, _ = http_get(proxy_port, "/wrong-ca")
            assert st == 502, f"expected 502 for /wrong-ca, got {st}"

            # (3) verify-peer: OFF -> 200
            st, _ = http_get(proxy_port, "/skip")
            assert st == 200, f"expected 200 for /skip, got {st}"

            # (4) session-cache: OFF -> 0 resumptions
            n0, r0 = count_handshakes(l1)
            for _ in range(5):
                st, _ = http_get(proxy_port, "/ca1-nocache")
                assert st == 200
            time.sleep(0.05)
            n1, r1 = count_handshakes(l1)
            assert r1 == r0, f"expected 0 resumptions for OFF, got {r1 - r0}"
            assert n1 - n0 == 5, f"expected 5 new handshakes for OFF, got {n1 - n0}"

            # (4b) session-cache: ON + keepalive: 0 -> >= 90% abbreviated resumed handshakes
            for _ in range(25):
                st, _ = http_get(proxy_port, "/ca1-cached")
                assert st == 200
            time.sleep(0.05)
            n2, r2 = count_handshakes(l1)
            resumed_delta = r2 - r1
            new_delta = n2 - n1
            assert resumed_delta >= 23, f"expected >= 23/25 resumed, got {resumed_delta} (new={new_delta})"

            # (5) Changing verify-peer across sibling route prevents cross-policy reuse
            st, _ = http_get(proxy_port, "/skip-ca1")
            assert st == 200
            time.sleep(0.05)
            n3, r3 = count_handshakes(l1)
            assert n3 == n2 + 1 and r3 == r2, f"expected /skip-ca1 to perform a fresh handshake instead of reusing /ca1-cached session (n3={n3} n2={n2} r3={r3} r2={r2})"

            # (6) capacity: 2 across 3 HTTPS origins forces eviction of oldest origin (p1)
            st, _ = http_get(proxy_port, "/cap-o2")
            assert st == 200
            st, _ = http_get(proxy_port, "/cap-o3")
            assert st == 200
            # Now p1 was evicted from capacity=2 partition; next /ca1-cached must be New
            n4, r4 = count_handshakes(l1)
            st, _ = http_get(proxy_port, "/ca1-cached")
            assert st == 200
            time.sleep(0.05)
            n5, r5 = count_handshakes(l1)
            assert n5 == n4 + 1 and r5 == r4, f"expected evicted p1 to do New handshake (n5={n5} n4={n4} r5={r5} r4={r4})"

            print("upstream tls wire verification passed")
        finally:
            srv_proc.terminate()
            srv_proc.wait(timeout=5)
            for p, f in ((s1, f1), (s2, f2), (s3, f3)):
                p.terminate()
                p.wait(timeout=5)
                f.close()


if __name__ == "__main__":
    main()
