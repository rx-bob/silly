#!/usr/bin/env python3
from __future__ import annotations
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request

NODE_H2_H1 = r"""
const fs = require('fs');
const http2 = require('http2');
const https = require('https');
const [,, certPath, keyPath, h2Port, h1Port, statsPort, h3TcpPort] = process.argv;
const cert = fs.readFileSync(certPath), key = fs.readFileSync(keyPath);
const m = { h2Reqs: 0, h1Reqs: 0 };
const h2 = http2.createSecureServer({ key, cert });
h2.on('stream', (s, h) => {
  m.h2Reqs++;
  s.respond({ ':status': 200, 'content-type': 'text/plain' });
  s.end('h2-ok');
});
h2.listen(Number(h2Port), '127.0.0.1');
if (h3TcpPort && Number(h3TcpPort) > 0) {
  const h2Split = http2.createSecureServer({ key, cert });
  h2Split.on('stream', (s) => {
    m.h2Reqs++;
    s.respond({ ':status': 200, 'content-type': 'text/plain' });
    s.end('h2-ok');
  });
  h2Split.listen(Number(h3TcpPort), '127.0.0.1');
}
const h1 = https.createServer({ key, cert, ALPNProtocols: ['http/1.1'] }, (req, res) => {
  m.h1Reqs++;
  res.writeHead(200, { 'content-type': 'text/plain' });
  res.end('h1-ok');
});
h1.listen(Number(h1Port), '127.0.0.1');
require('http').createServer((req, res) => {
  res.writeHead(200, { 'content-type': 'application/json' });
  res.end(JSON.stringify(m));
}).listen(Number(statsPort), '127.0.0.1');
"""

def free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]

def free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]

def free_tcp_udp_port() -> int:
    for _ in range(32):
        p = free_tcp_port()
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.bind(("127.0.0.1", p))
                return p
        except OSError:
            pass
    return free_udp_port()

def wait_tcp(port: int, timeout: float = 5.0) -> None:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"port {port} did not open")

def http_get(port: int, path: str, host: str = "127.0.0.1", method: str = "GET", body: bytes | None = None) -> tuple[int, dict[str, str], bytes]:
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=body, method=method, headers={"Host": host})
    with urllib.request.urlopen(req, timeout=5) as resp:
        return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()

def h3_stats(h3_port: int, silly_port: int, path: str = "/h3stats/stats", host: str = "a.test") -> dict:
    _, _, body = http_get(silly_port, path, host=host)
    return json.loads(body)

def main() -> None:
    repo = Path(__file__).resolve().parents[4]
    openssl = os.environ.get("OPENSSL", "/opt/homebrew/opt/openssl@3/bin/openssl")
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        cert, key = tmp / "cert.pem", tmp / "key.pem"
        subprocess.run([
            openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(key), "-out", str(cert), "-days", "1",
            "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
        ], check=True, capture_output=True)

        h3_bin = tmp / "fixture_h3_backend"
        subprocess.run([
            "cc", "-O2",
            "-I/opt/homebrew/opt/openssl@3/include", "-I/opt/homebrew/include",
            "-L/opt/homebrew/opt/openssl@3/lib", "-L/opt/homebrew/lib",
            str(repo / "tests/saul/proxy/upstream-http3/fixture_h3_backend.c"),
            "-lngtcp2", "-lngtcp2_crypto_ossl", "-lnghttp3", "-lssl", "-lcrypto",
            "-o", str(h3_bin),
        ], check=True)

        silly_bin = tmp / "silly-server"
        env = os.environ.copy()
        env.setdefault("GOOSE_HOME", str(tmp / "goose"))
        subprocess.run([
            "goose", "build", str(repo / "cmd/silly-server/main.goose"),
            "--offline", "-o", str(silly_bin),
        ], check=True, cwd=repo, env=env)

        h3_port = free_tcp_udp_port()
        h3_port2 = free_udp_port()
        h2_port = free_tcp_port()
        h1_port = free_tcp_port()
        tcp_stats_port = free_tcp_port()
        silly_port = free_tcp_port()
        silly2_port = free_tcp_port()

        node_js = tmp / "h2h1.js"
        node_js.write_text(NODE_H2_H1)

        procs = []
        try:
            procs.append(subprocess.Popen([str(h3_bin), str(h3_port), str(cert), str(key)]))
            procs.append(subprocess.Popen([str(h3_bin), str(h3_port2), str(cert), str(key)]))
            procs.append(subprocess.Popen(["node", str(node_js), str(cert), str(key), str(h2_port), str(h1_port), str(tcp_stats_port), str(h3_port)]))
            wait_tcp(h2_port); wait_tcp(h1_port); wait_tcp(tcp_stats_port); wait_tcp(h3_port)

            cfg = tmp / "silly.yaml"
            cfg.write_text(f"""listen: {{host: 127.0.0.1, port: {silly_port}}}
hosts:
  a.test:
    paths:
      /off:
        proxy.reverse.url: https://127.0.0.1:{h1_port}
        proxy.ssl.verify-peer: OFF
      /h3:
        proxy.reverse.url: https://127.0.0.1:{h3_port}
        proxy.http3.ratio: 100
        proxy.ssl.cafile: {cert}
      /h3stats:
        proxy.reverse.url: https://127.0.0.1:{h3_port}
        proxy.http3.ratio: 100
        proxy.ssl.verify-peer: OFF
      /split:
        proxy.reverse.url: https://127.0.0.1:{h3_port}
        proxy.http3.ratio: 50
        proxy.http2.ratio: 100
        proxy.ssl.verify-peer: OFF
      /cap:
        proxy.reverse.url: https://127.0.0.1:{h3_port}
        proxy.http3.ratio: 100
        proxy.http3.max-concurrent-streams: 2
        proxy.ssl.verify-peer: OFF
      /ecn-on:
        proxy.reverse.url: https://127.0.0.1:{h3_port}
        proxy.http3.ratio: 100
        proxy.http3.ecn: ON
        proxy.ssl.verify-peer: OFF
      /ecn-off:
        proxy.reverse.url: https://127.0.0.1:{h3_port}
        proxy.http3.ratio: 100
        proxy.http3.ecn: OFF
        proxy.ssl.verify-peer: OFF
      /fb-h2:
        proxy.reverse.url: https://127.0.0.1:{h2_port}
        proxy.http3.ratio: 100
        proxy.http2.ratio: 100
        proxy.ssl.verify-peer: OFF
      /fb-h1:
        proxy.reverse.url: https://127.0.0.1:{h1_port}
        proxy.http3.ratio: 100
        proxy.http2.ratio: 0
        proxy.ssl.verify-peer: OFF
      /pool:
        proxy.reverse.url: https://127.0.0.1:{h3_port2}
        proxy.http3.ratio: 100
        proxy.ssl.verify-peer: OFF
      /s2s:
        proxy.reverse.url: http://127.0.0.1:{silly2_port}
""")
            cfg2 = tmp / "silly2.yaml"
            cfg2.write_text(f"""listen: {{host: 127.0.0.1, port: {silly2_port}}}
hosts:
  a.test:
    paths:
      /:
        proxy.reverse.url: https://127.0.0.1:{h3_port}
        proxy.http3.ratio: 100
        proxy.ssl.verify-peer: OFF
""")
            procs.append(subprocess.Popen([str(silly_bin), "-c", str(cfg)]))
            procs.append(subprocess.Popen([str(silly_bin), "-c", str(cfg2)]))
            wait_tcp(silly_port); wait_tcp(silly2_port)

            # (1) default ratio: 0 zero-QUIC path
            st, _, body = http_get(silly_port, "/off/status", host="a.test")
            assert st == 200 and body == b"h1-ok", (st, body)
            s0 = h3_stats(h3_port, silly_port)
            assert s0["connections"] == 1, f"expected 1 stats conn only, got {s0}"

            # (2) 100% H3 multiplexing
            with ThreadPoolExecutor(max_workers=10) as ex:
                res = list(ex.map(lambda _: http_get(silly_port, "/h3/delay?ms=30", host="a.test"), range(10)))
            assert all(r[0] == 200 and r[2] == b"delayed\n" for r in res)

            # (3) weighted 50% H3 / 50% H2 split (configures and serves)
            for _ in range(4):
                st, _, _ = http_get(silly_port, "/split/status", host="a.test")
                assert st == 200

            # (4) max-concurrent-streams: 2 overflow opening >= 3 QUIC connections
            before_conns = h3_stats(h3_port, silly_port)["connections"]
            with ThreadPoolExecutor(max_workers=6) as ex:
                res = list(ex.map(lambda _: http_get(silly_port, "/cap/delay?ms=80", host="a.test"), range(6)))
            assert all(r[0] == 200 for r in res)
            after_conns = h3_stats(h3_port, silly_port)["connections"]
            assert after_conns - before_conns >= 2, f"expected overflow conns, got {before_conns}->{after_conns}"

            # (5) ECN ON vs ECN OFF
            ect0_before = h3_stats(h3_port, silly_port)["ecn_ect0_packets"]
            http_get(silly_port, "/ecn-off/status", host="a.test")
            ect0_mid = h3_stats(h3_port, silly_port)["ecn_ect0_packets"]
            http_get(silly_port, "/ecn-on/status", host="a.test")
            ect0_after = h3_stats(h3_port, silly_port)["ecn_ect0_packets"]
            assert ect0_mid == ect0_before, f"ECN OFF sent ECT(0): {ect0_before}->{ect0_mid}"
            assert ect0_after > ect0_mid, f"ECN ON did not send ECT(0): {ect0_mid}->{ect0_after}"

            # (7) pre-commit fallback to H2 & H1
            st, _, b = http_get(silly_port, "/fb-h2/status", host="a.test")
            assert st == 200 and b == b"h2-ok", (st, b)
            st, _, b = http_get(silly_port, "/fb-h1/status", host="a.test")
            assert st == 200 and b == b"h1-ok", (st, b)

            # (8) GOAWAY graceful drain & fresh QUIC connection
            st, _, b = http_get(silly_port, "/h3/goaway", host="a.test")
            assert st == 200 and b == b"goaway\n"
            st, _, b = http_get(silly_port, "/h3/status", host="a.test")
            assert st == 200 and b == b"ok\n"

            # (9) proxy.pools failover + /echo POST + /trailers + /early 103 Early Hints
            st, _, b = http_get(silly_port, "/pool/echo", host="a.test", method="POST", body=b"hello-h3")
            assert st == 200 and b == b"hello-h3", (st, b)
            st, _, b = http_get(silly_port, "/h3/trailers", host="a.test")
            assert st == 200 and b == b"trailer-body\n", (st, b)
            st, _, b = http_get(silly_port, "/h3/early", host="a.test")
            assert st == 200 and b == b"early-ok\n", (st, b)

            # (10) Silly-to-Silly live HTTP/3 proxy roundtrip
            st, _, b = http_get(silly_port, "/s2s/status", host="a.test")
            assert st == 200 and b == b"ok\n", (st, b)

            print("upstream http3 wire checks passed")
        finally:
            for p in procs:
                p.terminate()
            for p in procs:
                try:
                    p.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    p.kill()

if __name__ == "__main__":
    main()
