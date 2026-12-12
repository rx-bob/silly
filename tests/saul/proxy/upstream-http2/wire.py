#!/usr/bin/env python3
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

NODE_WIRE_FIXTURE = r"""
const fs = require('fs');
const http = require('http');
const http2 = require('http2');
const https = require('https');

const [,, certPath, keyPath, statePath] = process.argv;
const cert = fs.readFileSync(certPath);
const key = fs.readFileSync(keyPath);

const metrics = {
  h2Conns: 0,
  h2MaxActive: 0,
  h2Active: 0,
  h1FallbackReqs: 0,
  capConns: 0,
  capMaxActive: 0,
  h2cConns: 0,
  h2cH1Reqs: 0,
};

function handleSlow(stream, trackGlobal) {
  const sess = stream.session;
  sess._active = (sess._active || 0) + 1;
  if (trackGlobal) {
    metrics.h2Active += 1;
    if (metrics.h2Active > metrics.h2MaxActive) metrics.h2MaxActive = metrics.h2Active;
  } else {
    if (sess._active > metrics.capMaxActive) metrics.capMaxActive = sess._active;
  }
  setTimeout(() => {
    sess._active -= 1;
    if (trackGlobal) metrics.h2Active -= 1;
    stream.respond({ ':status': 200, 'content-type': 'text/plain' });
    stream.end('ok');
  }, 60);
}

const h2Tls = http2.createSecureServer({ key, cert });
h2Tls.on('connection', () => { metrics.h2Conns += 1; });
h2Tls.on('stream', (stream, headers) => {
  if (headers[':path'] === '/slow') {
    handleSlow(stream, true);
  } else {
    stream.respond({ ':status': 200, 'content-type': 'text/plain' });
    stream.end('h2-ok');
  }
});

const h1Tls = https.createServer({ key, cert, ALPNProtocols: ['http/1.1'] }, (req, res) => {
  metrics.h1FallbackReqs += 1;
  res.writeHead(200, { 'content-type': 'text/plain' });
  res.end('h1-ok');
});

const h2Cap = http2.createSecureServer({ key, cert });
h2Cap.on('connection', () => { metrics.capConns += 1; });
h2Cap.on('stream', (stream) => handleSlow(stream, false));

const h2cSrv = http2.createServer();
h2cSrv.on('connection', () => { metrics.h2cConns += 1; });
h2cSrv.on('stream', (stream) => {
  stream.respond({ ':status': 200, 'content-type': 'text/plain' });
  stream.end('h2c-ok');
});

const h1Plain = http.createServer((req, res) => {
  metrics.h2cH1Reqs += 1;
  res.writeHead(200, { 'content-type': 'text/plain' });
  res.end('h1-plain-ok');
});

Promise.all([
  new Promise((r) => h2Tls.listen(0, '127.0.0.1', r)),
  new Promise((r) => h1Tls.listen(0, '127.0.0.1', r)),
  new Promise((r) => h2Cap.listen(0, '127.0.0.1', r)),
  new Promise((r) => h2cSrv.listen(0, '127.0.0.1', r)),
  new Promise((r) => h1Plain.listen(0, '127.0.0.1', r)),
]).then(() => {
  fs.writeFileSync(statePath, JSON.stringify({
    h2TlsPort: h2Tls.address().port,
    h1TlsPort: h1Tls.address().port,
    h2CapPort: h2Cap.address().port,
    h2cPort: h2cSrv.address().port,
    h1PlainPort: h1Plain.address().port,
  }));
});

process.on('SIGTERM', () => {
  fs.writeFileSync(statePath + '.metrics', JSON.stringify(metrics));
  process.exit(0);
});
process.on('SIGINT', () => {
  fs.writeFileSync(statePath + '.metrics', JSON.stringify(metrics));
  process.exit(0);
});
"""


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port: int, proc: subprocess.Popen, timeout: float = 10.0) -> None:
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


def get(url: str) -> str:
    req = urllib.request.Request(url, headers={"Host": "a.test"})
    with urllib.request.urlopen(req, timeout=5) as resp:
        assert resp.status == 200, f"unexpected status {resp.status} for {url}"
        return resp.read().decode("utf-8")


def main() -> None:
    binary = Path(sys.argv[1]).resolve()
    openssl_bin = os.environ.get("OPENSSL", "openssl")

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        cert = tmp / "srv.pem"
        key = tmp / "srv.key"
        subprocess.run(
            [openssl_bin, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
             "-keyout", str(key), "-out", str(cert), "-days", "1",
             "-subj", "/CN=127.0.0.1",
             "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost"],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )

        node_script = tmp / "fixture.js"
        state_path = tmp / "state.json"
        node_script.write_text(NODE_WIRE_FIXTURE)
        node_proc = subprocess.Popen(["node", str(node_script), str(cert), str(key), str(state_path)])
        try:
            deadline = time.monotonic() + 10.0
            while not state_path.exists() and time.monotonic() < deadline:
                time.sleep(0.05)
            ports = json.loads(state_path.read_text())

            proxy_port = free_port()
            silly_conf = tmp / "silly.yaml"
            silly_conf.write_text(f"""listen: {{host: 127.0.0.1, port: {proxy_port}}}
hosts:
  a.test:
    paths:
      /default:
        proxy.reverse.url: https://127.0.0.1:{ports['h1TlsPort']}
        proxy.ssl.cafile: {cert}
      /mux:
        proxy.reverse.url: https://127.0.0.1:{ports['h2TlsPort']}
        proxy.ssl.cafile: {cert}
        proxy.http2.ratio: 100
      /mux-skip:
        proxy.reverse.url: https://127.0.0.1:{ports['h2TlsPort']}
        proxy.ssl.verify-peer: OFF
        proxy.http2.ratio: 100
      /cap2:
        proxy.reverse.url: https://127.0.0.1:{ports['h2CapPort']}
        proxy.ssl.cafile: {cert}
        proxy.http2.ratio: 100
        proxy.http2.max-concurrent-streams: 2
      /h2c:
        proxy.reverse.url: http://127.0.0.1:{ports['h2cPort']}
        proxy.http2.ratio: 100
        proxy.http2.force-cleartext: ON
      /h1-partial:
        proxy.reverse.url: http://127.0.0.1:{ports['h1PlainPort']}
        proxy.http2.ratio: 50
        proxy.http2.force-cleartext: ON
""")
            silly_proc = subprocess.Popen(
                [str(binary), "-c", str(silly_conf)],
                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
            )
            try:
                wait_port(proxy_port, silly_proc)
                base = f"http://127.0.0.1:{proxy_port}"

                assert get(f"{base}/default/a") == "h1-ok"
                with ThreadPoolExecutor(max_workers=4) as pool:
                    res = list(pool.map(lambda _: get(f"{base}/mux/slow"), range(4)))
                assert res == ["ok"] * 4
                assert get(f"{base}/mux-skip/a") == "h2-ok"
                with ThreadPoolExecutor(max_workers=4) as pool:
                    res = list(pool.map(lambda _: get(f"{base}/cap2/slow"), range(4)))
                assert res == ["ok"] * 4
                assert get(f"{base}/h2c/a") == "h2c-ok"
                assert get(f"{base}/h1-partial/a") == "h1-plain-ok"
            finally:
                silly_proc.terminate()
                silly_proc.wait(timeout=5)
        finally:
            node_proc.terminate()
            node_proc.wait(timeout=5)

        metrics = json.loads(Path(str(state_path) + ".metrics").read_text())
        assert metrics["h1FallbackReqs"] == 1, metrics
        assert metrics["h2Conns"] == 2, metrics
        assert metrics["h2MaxActive"] >= 2, metrics
        assert metrics["capConns"] == 2, metrics
        assert metrics["capMaxActive"] <= 2, metrics
        assert metrics["h2cConns"] == 1, metrics
        assert metrics["h2cH1Reqs"] == 1, metrics
        print("upstream http2 wire verification passed:", metrics)


if __name__ == "__main__":
    main()
