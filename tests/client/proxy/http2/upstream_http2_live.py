#!/usr/bin/env python3
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.request

NODE_FIXTURE = r"""
const fs = require('fs');
const http = require('http');
const http2 = require('http2');
const https = require('https');

const [,, certPath, keyPath, sockPath, statePath] = process.argv;
const cert = fs.readFileSync(certPath);
const key = fs.readFileSync(keyPath);

const metrics = {
  h2Conns: 0,
  h2MaxActive: 0,
  h2Active: 0,
  peerCapConns: 0,
  peerCapMaxActive: 0,
  peerCapActive: 0,
  h2cConns: 0,
  unixH2cConns: 0,
  h2BReqs: 0,
};

function handleH2Stream(stream, headers, tag) {
  const path = headers[':path'] || '/';
  const method = headers[':method'] || 'GET';
  if (path === '/slow') {
    metrics.h2Active += 1;
    if (metrics.h2Active > metrics.h2MaxActive) metrics.h2MaxActive = metrics.h2Active;
    setTimeout(() => {
      metrics.h2Active -= 1;
      stream.respond({ ':status': 200, 'content-type': 'text/plain' });
      stream.end('slow-ok');
    }, 60);
    return;
  }
  if (path === '/rich' && method === 'POST') {
    const chunks = [];
    stream.on('data', (c) => chunks.push(c));
    stream.on('end', () => {
      stream.additionalHeaders({ ':status': 103, link: '</app.css>; rel=preload' });
      stream.respond({ ':status': 200, 'content-type': 'text/plain', 'server-timing': 'up;dur=1' }, { waitForTrailers: true });
      stream.once('wantTrailers', () => {
        stream.sendTrailers({ 'x-done': 'yes' });
      });
      stream.end('echo:' + Buffer.concat(chunks).toString());
    });
    return;
  }
  stream.respond({ ':status': 200, 'content-type': 'text/plain' });
  stream.end(tag);
}

const h2Server = http2.createSecureServer({ key, cert });
h2Server.on('connection', () => { metrics.h2Conns += 1; });
h2Server.on('stream', (stream, headers) => handleH2Stream(stream, headers, 'h2-ok'));

const h2BServer = http2.createSecureServer({ key, cert });
h2BServer.on('stream', (stream) => {
  metrics.h2BReqs += 1;
  stream.respond({ ':status': 200, 'content-type': 'text/plain' });
  stream.end('h2-b-ok');
});

const h2RatioServer = http2.createSecureServer({ key, cert, allowHTTP1: true }, (req, res) => {
  res.writeHead(200, { 'content-type': 'text/plain' });
  res.end('ratio-ok');
});

const peerCapServer = http2.createSecureServer({
  key,
  cert,
  settings: { maxConcurrentStreams: 2 },
});
peerCapServer.on('connection', () => { metrics.peerCapConns += 1; });
peerCapServer.on('session', (sess) => { sess._active = 0; });
peerCapServer.on('stream', (stream) => {
  const sess = stream.session;
  sess._active = (sess._active || 0) + 1;
  if (sess._active > metrics.peerCapMaxActive) {
    metrics.peerCapMaxActive = sess._active;
  }
  setTimeout(() => {
    sess._active -= 1;
    stream.respond({ ':status': 200, 'content-type': 'text/plain' });
    stream.end('peer-cap-ok');
  }, 60);
});

const h1TlsServer = https.createServer({ key, cert, ALPNProtocols: ['http/1.1'] }, (req, res) => {
  res.writeHead(200, { 'content-type': 'text/plain' });
  res.end('h1-tls-ok');
});

const h2cServer = http2.createServer();
h2cServer.on('connection', () => { metrics.h2cConns += 1; });
h2cServer.on('stream', (stream, headers) => handleH2Stream(stream, headers, 'h2c-ok'));

const unixH2cServer = http2.createServer();
unixH2cServer.on('connection', () => { metrics.unixH2cConns += 1; });
unixH2cServer.on('stream', (stream, headers) => handleH2Stream(stream, headers, 'unix-h2c-ok'));

const h1Server = http.createServer((req, res) => {
  res.writeHead(200, { 'content-type': 'text/plain' });
  res.end('h1-ok');
});

const controlServer = http.createServer((req, res) => {
  res.writeHead(200, { 'content-type': 'application/json' });
  res.end(JSON.stringify(metrics));
});

Promise.all([
  new Promise((r) => h2Server.listen(0, '127.0.0.1', r)),
  new Promise((r) => h2BServer.listen(0, '127.0.0.1', r)),
  new Promise((r) => h2RatioServer.listen(0, '127.0.0.1', r)),
  new Promise((r) => peerCapServer.listen(0, '127.0.0.1', r)),
  new Promise((r) => h1TlsServer.listen(0, '127.0.0.1', r)),
  new Promise((r) => h2cServer.listen(0, '127.0.0.1', r)),
  new Promise((r) => unixH2cServer.listen(sockPath, r)),
  new Promise((r) => h1Server.listen(0, '127.0.0.1', r)),
  new Promise((r) => controlServer.listen(0, '127.0.0.1', r)),
]).then(() => {
  fs.writeFileSync(statePath, JSON.stringify({
    h2Port: h2Server.address().port,
    h2BPort: h2BServer.address().port,
    h2RatioPort: h2RatioServer.address().port,
    peerCapPort: peerCapServer.address().port,
    h1TlsPort: h1TlsServer.address().port,
    h2cPort: h2cServer.address().port,
    h1Port: h1Server.address().port,
    controlPort: controlServer.address().port,
  }));
});
"""


def main():
    root = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../../.."))
    openssl = os.environ.get("OPENSSL", "openssl")
    with tempfile.TemporaryDirectory() as tmp:
        cert = os.path.join(tmp, "cert.pem")
        key = os.path.join(tmp, "key.pem")
        sock = os.path.join(tmp, "h2c.sock")
        state_path = os.path.join(tmp, "state.json")
        fixture_js = os.path.join(tmp, "fixture.js")
        with open(fixture_js, "w") as f:
            f.write(NODE_FIXTURE)
        subprocess.run([
            openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", key, "-out", cert, "-days", "1",
            "-subj", "/CN=127.0.0.1",
            "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost",
        ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        for mode_flag, mode_name in [("--debug", "debug"), ("-O2", "optimized")]:
            if os.path.exists(sock):
                os.unlink(sock)
            if os.path.exists(state_path):
                os.unlink(state_path)
            bin_path = os.path.join(tmp, f"upstream_http2_test_{mode_name}")
            subprocess.run([
                "goose", "build",
                os.path.join(root, "tests/client/proxy/http2/upstream_http2_test.goose"),
                "--offline", mode_flag, "-o", bin_path,
            ], cwd=root, check=True)

            proc = subprocess.Popen(["node", fixture_js, cert, key, sock, state_path])
            try:
                for _ in range(100):
                    if os.path.exists(state_path):
                        break
                    time.sleep(0.05)
                with open(state_path) as f:
                    st = json.load(f)
                args = [
                    bin_path,
                    cert,
                    f"https://127.0.0.1:{st['h2Port']}",
                    f"https://127.0.0.1:{st['h1TlsPort']}",
                    f"http://127.0.0.1:{st['h2cPort']}",
                    f"http://[unix:{sock}]/",
                    f"http://127.0.0.1:{st['h1Port']}",
                    f"https://127.0.0.1:{st['peerCapPort']}",
                    f"https://127.0.0.1:{st['h2BPort']}",
                    f"https://127.0.0.1:{st['h2Port']}/slow",
                    f"https://127.0.0.1:{st['h2Port']}/rich",
                    f"https://127.0.0.1:{st['h2RatioPort']}",
                ]
                subprocess.run(args, check=True)
                with urllib.request.urlopen(f"http://127.0.0.1:{st['controlPort']}/metrics") as resp:
                    metrics = json.loads(resp.read().decode())
                assert metrics["peerCapConns"] >= 2, metrics
                assert metrics["peerCapMaxActive"] <= 2, metrics
                assert metrics["h2cConns"] >= 1, metrics
                assert metrics["unixH2cConns"] >= 1, metrics
                assert metrics["h2BReqs"] >= 3, metrics
                print(f"upstream_http2_live ({mode_name}) passed: {metrics}")
            finally:
                proc.terminate()
                proc.wait(timeout=5)


if __name__ == "__main__":
    main()
