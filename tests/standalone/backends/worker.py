import contextlib
import hashlib
import http.client
import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time


class Origin(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass

    def do_GET(self):
        self.respond(b"")

    do_OPTIONS = do_GET
    do_HEAD = do_GET

    def do_POST(self):
        if self.path.endswith("/upload"):
            self.server.upload_started.set()
        if self.headers.get("Transfer-Encoding") == "chunked":
            body = bytearray()
            while True:
                size = int(self.rfile.readline().split(b";", 1)[0].strip(), 16)
                if not size:
                    assert self.rfile.readline() == b"\r\n"
                    break
                body.extend(self.rfile.read(size))
                assert self.rfile.read(2) == b"\r\n"
        else:
            body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        self.respond(body)

    def respond(self, body):
        result = {
            "origin": self.server.label, "method": self.command, "path": self.path,
            "port": self.client_address[1], "host": self.headers.get("Host"),
            "body": hashlib.sha256(body).hexdigest(),
        }
        self.server.requests.append(result)
        if self.path.endswith("/hints"):
            self.wfile.write(b"HTTP/1.1 103 Early Hints\r\nLink: </asset>\r\n\r\n")
        reply = json.dumps(result).encode()
        self.send_response(200)
        if self.path.endswith("/hints"):
            self.send_header("Transfer-Encoding", "chunked")
            self.send_header("Trailer", "X-End")
        else:
            self.send_header("Content-Length", str(len(reply)))
        if self.path.endswith("/close"):
            self.send_header("Connection", " keep-alive, cLoSe ")
        self.end_headers()
        if self.command != "HEAD":
            if self.path.endswith("/hints"):
                self.wfile.write(f"{len(reply):x}\r\n".encode() + reply + b"\r\n0\r\nX-End: done\r\n\r\n")
            else:
                self.wfile.write(reply)
        if self.path.endswith("/close"):
            self.close_connection = True

    def finish(self):
        try:
            super().finish()
        finally:
            if hasattr(self.server, "close_events"):
                self.server.close_events.append((self.client_address[1], self.path))


class OriginServer(ThreadingHTTPServer):
    accepts = 0

    def get_request(self):
        accepted = super().get_request()
        self.accepts += 1
        return accepted


@contextlib.contextmanager
def origin(label):
    with OriginServer(("127.0.0.1", 0), Origin) as server:
        server.label = label
        server.requests = []
        server.close_events = []
        server.upload_started = threading.Event()
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join(5)


def config(port, first, second):
    return f"""proxy.timeout.keepalive: 100
proxy.forward.close-connection: ON
listen: {{host: 127.0.0.1, port: {port}}}
max-connections: 3
error-log: site.log
proxy.pools:
  api:
    backends:
      - http://127.0.0.1:{first}/v1
      - url: http://127.0.0.1:{second}/other
        weight: 2
  close:
    backends: http://127.0.0.1:{first}/close
  single:
    backends: http://127.0.0.1:{first}/v1
  global_scope:
    backends: http://127.0.0.1:{first}/v1
  host_scope:
    backends: http://127.0.0.1:{first}/v1
  deadline:
    backends: http://127.0.0.1:{first}/v1
  sequence_scope:
    backends: http://127.0.0.1:{first}/v1
hosts:
  a.test:
    proxy.timeout.keepalive: 300
    proxy.forward.close-connection: OFF
    paths:
      /api:
        proxy.reverse.url: {{pool: api}}
        proxy.timeout.keepalive: 10000
      /close-on:
        proxy.reverse.url: {{pool: close}}
        proxy.forward.close-connection: ON
      /close-off:
        proxy.reverse.url: {{pool: close}}
      /inline:
        proxy.reverse.url: http://127.0.0.1:{second}/inline
        proxy.timeout.keepalive: 750
        proxy.forward.close-connection: ON
      /long-life:
        proxy.reverse.url: {{pool: single}}
      /short-life:
        proxy.reverse.url: {{pool: single}}
        proxy.timeout.keepalive: 0
      /short-release:
        proxy.reverse.url: {{pool: deadline}}
        proxy.timeout.keepalive: 50
      /long-acquire:
        proxy.reverse.url: {{pool: deadline}}
        proxy.timeout.keepalive: 2000
      /reload-idle:
        proxy.reverse.url: {{pool: single}}
        proxy.timeout.keepalive: 10000
      /host-life:
        proxy.reverse.url: {{pool: host_scope}}
      /mixed-life:
        - file.dir: files
        - proxy.reverse.url: {{pool: sequence_scope}}
          proxy.timeout.keepalive: 25
      /mixed-life-long:
        proxy.reverse.url: {{pool: sequence_scope}}
        proxy.timeout.keepalive: 2000
      /mixed-close:
        - file.dir: files
        - proxy.reverse.url: {{pool: close}}
          proxy.forward.close-connection: ON
      /mixed:
        - file.dir: files
        - proxy.reverse.url: {{pool: api}}
          header.set: 'X-Route: api'
      /:
        file.dir: files
  b.test:
    paths:
      /global-life:
        proxy.reverse.url: {{pool: global_scope}}
      /global-close:
        proxy.reverse.url: {{pool: close}}
      /global-off:
        proxy.reverse.url: {{pool: close}}
        proxy.forward.close-connection: OFF
      /shared:
        proxy.reverse.url: {{pool: api}}
        proxy.timeout.keepalive: 10000
      /scalar:
        proxy.reverse.url: http://127.0.0.1:{second}/scalar
      /seq:
        proxy.reverse.url: [http://127.0.0.1:{second}/seq]
      /map:
        proxy.reverse.url:
          backends: http://127.0.0.1:{second}/map
          balancer: least-conn
"""


def request(port, path, *, host="a.test", method="GET", body=None, raw=False):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        conn.request(method, path, body=body, headers={"Host": host})
        response = conn.getresponse()
        payload = response.read()
        if raw:
            return response.status, payload
        assert response.status == 200, (response.status, payload)
        return json.loads(payload)
    finally:
        conn.close()


def wait_until(check, process):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        assert process.poll() is None, process.returncode
        try:
            result = check()
            if result:
                return result
        except (OSError, http.client.HTTPException):
            pass
        time.sleep(0.025)
    raise AssertionError("timed out waiting for standalone worker")


@contextlib.contextmanager
def serve(binary, site, path, *, managed=False, env=None):
    command = [str(binary), "-c", str(path)]
    if managed:
        command.extend(["-m", "master"])
    with (site / "stderr.log").open("ab") as errors:
        process = subprocess.Popen(command, cwd=site, env=env, stdout=errors, stderr=errors)
        try:
            yield process
        finally:
            if process.poll() is None:
                process.send_signal(signal.SIGTERM)
            try:
                status = process.wait(12)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                raise
            assert status == 0, (status, (site / "stderr.log").read_text())


def setup(site):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    (site / "files").mkdir()
    (site / "files/hello").write_bytes(b"file")
    return port, site / "silly.conf"


def staged_proxy(binary, env=None):
    with tempfile.TemporaryDirectory() as temp, origin("stage") as app:
        site = Path(temp)
        port, path = setup(site)
        path.write_text(f"""listen: {{host: 127.0.0.1, port: {port}}}
proxy.pools:
  api:
    backends:
      - http://127.0.0.1:{app.server_port}/v1
      - url: http://127.0.0.1:{app.server_port}/other
        weight: 2
hosts:
  a.test:
    paths:
      /api:
        proxy.reverse.url: {{pool: api}}
""")
        with serve(binary, site, path, env=env) as process:
            result = wait_until(lambda: request(port, "/api/staged?tag=x%2By"), process)
            assert result["origin"] == "stage" and result["path"] == "/v1/staged?tag=x%2By", result


def config_checks(binary, site, path, good):
    cases = [
        ("weight: 2", "weight: 257"), ("weight: 2", "weight: 0"),
        ("least-conn", "quickest"), ("{pool: api}", "{pool: unknown}"),
        ("{pool: api}", "{pool: api, unknown: true}"),
        ("weight: 2", "unknown: true"), ("weight: 2", "weight: 1.5"),
        ("{pool: api}", "[]"), ("{pool: api}", "http:///missing"),
        ("{pool: api}", "[{url: http://127.0.0.1, weight: 1, typo: bad}]"),
        ("{pool: api}", "[" + ", ".join(["http://127.0.0.1"] * 65) + "]"),
        ("  api:\n", "".join(f"  extra-{i}: http://127.0.0.1\n" for i in range(64)) + "  api:\n"),
        ("  api:\n", "  api: http://127.0.0.1\n  api:\n"),
        ("        proxy.reverse.url: {pool: api}", "        proxy.reverse.url: {pool: api}\n        file.dir: files"),
        ("proxy.timeout.keepalive: 10000", "proxy.timeout.keepalive: -1"),
        ("proxy.timeout.keepalive: 10000", "proxy.timeout.keepalive: 2147483648"),
        ("proxy.timeout.keepalive: 10000", "proxy.timeout.keepalive: 1.5"),
        ("proxy.timeout.keepalive: 10000", "proxy.timeout.keepalive: [1]"),
        ("proxy.timeout.keepalive: 10000", "proxy.timeout.keepaliv: 10000"),
        ("proxy.forward.close-connection: OFF", "proxy.forward.close-connection: maybe"),
        ("proxy.forward.close-connection: OFF", "proxy.forward.close-connection: [ON]"),
        ("proxy.forward.close-connection: OFF", "proxy.forward.close-conection: OFF"),
    ]
    for before, after in cases:
        path.write_text(good.replace(before, after, 1))
        result = subprocess.run([binary, "-t", "-c", path], cwd=site, capture_output=True, timeout=8)
        assert result.returncode != 0 and re.search(rb"silly.conf:\d+:\d+:", result.stderr), (before, result)
    bad = site / "pool.yml"
    bad.write_text("api:\n  backends: []\n")
    path.write_text(good[:good.index("proxy.pools:")] + "proxy.pools: !file pool.yml\n" + good[good.index("hosts:"):])
    result = subprocess.run([binary, "-t", "-c", path], cwd=site, capture_output=True, timeout=8)
    assert result.returncode != 0 and b"pool.yml:2:" in result.stderr and b"included from" in result.stderr, result
    path.write_text(good)
    subprocess.run([binary, "-t", "-c", path], cwd=site, check=True, capture_output=True, timeout=8)
    scoped = good.replace(
        "proxy.timeout.keepalive: 100\nproxy.forward.close-connection: ON\n",
        "proxy.timeout.keepalive: 1000\nproxy.forward.close-connection: oFf\n",
        1,
    ).replace(
        "      /api:\n        proxy.reverse.url: {pool: api}\n        proxy.timeout.keepalive: 10000\n",
        "      /api:\n        proxy.reverse.url: {pool: api}\n"
        "        proxy.timeout.keepalive: 0\n        proxy.forward.close-connection: off\n",
        1,
    ).replace(
        "        - proxy.reverse.url: {pool: api}\n          header.set:",
        "        - proxy.reverse.url: {pool: api}\n"
        "          proxy.timeout.keepalive: 25\n          proxy.forward.close-connection: ON\n"
        "          header.set:",
        1,
    )
    path.write_text(scoped)
    subprocess.run([binary, "-t", "-c", path], cwd=site, check=True, capture_output=True, timeout=8)
    path.write_text(good)


def failover_route(port, first, second):
    payload = bytes(range(251)) * 277
    recovered = request(port, "/failover/recovered", method="POST", body=payload)
    assert recovered["origin"] == "new" and recovered["body"] == hashlib.sha256(payload).hexdigest(), recovered
    again = request(port, "/failover/next")
    assert again["port"] == recovered["port"] and again["path"] == "/survivor/next", again
    assert [r["path"] for r in first.requests + second.requests if r["path"].endswith("/recovered")] == ["/survivor/recovered"]


def worker_routes(port, first, second):
    one = request(port, "/api/who?x=1&x=%2B", host="a.test")
    two = request(port, "/shared/who", host="b.test")
    assert (one["origin"], one["path"]) == ("old", "/v1/who?x=1&x=%2B"), one
    assert (two["origin"], two["port"]) == ("old", one["port"]), (one, two)
    assert one["host"] == f"127.0.0.1:{first.server_port}"
    for name in ("scalar", "seq", "map"):
        inline = request(port, f"/{name}/test", host="b.test")
        assert inline["path"] == f"/{name}/test" and inline["origin"] == "new", inline
    inline = request(port, "/inline/test", host="a.test")
    assert inline["path"] == "/inline/test" and inline["origin"] == "new", inline
    assert request(port, "/mixed/hello", raw=True) == (200, b"file")
    assert request(port, "/mixed/hello", method="HEAD", raw=True) == (200, b"")
    assert request(port, "/api/head", method="HEAD", raw=True) == (200, b"")
    assert one["port"] == request(port, "/api/empty?")["port"]
    assert first.requests[-1]["path"] == "/v1/empty?"
    assert request(port, "/mixed/hello", body=b"", raw=True) == (200, b"file")
    assert request(port, "/hello", method="POST", body=b"unserved", raw=True)[0] == 405
    fallback = request(port, "/mixed/missing")
    assert fallback["path"].endswith("/missing"), fallback
    payload = bytes(range(256)) * 273
    uploaded = request(port, "/mixed/upload-data", method="POST", body=payload)
    assert uploaded["method"] == "POST" and uploaded["body"] == hashlib.sha256(payload).hexdigest()
    assert request(port, "/api/opts", method="OPTIONS")["method"] == "OPTIONS"
    sequence_first = request(port, "/mixed-life/sequence-first")
    time.sleep(0.1)
    sequence_second = request(port, "/mixed-life-long/sequence-second")
    assert sequence_first["port"] != sequence_second["port"], (
        "ordered proxy action did not retain its own 25 ms deadline", sequence_first, sequence_second
    )
    h1_close_policy(port, first)
    failover_route(port, first, second)
    assert request(port, "/offline/anything", raw=True)[0] == 502
    subprocess.run(["node", str(Path(__file__).with_name("wire.mjs")), str(port)],
                   check=True, timeout=10)


def h1_close_policy(port, first_origin):
    accepts = first_origin.accepts
    first = request(port, "/long-life/alias-first")
    second = request(port, "/short-life/alias-second")
    assert first["origin"] == second["origin"] == "old", (first, second)
    assert first_origin.accepts == accepts + 2, (
        "zero-lifetime alias reused a connection or failed to reach the origin", accepts, first_origin.accepts, first, second
    )

    accepts = first_origin.accepts
    request(port, "/short-release/release")
    time.sleep(0.15)
    request(port, "/long-acquire/acquire")
    assert first_origin.accepts == accepts + 2, (
        "long acquiring route extended the short releasing route's expiry", accepts, first_origin.accepts
    )

    accepts = first_origin.accepts
    request(port, "/global-life/first", host="b.test")
    time.sleep(0.15)
    request(port, "/global-life/second", host="b.test")
    assert first_origin.accepts == accepts + 2, (
        "global keepalive lifetime was not compiled into the host action", accepts, first_origin.accepts
    )

    accepts = first_origin.accepts
    request(port, "/host-life/first")
    time.sleep(0.1)
    request(port, "/host-life/second")
    assert first_origin.accepts == accepts + 1, (
        "host keepalive lifetime did not override the shorter global lifetime", accepts, first_origin.accepts
    )

    off = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        off.request("GET", "/close-on/keep", headers={"Host": "a.test"})
        response = off.getresponse()
        assert response.status == 200 and json.loads(response.read())["path"].endswith("/close/keep")
        assert response.getheader("Connection", "").lower() != "close"
        original_socket = off.sock
        off.request("GET", "/close-off", headers={"Host": "a.test"})
        response = off.getresponse()
        assert response.status == 200 and json.loads(response.read())["path"].endswith("/close")
        assert off.sock is original_socket, "OFF closed a reusable HTTP/1 frontend"
        off.request("GET", "/close-off/keep", headers={"Host": "a.test"})
        response = off.getresponse()
        assert response.status == 200 and json.loads(response.read())["path"].endswith("/close/keep")
        assert off.sock is original_socket, "OFF inherited ON from a sibling route"
    finally:
        off.close()

    with socket.create_connection(("127.0.0.1", port), timeout=3) as raw:
        raw.settimeout(3)
        raw.sendall(b"GET /close-on HTTP/1.1\r\nHost: a.test\r\nConnection: keep-alive\r\n\r\n")
        response = http.client.HTTPResponse(raw)
        response.begin()
        assert response.status == 200, response.status
        assert response.getheader("Connection", "").lower() == "close", response.getheaders()
        body = response.read()
        assert json.loads(body)["path"].endswith("/close"), body
        assert raw.recv(1) == b"", "ON did not close the HTTP/1 frontend after its response"

    with socket.create_connection(("127.0.0.1", port), timeout=3) as raw:
        raw.settimeout(3)
        raw.sendall(b"GET /global-close HTTP/1.1\r\nHost: b.test\r\nConnection: keep-alive\r\n\r\n")
        response = http.client.HTTPResponse(raw)
        response.begin()
        assert response.status == 200 and response.getheader("Connection", "").lower() == "close"
        assert json.loads(response.read())["path"].endswith("/close")
        assert raw.recv(1) == b"", "global ON was not inherited by the host action"

    global_off = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        global_off.request("GET", "/global-off", headers={"Host": "b.test"})
        response = global_off.getresponse()
        assert response.status == 200 and json.loads(response.read())["path"].endswith("/close")
        assert response.getheader("Connection", "").lower() != "close"
        original_socket = global_off.sock
        global_off.request("GET", "/global-off/keep", headers={"Host": "b.test"})
        response = global_off.getresponse()
        assert response.status == 200 and json.loads(response.read())["path"].endswith("/close/keep")
        assert global_off.sock is original_socket, "explicit path OFF did not override global ON"
    finally:
        global_off.close()

    with socket.create_connection(("127.0.0.1", port), timeout=3) as raw:
        raw.settimeout(3)
        raw.sendall(b"POST /mixed-close HTTP/1.1\r\nHost: a.test\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n")
        response = http.client.HTTPResponse(raw)
        response.begin()
        assert response.status == 200 and response.getheader("Connection", "").lower() == "close"
        assert json.loads(response.read())["path"].endswith("/close")
        assert raw.recv(1) == b"", "file-first proxy action did not apply its own close policy"


def managed_reload(port, site, path, process, good, first, second):
    payload = bytes(range(256)) * 320
    retained = request(port, "/reload-idle/reload-retained")
    assert retained["origin"] == "old", retained
    idle_close = (retained["port"], "/v1/reload-retained")
    assert idle_close not in first.close_events, (idle_close, first.close_events)
    old = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        old.putrequest("POST", "/api/upload", skip_host=True)
        old.putheader("Host", "a.test")
        old.putheader("Content-Length", str(len(payload)))
        old.endheaders(payload[:4096])
        assert first.upload_started.wait(5)
        path.write_text(good.replace(f"{first.server_port}/v1", f"{second.server_port}/new"))
        process.send_signal(signal.SIGHUP)
        wait_until(lambda: request(port, "/api/generation")["path"] == "/new/generation", process)
        old.send(payload[4096:])
        response = old.getresponse()
        answer = json.loads(response.read())
        assert response.status == 200 and answer["body"] == hashlib.sha256(payload).hexdigest(), answer
        assert [x["path"] for x in first.requests + second.requests if x["path"].endswith("/upload")] == ["/v1/upload"]
    finally:
        old.close()
    wait_until(lambda: idle_close in first.close_events, process)
    prior = (site / "site.log").read_text().count("candidate preparation or handoff failed")
    path.write_text(good.replace("{pool: api}", "{pool: unknown}"))
    process.send_signal(signal.SIGHUP)
    wait_until(lambda: (site / "site.log").read_text().count("candidate preparation or handoff failed") > prior, process)
    assert request(port, "/api/generation")["path"] == "/new/generation"


@contextlib.contextmanager
def tls_origin(label, credentials):
    with OriginServer(("127.0.0.1", 0), Origin) as server:
        server.label = label
        server.requests = []
        server.close_events = []
        server.upload_started = threading.Event()
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=str(credentials / "server.pem"), keyfile=str(credentials / "server.key"))
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()


def upstream_tls_worker(binary, credentials):
    ca = credentials / "ca.pem"
    with tempfile.TemporaryDirectory() as temp, tls_origin("tls-up", credentials) as up:
        site = Path(temp)
        port, path = setup(site)
        path.write_text(f"""listen: {{host: 127.0.0.1, port: {port}}}
hosts:
  a.test:
    paths:
      /default:
        proxy.reverse.url: https://localhost:{up.server_port}
      /trusted:
        proxy.reverse.url: https://localhost:{up.server_port}
        proxy.ssl.cafile: {ca}
        proxy.timeout.keepalive: 0
        proxy.ssl.session-cache: ON
      /skip:
        proxy.reverse.url: https://localhost:{up.server_port}
        proxy.ssl.verify-peer: OFF
        proxy.ssl.session-cache: OFF
""")
        with serve(binary, site, path) as process:
            wait_until(lambda: request(port, "/trusted", raw=True)[0] == 200, process)
            status_def, _ = request(port, "/default", raw=True)
            assert status_def == 502, f"expected 502 on untrusted upstream, got {status_def}"
            for _ in range(3):
                status_ok, _ = request(port, "/trusted", raw=True)
                assert status_ok == 200, f"expected 200 on trusted cafile, got {status_ok}"
            status_skip, _ = request(port, "/skip", raw=True)
            assert status_skip == 200, f"expected 200 on verify-peer OFF, got {status_skip}"


def upstream_http2_worker(binary, credentials):
    ca = credentials / "ca.pem"
    server_cert = credentials / "server.pem"
    server_key = credentials / "server.key"
    h2_fixture = r"""
const fs = require('fs');
const http = require('http');
const http2 = require('http2');
const https = require('https');
const [,, certPath, keyPath, statePath] = process.argv;
const cert = fs.readFileSync(certPath);
const key = fs.readFileSync(keyPath);
const stats = { h2Max: 0, h2cReqs: 0, h2Reqs: 0 };
const h2 = http2.createSecureServer({ key, cert });
h2.on('session', (sess) => { sess._active = 0; });
h2.on('stream', (stream, headers) => {
  const path = headers[':path'] || '/';
  stats.h2Reqs += 1;
  if (path === '/slow') {
    const sess = stream.session;
    sess._active = (sess._active || 0) + 1;
    if (sess._active > stats.h2Max) stats.h2Max = sess._active;
    setTimeout(() => {
      sess._active -= 1;
      stream.respond({ ':status': 200, 'content-type': 'text/plain' });
      stream.end('h2-slow');
    }, 60);
    return;
  }
  if (path === '/rich') {
    stream.additionalHeaders({ ':status': 103, link: '</app.css>; rel=preload' });
    stream.respond({ ':status': 200, 'content-type': 'text/plain', 'server-timing': 'up;dur=2' }, { waitForTrailers: true });
    stream.once('wantTrailers', () => stream.sendTrailers({ 'x-up-trailer': 'ok' }));
    stream.end('h2-rich');
    return;
  }
  stream.respond({ ':status': 200, 'content-type': 'text/plain' });
  stream.end('h2-ok');
});
const h1Tls = https.createServer({ key, cert, ALPNProtocols: ['http/1.1'] }, (req, res) => {
  res.writeHead(200, { 'content-type': 'text/plain' });
  res.end('h1-tls');
});
const h2c = http2.createServer();
h2c.on('stream', (stream) => {
  stats.h2cReqs += 1;
  stream.respond({ ':status': 200, 'content-type': 'text/plain' });
  stream.end('h2c-ok');
});
const h1 = http.createServer((req, res) => {
  res.writeHead(200, { 'content-type': 'text/plain' });
  res.end('h1-plain');
});
const ctrl = http.createServer((req, res) => {
  res.writeHead(200, { 'content-type': 'application/json' });
  res.end(JSON.stringify(stats));
});
Promise.all([
  new Promise((r) => h2.listen(0, '127.0.0.1', r)),
  new Promise((r) => h1Tls.listen(0, '127.0.0.1', r)),
  new Promise((r) => h2c.listen(0, '127.0.0.1', r)),
  new Promise((r) => h1.listen(0, '127.0.0.1', r)),
  new Promise((r) => ctrl.listen(0, '127.0.0.1', r)),
]).then(() => {
  fs.writeFileSync(statePath, JSON.stringify({
    h2: h2.address().port,
    h1Tls: h1Tls.address().port,
    h2c: h2c.address().port,
    h1: h1.address().port,
    ctrl: ctrl.address().port,
  }));
});
"""
    with tempfile.TemporaryDirectory() as temp:
        site = Path(temp)
        fixture_js = site / "h2_fixture.js"
        state_path = site / "state.json"
        fixture_js.write_text(h2_fixture)
        proc = subprocess.Popen(["node", str(fixture_js), str(server_cert), str(server_key), str(state_path)])
        try:
            wait_until(lambda: state_path.exists(), proc)
            ports = json.loads(state_path.read_text())
            port, path = setup(site)
            path.write_text(f"""listen:
  host: 127.0.0.1
  port: {port}
proxy.ssl.cafile: {ca}
proxy.http2.ratio: 100
proxy.http2.max-concurrent-streams: 2
hosts:
  default:
    paths:
      /h2:
        proxy.reverse.url: https://localhost:{ports['h2']}
      /alpn:
        proxy.reverse.url: https://localhost:{ports['h1Tls']}
      /h2c:
        proxy.reverse.url: http://127.0.0.1:{ports['h2c']}
        proxy.http2.force-cleartext: ON
      /bad-h2c:
        proxy.reverse.url: http://127.0.0.1:{ports['h1']}
        proxy.http2.force-cleartext: ON
""")
            with serve(binary, site, path) as process:
                wait_until(lambda: request(port, "/h2", raw=True) == (200, b"h2-ok"), process)
                assert request(port, "/alpn", raw=True) == (200, b"h1-tls")
                assert request(port, "/h2c", raw=True) == (200, b"h2c-ok")
                assert request(port, "/bad-h2c", raw=True)[0] == 502
                assert request(port, "/h2/rich", raw=True) == (200, b"h2-rich")
                results = []
                threads = [threading.Thread(target=lambda: results.append(request(port, "/h2/slow", raw=True))) for _ in range(4)]
                for t in threads:
                    t.start()
                for t in threads:
                    t.join(timeout=10)
                assert results == [(200, b"h2-slow")] * 4, results
                _, raw_stats = request(ports["ctrl"], "/", raw=True)
                st = json.loads(raw_stats.decode())
                assert st["h2Max"] <= 2, st
                assert st["h2cReqs"] >= 1, st
        finally:
            proc.terminate()
            proc.wait(timeout=5)


def tls_worker(binary, site, path, port, good, credentials):
    ca = credentials / "ca.pem"
    listen = f"port: {port}"
    tls = f"ssl: {{certificate-file: {credentials / 'server.pem'}, key-file: {credentials / 'server.key'}}}"
    path.write_text(good.replace(listen, listen + ", " + tls, 1))
    with serve(binary, site, path) as process:
        def ready():
            context = ssl.create_default_context(cafile=str(ca))
            with socket.create_connection(("127.0.0.1", port), timeout=2) as raw:
                with context.wrap_socket(raw, server_hostname="localhost"):
                    return True
        wait_until(ready, process)
        subprocess.run(["node", str(Path(__file__).with_name("wire.mjs")), str(port), str(ca)],
                       check=True, timeout=10)


def upstream_expect_worker(binary):
    records = []
    stop_event = threading.Event()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(16)
    srv.settimeout(0.1)
    backend_port = srv.getsockname()[1]

    def handle(conn):
        conn.settimeout(3.0)
        try:
            buf = bytearray()
            while b"\r\n\r\n" not in buf:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                buf.extend(chunk)
            end = buf.find(b"\r\n\r\n") + 4
            head, leftover = bytes(buf[:end]), bytes(buf[end:])
            lines = head.decode("latin1").split("\r\n")
            method, path = lines[0].split(" ")[:2]
            hdrs = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    hdrs[k.strip().lower()] = v.strip()
            if path == "/reject":
                assert hdrs.get("expect", "").lower() == "100-continue", hdrs
                conn.sendall(b"HTTP/1.1 413 Payload Too Large\r\nConnection: close\r\nContent-Length: 3\r\n\r\nbig")
                records.append((path, len(leftover), 413))
            elif path == "/upload":
                assert hdrs.get("expect", "").lower() == "100-continue", hdrs
                pre = len(leftover)
                conn.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")
                body = bytearray(leftover)
                while b"0\r\n\r\n" not in body:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    body.extend(chunk)
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                records.append((path, pre, 200))
            elif path == "/get":
                assert "expect" not in hdrs, hdrs
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                records.append((path, 0, 200))
        finally:
            conn.close()

    def serve_loop():
        while not stop_event.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=handle, args=(conn,), daemon=True).start()

    t = threading.Thread(target=serve_loop, daemon=True)
    t.start()
    try:
        with tempfile.TemporaryDirectory() as temp:
            site = Path(temp)
            port, path = setup(site)
            path.write_text(
                f"listen: {{host: 127.0.0.1, port: {port}}}\n"
                f"hosts:\n"
                f"  \"127.0.0.1:{port}\":\n"
                f"    paths:\n"
                f"      /:\n"
                f"        proxy.expect: ON\n"
                f"        proxy.reverse.url: http://127.0.0.1:{backend_port}\n"
            )
            with serve(binary, site, path) as process:
                wait_until(lambda: request(port, "/get", raw=True) == (200, b"ok"), process)
                conn1 = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                conn1.request("POST", "/reject", body=b"should-not-arrive", headers={"Content-Length": "17"})
                r1 = conn1.getresponse()
                assert r1.status == 413 and r1.read() == b"big"
                conn1.close()

                conn2 = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                conn2.request("POST", "/upload", body=b"hello-expect", headers={"Content-Length": "12"})
                r2 = conn2.getresponse()
                assert r2.status == 200 and r2.read() == b"ok"
                conn2.close()
        assert ("/reject", 0, 413) in records, records
        assert ("/upload", 0, 200) in records, records
        assert ("/get", 0, 200) in records, records
    finally:
        stop_event.set()
        srv.close()
        t.join(timeout=2)


def run(binary, credentials=None):
    staged_proxy(binary)
    with tempfile.TemporaryDirectory() as temp, origin("old") as first, origin("new") as second:
        site = Path(temp)
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1", 0))
            unavailable = reserve.getsockname()
            port, path = setup(site)
        try:
            with socket.create_connection(unavailable, timeout=1):
                raise AssertionError("expected a refused loopback origin")
        except ConnectionRefusedError:
            pass
        recovery = f"""      /offline:
        proxy.reverse.url: http://127.0.0.1:{unavailable[1]}/down
      /failover:
        proxy.reverse.url:
          - http://127.0.0.1:{unavailable[1]}/unavailable
          - http://127.0.0.1:{second.server_port}/survivor
"""
        good = config(port, first.server_port, second.server_port).replace("      /mixed:", recovery + "      /mixed:")
        config_checks(binary, site, path, good)
        assert first.accepts == second.accepts == 0
        with serve(binary, site, path) as process:
            wait_until(lambda: request(port, "/hello", raw=True) == (200, b"file"), process)
            worker_routes(port, first, second)
        upstream_expect_worker(binary)
        if credentials:
            tls_worker(binary, site, path, port, good, credentials)
            upstream_tls_worker(binary, credentials)
            upstream_http2_worker(binary, credentials)
            path.write_text(good)
        with serve(binary, site, path, managed=True) as process:
            wait_until(lambda: request(port, "/hello", raw=True) == (200, b"file"), process)
            managed_reload(port, site, path, process, good, first, second)
    print("standalone named pools, inline routes, file fallback, HTTP/2 and managed upload reload passed")


if __name__ == "__main__":
    run(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve() if len(sys.argv) > 2 else None)
