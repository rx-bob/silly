import contextlib
import hashlib
import http.client
import json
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
            self.end_headers()
            self.wfile.write(f"{len(reply):x}\r\n".encode() + reply + b"\r\n0\r\nX-End: done\r\n\r\n")
        else:
            self.send_header("Content-Length", str(len(reply)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(reply)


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
        server.upload_started = threading.Event()
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join(5)


def config(port, first, second):
    return f"""listen: {{host: 127.0.0.1, port: {port}}}
max-connections: 3
error-log: site.log
proxy.pools:
  api:
    backends:
      - http://127.0.0.1:{first}/v1
      - url: http://127.0.0.1:{second}/other
        weight: 2
hosts:
  a.test:
    paths:
      /api:
        proxy.reverse.url: {{pool: api}}
      /mixed:
        - file.dir: files
        - proxy.reverse.url: {{pool: api}}
          header.set: 'X-Route: api'
      /:
        file.dir: files
  b.test:
    paths:
      /shared:
        proxy.reverse.url: {{pool: api}}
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
    ]
    for before, after in cases:
        path.write_text(good.replace(before, after, 1))
        result = subprocess.run([binary, "-t", "-c", path], cwd=site, capture_output=True, timeout=8)
        assert result.returncode != 0 and b"silly.conf:" in result.stderr, (before, result)
    bad = site / "pool.yml"
    bad.write_text("api:\n  backends: []\n")
    path.write_text(good[:good.index("proxy.pools:")] + "proxy.pools: !file pool.yml\n" + good[good.index("hosts:"):])
    result = subprocess.run([binary, "-t", "-c", path], cwd=site, capture_output=True, timeout=8)
    assert result.returncode != 0 and b"pool.yml:2:" in result.stderr and b"included from" in result.stderr, result
    path.write_text(good)
    subprocess.run([binary, "-t", "-c", path], cwd=site, check=True, capture_output=True, timeout=8)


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
    failover_route(port, first, second)
    assert request(port, "/offline/anything", raw=True)[0] == 502
    subprocess.run(["node", str(Path(__file__).with_name("wire.mjs")), str(port)],
                   check=True, timeout=10)


def managed_reload(port, site, path, process, good, first, second):
    payload = bytes(range(256)) * 320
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
    prior = (site / "site.log").read_text().count("candidate preparation or handoff failed")
    path.write_text(good.replace("{pool: api}", "{pool: unknown}"))
    process.send_signal(signal.SIGHUP)
    wait_until(lambda: (site / "site.log").read_text().count("candidate preparation or handoff failed") > prior, process)
    assert request(port, "/api/generation")["path"] == "/new/generation"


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
        if credentials:
            tls_worker(binary, site, path, port, good, credentials)
            path.write_text(good)
        with serve(binary, site, path, managed=True) as process:
            wait_until(lambda: request(port, "/hello", raw=True) == (200, b"file"), process)
            managed_reload(port, site, path, process, good, first, second)
    print("standalone named pools, inline routes, file fallback, HTTP/2 and managed upload reload passed")


if __name__ == "__main__":
    run(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve() if len(sys.argv) > 2 else None)
