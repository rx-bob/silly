#!/usr/bin/env python3
"""Live wire.py for silly-server proxy.expect: ON | OFF over H1 and H2."""

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path


NODE_H2_SCRIPT = r"""
const fs = require("fs");
const http2 = require("http2");

const [certPath, keyPath, readyPath] = process.argv.slice(2);
const records = { h2: [], h2c: [] };
const sessions = { h2: new Set(), h2c: new Set() };

function attach(server, tag) {
  server.on("session", (sess) => { sessions[tag].add(sess); });
  server.on("stream", (stream, headers) => {
    stream.on("error", () => {});
    const path = headers[":path"] || "/";
    const expect = headers["expect"] || "";
    let dataBytes = 0;
    stream.on("data", (c) => { dataBytes += c.length; });
    if (path.endsWith("/early413")) {
      stream.respond({ ":status": 413, "content-type": "text/plain" });
      stream.end("too-large-h2");
      records[tag].push({ path, expect, dataBytes });
      return;
    }
    stream.on("end", () => {
      records[tag].push({ path, expect, dataBytes });
      stream.respond({ ":status": 200, "content-type": "text/plain" });
      stream.end("ok-h2");
    });
  });
}

const h2 = http2.createSecureServer({
  cert: fs.readFileSync(certPath),
  key: fs.readFileSync(keyPath),
});
attach(h2, "h2");
const h2c = http2.createServer();
attach(h2c, "h2c");

h2.listen(0, "127.0.0.1", () => {
  h2c.listen(0, "127.0.0.1", () => {
    fs.writeFileSync(readyPath, JSON.stringify({
      h2: h2.address().port,
      h2c: h2c.address().port,
    }));
  });
});

process.on("SIGTERM", () => {
  fs.writeFileSync(readyPath + ".records.json", JSON.stringify({
    h2: records.h2,
    h2c: records.h2c,
    h2_sessions: sessions.h2.size,
    h2c_sessions: sessions.h2c.size,
  }));
  process.exit(0);
});
"""


def recv_until(sock, marker=b"\r\n\r\n"):
    buf = bytearray()
    while marker not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


def decode_chunked(raw):
    out = bytearray()
    pos = 0
    while True:
        nl = raw.find(b"\r\n", pos)
        if nl < 0:
            break
        size = int(raw[pos:nl].split(b";", 1)[0], 16)
        pos = nl + 2
        if size == 0:
            break
        out.extend(raw[pos : pos + size])
        pos += size + 2
    return bytes(out)


def read_h1_body(sock, headers_bytes, leftover):
    text = headers_bytes.decode("latin1")
    cl = None
    chunked = False
    for line in text.split("\r\n")[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            if k.strip().lower() == "content-length":
                cl = int(v.strip())
            elif k.strip().lower() == "transfer-encoding" and "chunked" in v.lower():
                chunked = True
    buf = bytearray(leftover)
    if chunked:
        while b"0\r\n\r\n" not in buf:
            chunk = sock.recv(4096)
            if not chunk:
                break
            buf.extend(chunk)
        return decode_chunked(bytes(buf))
    if cl is not None:
        while len(buf) < cl:
            chunk = sock.recv(4096)
            if not chunk:
                break
            buf.extend(chunk)
        return bytes(buf[:cl])
    return bytes(buf)


class RawH1Backend:
    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(32)
        self.port = self.sock.getsockname()[1]
        self.stop_event = threading.Event()
        self.records = []
        self.lock = threading.Lock()
        self.conn_seq = 0
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        self.sock.settimeout(0.1)
        while not self.stop_event.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with self.lock:
                self.conn_seq += 1
                cid = self.conn_seq
            threading.Thread(target=self._handle, args=(conn, cid), daemon=True).start()

    def _handle(self, conn, cid):
        conn.settimeout(5.0)
        try:
            while not self.stop_event.is_set():
                raw = recv_until(conn)
                if not raw:
                    break
                head_end = raw.find(b"\r\n\r\n") + 4
                head, leftover = raw[:head_end], raw[head_end:]
                lines = head.decode("latin1").split("\r\n")
                method, path = lines[0].split(" ")[:2]
                hdrs = {}
                for line in lines[1:]:
                    if ":" in line:
                        k, v = line.split(":", 1)
                        hdrs[k.strip().lower()] = v.strip()

                if path.endswith("/hold100"):
                    assert hdrs.get("expect", "").lower() == "100-continue", hdrs
                    time.sleep(0.15)
                    conn.settimeout(0.01)
                    extra = b""
                    try:
                        extra = conn.recv(4096)
                    except socket.timeout:
                        pass
                    conn.settimeout(5.0)
                    pre = len(leftover) + len(extra)
                    conn.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")
                    body = read_h1_body(conn, head, leftover + extra)
                    resp = b"ok:" + body
                    conn.sendall(
                        f"HTTP/1.1 200 OK\r\nContent-Length: {len(resp)}\r\n\r\n".encode() + resp
                    )
                    with self.lock:
                        self.records.append((cid, method, path, pre, len(body), 200))
                elif path.endswith("/early413") or path.endswith("/early401"):
                    assert hdrs.get("expect", "").lower() == "100-continue", hdrs
                    time.sleep(0.05)
                    conn.settimeout(0.01)
                    extra = b""
                    try:
                        extra = conn.recv(4096)
                    except socket.timeout:
                        pass
                    pre = len(leftover) + len(extra)
                    code = 413 if path.endswith("/early413") else 401
                    msg = b"too-large" if code == 413 else b"unauth"
                    conn.sendall(
                        f"HTTP/1.1 {code} Err\r\nConnection: close\r\nContent-Length: {len(msg)}\r\n\r\n".encode()
                        + msg
                    )
                    with self.lock:
                        self.records.append((cid, method, path, pre, pre, code))
                    break
                elif path == "/mid413":
                    assert hdrs.get("expect", "").lower() == "100-continue", hdrs
                    conn.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")
                    first = conn.recv(4096) if not leftover else leftover
                    conn.sendall(
                        b"HTTP/1.1 413 Payload Too Large\r\nConnection: close\r\nContent-Length: 3\r\n\r\nbig"
                    )
                    with self.lock:
                        self.records.append((cid, method, path, 0, len(first), 413))
                    break
                elif path == "/timeout":
                    assert hdrs.get("expect", "").lower() == "100-continue", hdrs
                    body = read_h1_body(conn, head, leftover)
                    resp = b"to:" + body
                    conn.sendall(
                        f"HTTP/1.1 200 OK\r\nContent-Length: {len(resp)}\r\n\r\n".encode() + resp
                    )
                    with self.lock:
                        self.records.append((cid, method, path, 0, len(body), 200))
                elif path == "/hint103":
                    assert hdrs.get("expect", "").lower() == "100-continue", hdrs
                    conn.sendall(b"HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\n")
                    time.sleep(0.05)
                    conn.settimeout(0.01)
                    extra = b""
                    try:
                        extra = conn.recv(4096)
                    except socket.timeout:
                        pass
                    conn.settimeout(5.0)
                    pre = len(leftover) + len(extra)
                    conn.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")
                    body = read_h1_body(conn, head, leftover + extra)
                    conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    with self.lock:
                        self.records.append((cid, method, path, pre, len(body), 200))
                elif path in ("/", "/health", "/zero", "/off"):
                    assert "expect" not in hdrs, hdrs
                    body = read_h1_body(conn, head, leftover) if method == "POST" else b""
                    conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    with self.lock:
                        self.records.append((cid, method, path, 0, len(body), 200))
                else:
                    conn.sendall(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
        finally:
            conn.close()

    def close(self):
        self.stop_event.set()
        self.sock.close()
        self.thread.join(timeout=2)


def find_free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def raw_h1_request(port, raw_req):
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        s.sendall(raw_req)
        chunks = []
        while True:
            data = s.recv(4096)
            if not data:
                break
            chunks.append(data)
        return b"".join(chunks)


def main():
    binary = Path(sys.argv[1]).resolve()
    tmp = Path(tempfile.mkdtemp(prefix="silly-expect-wire-"))
    h1 = RawH1Backend()
    node_proc = None
    srv_proc = None
    try:
        ca_key = tmp / "ca.key"
        ca_pem = tmp / "ca.pem"
        srv_key = tmp / "srv.key"
        srv_csr = tmp / "srv.csr"
        srv_pem = tmp / "srv.pem"
        ext = tmp / "ext.cnf"
        ext.write_text("subjectAltName=DNS:127.0.0.1,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-keyout", str(ca_key), "-out", str(ca_pem), "-days", "1", "-subj", "/CN=wca"],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["openssl", "req", "-newkey", "rsa:2048", "-nodes",
                        "-keyout", str(srv_key), "-out", str(srv_csr), "-subj", "/CN=127.0.0.1"],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["openssl", "x509", "-req", "-in", str(srv_csr), "-CA", str(ca_pem),
                        "-CAkey", str(ca_key), "-CAcreateserial", "-out", str(srv_pem), "-days", "1",
                        "-extfile", str(ext)],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        node_js = tmp / "h2.js"
        node_js.write_text(NODE_H2_SCRIPT)
        ready = tmp / "ready.json"
        node_proc = subprocess.Popen(["node", str(node_js), str(srv_pem), str(srv_key), str(ready)])
        for _ in range(100):
            if ready.exists():
                break
            time.sleep(0.02)
        h2_ports = json.loads(ready.read_text())
        refused_port = find_free_port()
        proxy_port = find_free_port()
        conf = tmp / "silly.conf"
        conf.write_text(f"""listen: {{host: 127.0.0.1, port: {proxy_port}}}
hosts:
  "127.0.0.1:{proxy_port}":
    paths:
      /:
        proxy.expect: ON
        proxy.reverse.url: http://127.0.0.1:{h1.port}
      /off:
        proxy.expect: OFF
        proxy.reverse.url: http://127.0.0.1:{h1.port}
      /h2:
        proxy.expect: ON
        proxy.http2.ratio: 100
        proxy.ssl.cafile: {ca_pem}
        proxy.reverse.url: https://127.0.0.1:{h2_ports['h2']}
      /h2c:
        proxy.expect: ON
        proxy.http2.ratio: 100
        proxy.http2.force-cleartext: ON
        proxy.reverse.url: http://127.0.0.1:{h2_ports['h2c']}
      /pool-failover:
        proxy.expect: ON
        proxy.reverse.url:
          - http://127.0.0.1:{refused_port}
          - http://127.0.0.1:{h1.port}
      /pool-no-retry:
        proxy.expect: ON
        proxy.reverse.url:
          - http://127.0.0.1:{h1.port}
          - http://127.0.0.1:{h1.port}
""")
        srv_proc = subprocess.Popen([str(binary), "-c", str(conf)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(100):
            try:
                resp = raw_h1_request(proxy_port, b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
                if b"200 OK" in resp:
                    break
            except OSError:
                time.sleep(0.05)

        # 1. H1 inbound Expect + upstream Expect: ON -> single downstream 100 Continue, 0 pre-100 upstream bytes
        with socket.create_connection(("127.0.0.1", proxy_port), timeout=5) as s:
            s.sendall(b"POST /hold100 HTTP/1.1\r\nHost: 127.0.0.1\r\nExpect: 100-continue\r\nTransfer-Encoding: chunked\r\n\r\n")
            interim = recv_until(s)
            assert interim.startswith(b"HTTP/1.1 100 Continue"), interim
            s.sendall(b"5\r\nhello\r\n0\r\n\r\n")
            rest = recv_until(s)
            assert b"100 Continue" not in rest, f"duplicate 100 forwarded: {rest}"
            assert b"200 OK" in rest
            s.settimeout(0.2)
            tail = s.recv(4096)
            assert b"ok:hello" in rest + tail

        # 2. H1 early 413 and 401 -> 0 body bytes, followed by GET /health on fresh conn
        r413 = raw_h1_request(proxy_port, b"POST /early413 HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 9\r\nConnection: close\r\n\r\nbody-bytes")
        assert b"413" in r413
        r401 = raw_h1_request(proxy_port, b"POST /early401 HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 9\r\nConnection: close\r\n\r\nbody-bytes")
        assert b"401" in r401
        rhealth = raw_h1_request(proxy_port, b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        assert b"200 OK" in rhealth, f"rhealth={rhealth!r}, records={h1.records}"

        # 3. Mid-stream 413
        with socket.create_connection(("127.0.0.1", proxy_port), timeout=5) as s:
            s.sendall(b"POST /mid413 HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nfirst\r\n")
            buf = bytearray()
            while True:
                d = s.recv(4096)
                if not d:
                    break
                buf.extend(d)
            assert b"413" in bytes(buf), buf

        # 4. Missing 100 -> 1000ms fallback
        rto = raw_h1_request(proxy_port, b"POST /timeout HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 4\r\nConnection: close\r\n\r\ntime")
        assert b"200 OK" in rto and b"to:time" in rto

        # 5. GET, Content-Length: 0, proxy.expect: OFF -> no Expect
        assert b"200 OK" in raw_h1_request(proxy_port, b"POST /zero HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        assert b"200 OK" in raw_h1_request(proxy_port, b"POST /off HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc")

        # 6. 103 Early Hints before 100 Continue (0 body bytes released before 100)
        r103 = raw_h1_request(proxy_port, b"POST /hint103 HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 3\r\nConnection: close\r\n\r\nhnt")
        assert b"200 OK" in r103, r103

        # 7. HTTP/2 h2 and h2c early 413 + sibling 200
        for prefix in ("/h2", "/h2c"):
            assert b"413" in raw_h1_request(proxy_port, f"POST {prefix}/early413 HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello".encode())
            assert b"200 OK" in raw_h1_request(proxy_port, f"GET {prefix}/ok HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n".encode())

        # 8. BackendPool failover & no-retry-after-413
        assert b"200 OK" in raw_h1_request(proxy_port, b"POST /pool-failover/hold100 HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 4\r\nConnection: close\r\n\r\npool")
        pre_pool_413 = sum(1 for r in h1.records if r[2] == "/pool-no-retry/early413")
        r_pnr = raw_h1_request(proxy_port, b"POST /pool-no-retry/early413 HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 4\r\nConnection: close\r\n\r\npool")
        assert b"413" in r_pnr, r_pnr
        post_pool_413 = sum(1 for r in h1.records if r[2].endswith("/early413"))
        assert post_pool_413 == 2, h1.records
        for cid, method, path, pre, body_bytes, status in h1.records:
            if path.endswith("/hold100") or path.endswith("/hint103"):
                assert pre == 0, f"sent {pre} bytes before 100 on {path}"
            if path.endswith("/early413") or path.endswith("/early401"):
                assert pre == 0 and body_bytes == 0, f"sent {body_bytes} bytes on {path}"

        node_proc.terminate()
        node_proc.wait(timeout=5)
        h2_rec = json.loads((tmp / "ready.json.records.json").read_text())
        for tag in ("h2", "h2c"):
            assert h2_rec[f"{tag}_sessions"] == 1, h2_rec
            early = [r for r in h2_rec[tag] if r["path"].endswith("/early413")]
            assert len(early) == 1 and early[0]["expect"] == "100-continue" and early[0]["dataBytes"] == 0, early
        print("upstream-expect wire.py passed")
    finally:
        if srv_proc and srv_proc.poll() is None:
            srv_proc.terminate()
            srv_proc.wait(timeout=5)
        if node_proc and node_proc.poll() is None:
            node_proc.kill()
        h1.close()
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
