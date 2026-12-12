#!/usr/bin/env python3
"""Live HTTP/1.1 & HTTP/2 (h2 + h2c) Expect: 100-continue test harness."""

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


REPO_ROOT = Path(__file__).resolve().parents[4]

NODE_H2_SCRIPT = r"""
const fs = require("fs");
const http2 = require("http2");

const [certPath, keyPath, readyPath] = process.argv.slice(2);
const records = { h2: [], h2c: [] };

function attach(server, tag) {
  server.on("stream", (stream, headers) => {
    stream.on("error", () => {});
    const path = headers[":path"] || "/";
    const expect = headers["expect"] || "";
    let dataBytes = 0;
    stream.on("data", (chunk) => { dataBytes += chunk.length; });
    stream.on("end", () => {
      records[tag].push({ path, expect, dataBytes });
    });
    if (path === "/expect-early-413") {
      stream.respond({ ":status": 413, "content-type": "text/plain" });
      stream.end("too-large-h2");
      records[tag].push({ path, expect, dataBytes, early: true });
      return;
    }
    stream.respond({ ":status": 200, "content-type": "text/plain" });
    stream.end("ok-h2");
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
  fs.writeFileSync(readyPath + ".records.json", JSON.stringify(records));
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


class RawH1Server:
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
                parts = lines[0].split(" ")
                method, path = parts[0], parts[1]
                hdrs = {}
                for line in lines[1:]:
                    if ":" in line:
                        k, v = line.split(":", 1)
                        hdrs[k.strip().lower()] = v.strip()

                if path in ("/expect-continue-chunked", "/expect-continue-fixed"):
                    assert hdrs.get("expect", "").lower() == "100-continue", hdrs
                    time.sleep(0.05)
                    conn.settimeout(0.01)
                    extra = b""
                    try:
                        extra = conn.recv(4096)
                    except socket.timeout:
                        pass
                    conn.settimeout(5.0)
                    pre_bytes = len(leftover) + len(extra)
                    conn.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")
                    body = read_h1_body(conn, head, leftover + extra)
                    resp = b"ok:" + body
                    conn.sendall(
                        f"HTTP/1.1 200 OK\r\nContent-Length: {len(resp)}\r\n\r\n".encode() + resp
                    )
                    with self.lock:
                        self.records.append((cid, method, path, pre_bytes, len(body), 200))
                elif path == "/expect-early-413":
                    assert hdrs.get("expect", "").lower() == "100-continue", hdrs
                    time.sleep(0.05)
                    conn.settimeout(0.01)
                    extra = b""
                    try:
                        extra = conn.recv(4096)
                    except socket.timeout:
                        pass
                    pre_bytes = len(leftover) + len(extra)
                    resp = b"too-large"
                    conn.sendall(
                        f"HTTP/1.1 413 Payload Too Large\r\nConnection: close\r\nContent-Length: {len(resp)}\r\n\r\n".encode()
                        + resp
                    )
                    with self.lock:
                        self.records.append((cid, method, path, pre_bytes, pre_bytes, 413))
                    break
                elif path == "/expect-early-401":
                    assert hdrs.get("expect", "").lower() == "100-continue", hdrs
                    pre_bytes = len(leftover)
                    conn.sendall(
                        b"HTTP/1.1 401 Unauthorized\r\nConnection: close\r\nContent-Length: 4\r\n\r\nnooo"
                    )
                    with self.lock:
                        self.records.append((cid, method, path, pre_bytes, pre_bytes, 401))
                    break
                elif path == "/expect-mid-413":
                    assert hdrs.get("expect", "").lower() == "100-continue", hdrs
                    conn.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")
                    first = conn.recv(4096) if not leftover else leftover
                    conn.sendall(
                        b"HTTP/1.1 413 Payload Too Large\r\nConnection: close\r\nContent-Length: 3\r\n\r\nbig"
                    )
                    with self.lock:
                        self.records.append((cid, method, path, 0, len(first), 413))
                    break
                elif path == "/expect-103-100":
                    conn.sendall(b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\n")
                    time.sleep(0.03)
                    conn.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")
                    body = read_h1_body(conn, head, leftover)
                    conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    with self.lock:
                        self.records.append((cid, method, path, 0, len(body), 200))
                elif path == "/expect-100-103":
                    conn.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")
                    body = read_h1_body(conn, head, leftover)
                    conn.sendall(b"HTTP/1.1 103 Early Hints\r\nLink: </b.css>; rel=preload\r\n\r\n")
                    conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    with self.lock:
                        self.records.append((cid, method, path, 0, len(body), 200))
                elif path == "/expect-timeout":
                    assert hdrs.get("expect", "").lower() == "100-continue", hdrs
                    body = read_h1_body(conn, head, leftover)
                    resp = b"ok:" + body
                    conn.sendall(
                        f"HTTP/1.1 200 OK\r\nContent-Length: {len(resp)}\r\n\r\n".encode() + resp
                    )
                    with self.lock:
                        self.records.append((cid, method, path, 0, len(body), 200))
                elif path in ("/no-expect", "/no-expect-get"):
                    assert "expect" not in hdrs, hdrs
                    body = read_h1_body(conn, head, leftover) if method == "POST" else b""
                    conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    with self.lock:
                        self.records.append((cid, method, path, 0, len(body), 200))
                elif path == "/health":
                    conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    with self.lock:
                        self.records.append((cid, method, path, 0, 0, 200))
                else:
                    conn.sendall(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
        finally:
            conn.close()

    def close(self):
        self.stop_event.set()
        self.sock.close()
        self.thread.join(timeout=2)


def find_unused_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def main():
    tmp = Path(tempfile.mkdtemp(prefix="silly-expect-live-"))
    node_proc = None
    h1 = RawH1Server()
    try:
        ca_key = tmp / "ca.key"
        ca_pem = tmp / "ca.pem"
        srv_key = tmp / "srv.key"
        srv_csr = tmp / "srv.csr"
        srv_pem = tmp / "srv.pem"
        ext = tmp / "ext.cnf"
        ext.write_text("subjectAltName=DNS:127.0.0.1,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n")
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
             "-keyout", str(ca_key), "-out", str(ca_pem), "-days", "1", "-subj", "/CN=expect-ca"],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        subprocess.run(
            ["openssl", "req", "-newkey", "rsa:2048", "-nodes",
             "-keyout", str(srv_key), "-out", str(srv_csr), "-subj", "/CN=127.0.0.1"],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        subprocess.run(
            ["openssl", "x509", "-req", "-in", str(srv_csr), "-CA", str(ca_pem),
             "-CAkey", str(ca_key), "-CAcreateserial", "-out", str(srv_pem),
             "-days", "1", "-extfile", str(ext)],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )

        node_script = tmp / "h2_server.js"
        node_script.write_text(NODE_H2_SCRIPT)
        ready_file = tmp / "ready.json"
        node_proc = subprocess.Popen(
            ["node", str(node_script), str(srv_pem), str(srv_key), str(ready_file)]
        )
        for _ in range(100):
            if ready_file.exists():
                break
            time.sleep(0.02)
        ports = json.loads(ready_file.read_text())
        refused_url = f"http://127.0.0.1:{find_unused_port()}"
        h1_base = f"http://127.0.0.1:{h1.port}"
        h2_url = f"https://127.0.0.1:{ports['h2']}"
        h2c_url = f"http://127.0.0.1:{ports['h2c']}"

        for mode in ("debug", "optimized"):
            h1.records.clear()
            out_bin = tmp / f"upstream_expect_test_{mode}"
            env = os.environ.copy()
            env["GOOSE_HOME"] = str(tmp / f"goose-home-{mode}")
            flags = ["-O0", "--debug"] if mode == "debug" else ["-O2"]
            subprocess.run(
                ["goose", "build", "tests/client/proxy/expect/upstream_expect_test.goose",
                 "--offline", *flags, "-o", str(out_bin)],
                cwd=REPO_ROOT, env=env, check=True,
            )
            subprocess.run(
                [str(out_bin), h1_base, str(ca_pem), h2_url, h2c_url, refused_url],
                cwd=REPO_ROOT, env=env, check=True,
            )
            for cid, method, path, pre_bytes, body_bytes, status in h1.records:
                if path in ("/expect-continue-chunked", "/expect-continue-fixed"):
                    assert pre_bytes == 0, f"sent {pre_bytes} bytes before 100 on {path}"
                if path in ("/expect-early-413", "/expect-early-401"):
                    assert pre_bytes == 0 and body_bytes == 0, f"sent {body_bytes} bytes on {path}"
            pool_413_count = sum(1 for r in h1.records if r[2] == "/expect-early-413")
            assert pool_413_count == 2, f"expected 2 413s (direct + 1 pool attempt), got {pool_413_count}"

        node_proc.terminate()
        node_proc.wait(timeout=5)
        h2_records = json.loads((tmp / "ready.json.records.json").read_text())
        for tag in ("h2", "h2c"):
            early = [r for r in h2_records[tag] if r["path"] == "/expect-early-413" and r.get("early")]
            assert len(early) == 2
            for r in early:
                assert r["expect"] == "100-continue", r
                assert r["dataBytes"] == 0, r
        print("upstream_expect_live passed")
    finally:
        if node_proc and node_proc.poll() is None:
            node_proc.kill()
        h1.close()
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
