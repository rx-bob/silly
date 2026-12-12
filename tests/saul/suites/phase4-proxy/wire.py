#!/usr/bin/env python3
"""Phase 4 proxy release check suite against live -O2 silly-server."""

import base64
import hashlib
import http.client
import json
import os
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

WS_GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

NODE_HELPER_JS = r"""
const fs = require('fs');
const https = require('https');
const http2 = require('http2');

const mode = process.argv[2];

if (mode === 'h2-upstream') {
  const [,,, certPath, keyPath, statePath] = process.argv;
  const cert = fs.readFileSync(certPath);
  const key = fs.readFileSync(keyPath);
  let active = 0;
  let maxActive = 0;
  let totalReqs = 0;
  const sessionStats = new Map();

  const srv = http2.createSecureServer({
    key,
    cert,
    settings: { maxConcurrentStreams: 16 },
  });

  srv.on('session', (sess) => {
    const id = sessionStats.size + 1;
    sessionStats.set(id, { active: 0, maxActive: 0, reqs: 0 });
    sess._statId = id;
  });

  srv.on('stream', (stream, headers) => {
    const st = sessionStats.get(stream.session._statId);
    active++;
    if (active > maxActive) maxActive = active;
    totalReqs++;
    st.active++;
    if (st.active > st.maxActive) st.maxActive = st.active;
    st.reqs++;

    const path = headers[':path'] || '/';
    if (path === '/slow') {
      setTimeout(() => {
        active--;
        st.active--;
        stream.respond({ ':status': 200, 'content-type': 'text/plain' });
        stream.end('h2-slow-ok');
      }, 80);
    } else {
      active--;
      st.active--;
      stream.respond({ ':status': 200, 'content-type': 'text/plain' });
      stream.end('h2-ok');
    }
  });

  srv.listen(0, '127.0.0.1', () => {
    fs.writeFileSync(statePath, JSON.stringify({ port: srv.address().port }));
  });

  function dumpMetrics() {
    const sessions = Array.from(sessionStats.values());
    fs.writeFileSync(statePath + '.metrics', JSON.stringify({
      totalReqs,
      maxActive,
      sessions,
    }));
  }

  process.on('SIGTERM', () => {
    dumpMetrics();
    process.exit(0);
  });
} else if (mode === 'h2-client-cap') {
  const [,,, proxyPortStr, countStr] = process.argv;
  const proxyPort = parseInt(proxyPortStr, 10);
  const count = parseInt(countStr, 10);

  (async () => {
    const sess = http2.connect(`https://127.0.0.1:${proxyPort}`, {
      rejectUnauthorized: false,
    });
    const tasks = [];
    for (let i = 0; i < count; i++) {
      tasks.push(new Promise((resolve, reject) => {
        const st = sess.request({
          ':method': 'GET',
          ':scheme': 'https',
          ':authority': 'pool.test',
          ':path': '/h2cap/slow',
        });
        let status = 0;
        let body = '';
        st.on('response', (h) => { status = h[':status']; });
        st.on('data', (c) => { body += c.toString(); });
        st.on('end', () => {
          if (status !== 200 || body !== 'h2-slow-ok') {
            return reject(new Error(`unexpected H2 response status=${status} body=${body}`));
          }
          resolve(body);
        });
        st.on('error', reject);
        st.end();
      }));
    }
    await Promise.all(tasks);
    sess.close();
  })().catch((err) => {
    console.error(err);
    process.exit(1);
  });
} else if (mode === 'h2-tunnel-hold') {
  const [,,, proxyPortStr, readyPath, resultPath] = process.argv;
  const proxyPort = parseInt(proxyPortStr, 10);

  const sess = http2.connect(`https://127.0.0.1:${proxyPort}`, {
    rejectUnauthorized: false,
  });

  let sawGoaway = false;
  let goawayCode = null;
  let goawayLastId = null;
  let streamEnded = false;
  let streamError = null;
  let sessError = null;
  let rstCode = null;

  sess.on('error', (e) => { sessError = String(e); });
  sess.on('close', () => {
    fs.writeFileSync(resultPath, JSON.stringify({
      cleanClose: sawGoaway && streamEnded && !streamError && !sessError,
      sawGoaway,
      goawayCode,
      goawayLastId,
      streamEnded,
      streamError,
      sessError,
      rstCode,
    }));
    process.exit(0);
  });

  sess.once('remoteSettings', (settings) => {
    if (!settings.enableConnectProtocol) {
      fs.writeFileSync(resultPath, JSON.stringify({
        cleanClose: false,
        error: 'enableConnectProtocol false',
      }));
      process.exit(1);
    }
    const st = sess.request({
      ':method': 'CONNECT',
      ':protocol': 'websocket',
      ':scheme': 'https',
      ':authority': 'pool.test',
      ':path': '/ws',
    });
    sess.once('goaway', (code, lastId) => {
      sawGoaway = true;
      goawayCode = code;
      goawayLastId = lastId;
      if (!st.closed && !st.destroyed) {
        st.close(http2.constants.NGHTTP2_NO_ERROR, () => {
          streamEnded = true;
          sess.close();
        });
      }
    });
    st.on('close', () => {
      rstCode = st.rstCode;
      if (!streamEnded && !streamError) {
        // Closed cleanly via GOAWAY/FIN
        streamEnded = true;
      }
      sess.close();
    });
    let status = 0;
    let buf = Buffer.alloc(0);
    let readyWritten = false;
    st.on('response', (hdrs) => {
      status = hdrs[':status'];
      if (status !== 200) {
        fs.writeFileSync(resultPath, JSON.stringify({ cleanClose: false, status }));
        process.exit(1);
      }
      st.write('h2-ext-ping');
    });
    st.on('data', (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      if (!readyWritten && buf.toString() === 'h2-ext-ping') {
        readyWritten = true;
        fs.writeFileSync(readyPath, JSON.stringify({ ready: true }));
      }
    });
    st.on('end', () => {
      streamEnded = true;
      sess.close();
    });
    st.on('error', (e) => {
      streamError = String(e);
    });
  });
}
"""


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port: int, proc=None, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc is not None and proc.poll() is not None:
            err = proc.stderr.read() if proc.stderr else ""
            raise RuntimeError(f"server exited early ({proc.returncode}): {err}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                time.sleep(0.05)
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"port {port} did not open within {timeout}s")


def recv_http_head(sock: socket.socket) -> tuple[bytes, bytes]:
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
    if b"\r\n\r\n" not in buf:
        raise AssertionError(f"incomplete HTTP head: {buf!r}")
    idx = buf.index(b"\r\n\r\n") + 4
    return buf[:idx], buf[idx:]


def recv_exact(sock: socket.socket, n: int, prefix: bytes = b"") -> bytes:
    buf = bytearray(prefix)
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise AssertionError(f"unexpected EOF after {len(buf)}/{n} bytes: {bytes(buf)!r}")
        buf.extend(chunk)
    return bytes(buf)


class AuditBackend:
    """HTTP/1.1 + WebSocket backend with connection/request/POST audit tracking."""

    def __init__(self, name: str) -> None:
        self.name = name
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(64)
        self.port = self.srv.getsockname()[1]
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self.total_connections = 0
        self.total_requests = 0
        self.post_attempts: list[dict] = []
        self.seen_headers: list[dict[str, str]] = []
        self.tunnel_clean_eofs = 0
        self.tunnel_errors: list[str] = []
        self._conns: list[socket.socket] = []
        self._threads: list[threading.Thread] = []
        self._accept_thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._accept_thread.start()

    def _accept_loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self.srv.accept()
            except OSError:
                break
            with self._lock:
                self.total_connections += 1
                self._conns.append(conn)
            t = threading.Thread(target=self._handle_conn, args=(conn,), daemon=True)
            self._threads.append(t)
            t.start()

    def _read_chunked_partial(self, conn: socket.socket, initial: bytes) -> bytes:
        buf = initial
        while b"\r\n" not in buf:
            more = conn.recv(4096)
            if not more:
                return buf
            buf += more
        return buf

    def _handle_conn(self, conn: socket.socket) -> None:
        buf = b""
        try:
            conn.settimeout(10.0)
            while not self._stop.is_set():
                while b"\r\n\r\n" not in buf:
                    more = conn.recv(4096)
                    if not more:
                        return
                    buf += more
                head_end = buf.index(b"\r\n\r\n") + 4
                head_bytes = buf[:head_end]
                buf = buf[head_end:]

                lines = head_bytes.decode("latin1").split("\r\n")
                req_line = lines[0]
                parts = req_line.split(" ")
                method = parts[0]
                target = parts[1] if len(parts) > 1 else "/"
                headers: dict[str, str] = {}
                for line in lines[1:]:
                    if ":" in line:
                        k, v = line.split(":", 1)
                        headers[k.strip().lower()] = v.strip()

                with self._lock:
                    self.total_requests += 1
                    self.seen_headers.append(headers)

                # WebSocket upgrade handler
                if headers.get("upgrade", "").lower() == "websocket":
                    key = headers.get("sec-websocket-key", "")
                    accept = base64.b64encode(
                        hashlib.sha1(key.encode("ascii") + WS_GUID).digest()
                    ).decode("ascii")
                    conn.sendall(
                        b"HTTP/1.1 101 Switching Protocols\r\n"
                        b"Upgrade: websocket\r\n"
                        b"Connection: Upgrade\r\n"
                        + f"Sec-WebSocket-Accept: {accept}\r\n\r\n".encode("ascii")
                    )
                    if buf:
                        conn.sendall(buf)
                        buf = b""
                    conn.settimeout(15.0)
                    try:
                        while True:
                            chunk = conn.recv(4096)
                            if not chunk:
                                with self._lock:
                                    self.tunnel_clean_eofs += 1
                                try:
                                    conn.shutdown(socket.SHUT_WR)
                                except OSError:
                                    pass
                                return
                            conn.sendall(chunk)
                    except OSError as exc:
                        with self._lock:
                            self.tunnel_errors.append(str(exc))
                        return

                # Non-replayable POST upload abort mid-transfer
                if method == "POST" and target.endswith("/upload"):
                    chunk_data = self._read_chunked_partial(conn, buf)
                    with self._lock:
                        self.post_attempts.append({
                            "backend": self.name,
                            "target": target,
                            "bytes_seen": len(chunk_data),
                        })
                    # Abruptly close mid-transfer after bytes hit the backend
                    conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                    conn.close()
                    return

                # Consume fixed Content-Length if any
                cl = int(headers.get("content-length", "0"))
                while len(buf) < cl:
                    more = conn.recv(4096)
                    if not more:
                        return
                    buf += more
                if cl:
                    buf = buf[cl:]

                if target.endswith("/ext-redirect"):
                    conn.sendall(
                        b"HTTP/1.1 302 Found\r\n"
                        b"Location: https://external.example.org/auth\r\n"
                        b"Content-Length: 0\r\n\r\n"
                    )
                elif target.endswith("/int-redirect"):
                    conn.sendall(
                        b"HTTP/1.1 302 Found\r\n"
                        + f"Location: http://127.0.0.1:{self.port}/v1/home?next=1\r\n".encode("ascii")
                        + b"Content-Length: 0\r\n\r\n"
                    )
                else:
                    if "hold_ms=50" in target:
                        time.sleep(0.05)
                    body = json.dumps({
                        "backend": self.name,
                        "target": target,
                        "headers": headers,
                    }).encode("utf-8")
                    conn.sendall(
                        b"HTTP/1.1 200 OK\r\n"
                        b"Content-Type: application/json\r\n"
                        + f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
                        + body
                    )
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def stop(self) -> None:
        self._stop.set()
        try:
            self.srv.close()
        except OSError:
            pass
        with self._lock:
            conns = list(self._conns)
        for c in conns:
            try:
                c.close()
            except OSError:
                pass
        self._accept_thread.join(timeout=2.0)


def generate_cert(tmp: Path) -> tuple[Path, Path]:
    cert = tmp / "cert.pem"
    key = tmp / "key.pem"
    openssl = os.environ.get("OPENSSL", "openssl")
    subprocess.run(
        [
            openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(key), "-out", str(cert), "-days", "1",
            "-subj", "/CN=127.0.0.1",
            "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost",
        ],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    return cert, key


def main() -> None:
    if len(sys.argv) < 2:
        raise SystemExit("usage: wire.py <silly-server-bin>")
    binary = Path(sys.argv[1]).resolve()

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        cert, key = generate_cert(tmp)
        node_script = tmp / "node_helper.js"
        node_script.write_text(NODE_HELPER_JS)
        h2_state = tmp / "h2_state.json"

        h2_up_proc = subprocess.Popen(
            ["node", str(node_script), "h2-upstream", str(cert), str(key), str(h2_state)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        backend_a = AuditBackend("A")
        backend_b = AuditBackend("B")

        try:
            deadline = time.monotonic() + 10.0
            while not h2_state.exists() and time.monotonic() < deadline:
                if h2_up_proc.poll() is not None:
                    raise RuntimeError(f"node h2-upstream exited: {h2_up_proc.stderr.read()}")
                time.sleep(0.05)
            h2_up_port = json.loads(h2_state.read_text())["port"]

            h1_port = free_port()
            h2_port = free_port()

            common_yaml = f"""proxy.timeout.keepalive: 5000
proxy.tunnel: ON
proxy.timeout.io: 3000
proxy.emit-via-header: ON
proxy.emit-x-forwarded-headers: ON
proxy.pools:
  weighted:
    backends:
      - url: http://127.0.0.1:{backend_a.port}
        weight: 1
      - url: http://127.0.0.1:{backend_b.port}
        weight: 3
hosts:
  pool.test:
    paths:
      /:
        proxy.reverse.url: {{pool: weighted}}
      /app:
        proxy.reverse.url: http://127.0.0.1:{backend_b.port}/v1
      /h2cap:
        proxy.reverse.url: https://127.0.0.1:{h2_up_port}
        proxy.ssl.cafile: {cert}
        proxy.http2.ratio: 100
        proxy.http2.max-concurrent-streams: 2
"""
            conf_h1 = tmp / "silly_h1.yaml"
            conf_h1.write_text(
                f"listen:\n  host: 127.0.0.1\n  port: {h1_port}\n" + common_yaml
            )
            conf_h2 = tmp / "silly_h2.yaml"
            conf_h2.write_text(
                f"listen:\n  host: 127.0.0.1\n  port: {h2_port}\n  ssl:\n"
                f"    certificate-file: {cert}\n    key-file: {key}\n" + common_yaml
            )

            silly_h1 = subprocess.Popen(
                [str(binary), "-c", str(conf_h1)],
                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
            )
            silly_h2 = subprocess.Popen(
                [str(binary), "-c", str(conf_h2)],
                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
            )
            try:
                wait_port(h1_port, silly_h1)
                wait_port(h2_port, silly_h2)

                # ---------------------------------------------------------
                # Check 1: Weighted pool (1:3) + removal + survivor reuse
                # ---------------------------------------------------------
                def do_ping(idx: int) -> dict:
                    c = http.client.HTTPConnection("127.0.0.1", h1_port, timeout=5)
                    try:
                        c.request("GET", f"/ping?i={idx}&hold_ms=50", headers={"Host": "pool.test"})
                        r = c.getresponse()
                        assert r.status == 200, f"ping {idx} failed: {r.status}"
                        return json.loads(r.read().decode("utf-8"))
                    finally:
                        c.close()

                hits = {"A": 0, "B": 0}
                with ThreadPoolExecutor(max_workers=16) as ex:
                    for body in ex.map(do_ping, range(16)):
                        hits[body["backend"]] += 1

                assert hits["A"] == 4 and hits["B"] == 12, f"expected 1:3 split (4:12), got {hits}"
                conns_b_before = backend_b.total_connections
                assert conns_b_before <= 12, f"unexpected B connections: {conns_b_before}"

                # Stop backend A before subsequent requests connect
                backend_a.stop()
                time.sleep(0.05)

                conn2 = http.client.HTTPConnection("127.0.0.1", h1_port, timeout=5)
                for i in range(8):
                    conn2.request("GET", f"/after-stop?i={i}", headers={"Host": "pool.test"})
                    resp = conn2.getresponse()
                    body = json.loads(resp.read().decode("utf-8"))
                    assert resp.status == 200, f"failover request {i} failed: {resp.status}"
                    assert body["backend"] == "B", f"expected B after A stopped, got {body}"
                conn2.close()

                assert backend_b.total_connections == conns_b_before, (
                    f"expected B keepalive socket reuse (conns stayed {conns_b_before}), "
                    f"but grew to {backend_b.total_connections}"
                )
                print(f"Check 1 passed: split={hits}, B_conns={backend_b.total_connections}")

                # ---------------------------------------------------------
                # Check 2: Non-replayable upload (strictly 1 delivery)
                # ---------------------------------------------------------
                # Re-open a fresh backend C? Wait: B is up and handles /upload,
                # and even if A were up or another backend were in a pool,
                # B aborts mid-transfer after receiving bytes. Let's verify
                # total POST attempts across A and B is strictly 1.
                with socket.create_connection(("127.0.0.1", h1_port), timeout=5) as s:
                    s.sendall(
                        b"POST /upload HTTP/1.1\r\n"
                        b"Host: pool.test\r\n"
                        b"Transfer-Encoding: chunked\r\n"
                        b"\r\n"
                        b"10\r\n0123456789abcdef\r\n"
                    )
                    # Wait for response (should be error/EOF, never 200)
                    raw = b""
                    try:
                        while True:
                            c = s.recv(4096)
                            if not c:
                                break
                            raw += c
                    except OSError:
                        pass
                    assert not raw.startswith(b"HTTP/1.1 200"), f"unexpected 200 on aborted upload: {raw!r}"

                total_posts = len(backend_a.post_attempts) + len(backend_b.post_attempts)
                assert total_posts == 1, (
                    f"expected strictly 1 POST delivery attempt, got {total_posts}: "
                    f"A={backend_a.post_attempts}, B={backend_b.post_attempts}"
                )
                print("Check 2 passed: non-replayable POST had strictly 1 delivery attempt")

                # ---------------------------------------------------------
                # Check 3: External redirects & forwarding metadata
                # ---------------------------------------------------------
                c_h1 = http.client.HTTPConnection("127.0.0.1", h1_port, timeout=5)
                c_h1.request("GET", "/ext-redirect", headers={"Host": "pool.test"})
                r_ext = c_h1.getresponse()
                r_ext.read()
                assert r_ext.status == 302, r_ext.status
                assert r_ext.getheader("Location") == "https://external.example.org/auth", (
                    f"external Location was rewritten: {r_ext.getheader('Location')}"
                )

                c_h1.request("GET", "/app/int-redirect", headers={"Host": "pool.test"})
                r_int = c_h1.getresponse()
                r_int.read()
                assert r_int.status == 302, r_int.status
                assert r_int.getheader("Location") == "http://pool.test/app/home?next=1", (
                    f"internal Location rewrite mismatch: {r_int.getheader('Location')}"
                )

                c_h1.request("GET", "/hdrs", headers={"Host": "pool.test"})
                r_hdr = c_h1.getresponse()
                hdr_body = json.loads(r_hdr.read().decode("utf-8"))
                up_hdrs = hdr_body["headers"]
                assert "via" in up_hdrs and "1.1" in up_hdrs["via"], up_hdrs
                assert up_hdrs.get("x-forwarded-for") == "127.0.0.1", up_hdrs
                assert up_hdrs.get("x-forwarded-proto") == "http", up_hdrs
                c_h1.close()

                tls_ctx = ssl.create_default_context(cafile=str(cert))
                c_tls = http.client.HTTPSConnection("127.0.0.1", h2_port, context=tls_ctx, timeout=5)
                c_tls.request("GET", "/hdrs", headers={"Host": "pool.test"})
                r_tls = c_tls.getresponse()
                tls_body = json.loads(r_tls.read().decode("utf-8"))
                tls_hdrs = tls_body["headers"]
                assert "via" in tls_hdrs, tls_hdrs
                assert tls_hdrs.get("x-forwarded-for") == "127.0.0.1", tls_hdrs
                assert tls_hdrs.get("x-forwarded-proto") == "https", tls_hdrs
                c_tls.close()
                print("Check 3 passed: external/internal Location and Via/X-Forwarded-* verified")

                # ---------------------------------------------------------
                # Check 4: HTTP/2 stream cap (max-concurrent-streams: 2)
                # ---------------------------------------------------------
                def do_h2cap(_idx: int) -> str:
                    c = http.client.HTTPConnection("127.0.0.1", h1_port, timeout=5)
                    try:
                        c.request("GET", "/h2cap/slow", headers={"Host": "pool.test"})
                        r = c.getresponse()
                        assert r.status == 200, f"h2cap failed: {r.status}"
                        return r.read().decode("utf-8")
                    finally:
                        c.close()

                with ThreadPoolExecutor(max_workers=6) as ex:
                    cap_res = list(ex.map(do_h2cap, range(6)))
                assert cap_res == ["h2-slow-ok"] * 6, cap_res
                print("Check 4 passed: H2 concurrent requests completed under cap")

                # ---------------------------------------------------------
                # Check 5: Active H1 WS + H2 Ext CONNECT + clean SIGTERM
                # ---------------------------------------------------------
                ws_sock = socket.create_connection(("127.0.0.1", h1_port), timeout=5)
                ws_sock.sendall(
                    b"GET /ws HTTP/1.1\r\n"
                    b"Host: pool.test\r\n"
                    b"Connection: Upgrade\r\n"
                    b"Upgrade: websocket\r\n"
                    b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                    b"Sec-WebSocket-Version: 13\r\n\r\n"
                )
                ws_head, ws_rest = recv_http_head(ws_sock)
                assert b" 101 " in ws_head.split(b"\r\n", 1)[0], ws_head
                ws_sock.sendall(b"h1-ws-ping")
                assert recv_exact(ws_sock, 10, ws_rest) == b"h1-ws-ping"

                h2_ready = tmp / "h2_tunnel_ready.json"
                h2_result = tmp / "h2_tunnel_result.json"
                h2_tunnel_proc = subprocess.Popen(
                    ["node", str(node_script), "h2-tunnel-hold", str(h2_port),
                     str(h2_ready), str(h2_result)],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                )
                deadline = time.monotonic() + 5.0
                while not h2_ready.exists() and time.monotonic() < deadline:
                    if h2_tunnel_proc.poll() is not None:
                        raise RuntimeError(
                            f"h2-tunnel-hold exited early: {h2_tunnel_proc.stderr.read()}"
                        )
                    time.sleep(0.05)
                assert h2_ready.exists(), "H2 Extended CONNECT tunnel did not become ready"

                # Send SIGTERM to both silly-server instances while both tunnels are active
                silly_h1.terminate()
                silly_h2.terminate()
                rc_h1 = silly_h1.wait(timeout=5)
                rc_h2 = silly_h2.wait(timeout=5)
                assert rc_h1 == 0, f"silly_h1 exited with {rc_h1}, expected 0: {silly_h1.stderr.read()}"
                assert rc_h2 == 0, f"silly_h2 exited with {rc_h2}, expected 0: {silly_h2.stderr.read()}"

                # Verify H1 WS client observes clean EOF
                ws_sock.settimeout(5.0)
                eof_data = ws_sock.recv(1024)
                assert eof_data == b"", f"expected clean EOF on H1 WS client, got {eof_data!r}"
                ws_sock.close()

                # Verify H2 Extended CONNECT client observes clean close
                h2_rc = h2_tunnel_proc.wait(timeout=5)
                assert h2_rc == 0, f"h2-tunnel-hold failed ({h2_rc}): {h2_tunnel_proc.stderr.read()}"
                h2_res = json.loads(h2_result.read_text())
                assert h2_res.get("cleanClose"), f"H2 tunnel did not close cleanly: {h2_res}"

                # Verify backend observed clean EOF on both tunnels
                assert backend_b.tunnel_clean_eofs >= 2, (
                    f"expected >=2 clean backend EOFs, got {backend_b.tunnel_clean_eofs}, "
                    f"errors={backend_b.tunnel_errors}"
                )
                assert not backend_b.tunnel_errors, f"backend tunnel errors: {backend_b.tunnel_errors}"
                print("Check 5 passed: clean SIGTERM exit=0 and clean EOF on H1 WS + H2 Ext CONNECT")
            finally:
                for p in (silly_h1, silly_h2):
                    if p.poll() is None:
                        p.terminate()
                        p.wait(timeout=5)
        finally:
            h2_up_proc.terminate()
            h2_up_proc.wait(timeout=5)
            backend_a.stop()
            backend_b.stop()

        metrics = json.loads(Path(str(h2_state) + ".metrics").read_text())
        assert metrics["totalReqs"] == 6, metrics
        for sess in metrics["sessions"]:
            assert sess["maxActive"] <= 2, f"H2 session exceeded max-concurrent-streams=2: {metrics}"
        print(f"H2 stream cap metrics verified: {metrics}")

    print("phase4-proxy release check passed")


if __name__ == "__main__":
    main()
