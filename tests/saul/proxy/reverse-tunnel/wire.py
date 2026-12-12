#!/usr/bin/env python3
"""End-to-end wire matrix for ReverseTunnel against live silly-server."""

import base64
import hashlib
import http.client
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

WS_GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

NODE_WSS_AND_H2_SCRIPT = r"""
const fs = require('fs');
const https = require('https');
const http2 = require('http2');
const crypto = require('crypto');

const mode = process.argv[2];

if (mode === 'wss-upstream') {
  const [,,, certPath, keyPath, statePath] = process.argv;
  const cert = fs.readFileSync(certPath);
  const key = fs.readFileSync(keyPath);
  const srv = https.createServer({ key, cert, ALPNProtocols: ['http/1.1'] }, (req, res) => {
    res.writeHead(200);
    res.end('ok');
  });
  srv.on('upgrade', (req, sock, head) => {
    const k = req.headers['sec-websocket-key'] || '';
    const accept = crypto.createHash('sha1').update(k + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
    sock.write(
      'HTTP/1.1 101 Switching Protocols\r\n' +
      'Upgrade: websocket\r\n' +
      'Connection: Upgrade\r\n' +
      `Sec-WebSocket-Accept: ${accept}\r\n\r\n`
    );
    if (head && head.length > 0) sock.write(head);
    sock.on('data', (chunk) => sock.write(chunk));
    sock.on('end', () => sock.end());
  });
  srv.listen(0, '127.0.0.1', () => {
    fs.writeFileSync(statePath, JSON.stringify({ port: srv.address().port }));
  });
  process.on('SIGTERM', () => process.exit(0));
} else if (mode === 'h2-client') {
  const [,,, proxyPortStr] = process.argv;
  const proxyPort = parseInt(proxyPortStr, 10);

  async function run() {
    const sess = http2.connect(`https://127.0.0.1:${proxyPort}`, {
      rejectUnauthorized: false,
    });
    await new Promise((resolve, reject) => {
      sess.once('remoteSettings', (settings) => {
        if (!settings.enableConnectProtocol) {
          reject(new Error('expected remoteSettings.enableConnectProtocol === true'));
          return;
        }
        resolve();
      });
      sess.once('error', reject);
    });

    // 1. H2 classic CONNECT
    await new Promise((resolve, reject) => {
      const st = sess.request({
        ':method': 'CONNECT',
        ':authority': 'tunnel.test:443',
      });
      let status = 0;
      let buf = Buffer.alloc(0);
      st.on('response', (hdrs) => { status = hdrs[':status']; });
      st.on('data', (chunk) => {
        buf = Buffer.concat([buf, chunk]);
        if (buf.toString() === 'h2-connect-echo') {
          st.end();
        }
      });
      st.on('end', () => {
        if (status !== 200) return reject(new Error(`H2 CONNECT status=${status}`));
        if (buf.toString() !== 'h2-connect-echo') return reject(new Error(`H2 CONNECT echo=${buf}`));
        resolve();
      });
      st.on('error', reject);
      st.write('h2-connect-echo');
    });

    // 2. H2 RFC 8441 Extended CONNECT (:protocol: websocket)
    await new Promise((resolve, reject) => {
      const st = sess.request({
        ':method': 'CONNECT',
        ':protocol': 'websocket',
        ':scheme': 'https',
        ':authority': 'tunnel.test',
        ':path': '/ws',
      });
      let status = 0;
      let buf = Buffer.alloc(0);
      st.on('response', (hdrs) => { status = hdrs[':status']; });
      st.on('data', (chunk) => {
        buf = Buffer.concat([buf, chunk]);
        if (buf.toString() === 'h2-ext-ws') {
          st.end();
        }
      });
      st.on('end', () => {
        if (status !== 200) return reject(new Error(`H2 Ext CONNECT status=${status}`));
        if (buf.toString() !== 'h2-ext-ws') return reject(new Error(`H2 Ext CONNECT echo=${buf}`));
        resolve();
      });
      st.on('error', reject);
      st.write('h2-ext-ws');
    });

    // 3. H2 RST_STREAM cancellation + session health check
    await new Promise((resolve, reject) => {
      const st = sess.request({
        ':method': 'CONNECT',
        ':authority': 'hang.test:443',
      });
      st.on('response', (hdrs) => {
        if (hdrs[':status'] !== 200) {
          return reject(new Error(`H2 hang CONNECT status=${hdrs[':status']}`));
        }
        st.close(http2.constants.NGHTTP2_CANCEL, () => resolve());
      });
      st.on('error', () => {});
    });

    // Verify H2 session still serves a normal GET after RST_STREAM
    await new Promise((resolve, reject) => {
      const st = sess.request({
        ':method': 'GET',
        ':scheme': 'https',
        ':authority': 'off.test',
        ':path': '/ws-off',
      });
      let status = 0;
      let body = Buffer.alloc(0);
      st.on('response', (hdrs) => { status = hdrs[':status']; });
      st.on('data', (c) => { body = Buffer.concat([body, c]); });
      st.on('end', () => {
        if (status !== 200) return reject(new Error(`post-RST GET status=${status}`));
        resolve();
      });
      st.on('error', reject);
      st.end();
    });

    sess.close();
    console.log('h2 wire checks passed');
  }

  run().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
"""


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port: int, proc: subprocess.Popen, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            err = proc.stderr.read() if proc.stderr else ""
            raise RuntimeError(f"process exited early with {proc.returncode}: {err}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"port {port} did not open within {timeout}s")


def recv_http_head(sock: socket.socket) -> tuple[bytes, bytes]:
    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf.extend(chunk)
    idx = buf.find(b"\r\n\r\n")
    if idx < 0:
        return bytes(buf), b""
    return bytes(buf[: idx + 4]), bytes(buf[idx + 4 :])


def recv_exact(sock: socket.socket, n: int, initial: bytes = b"") -> bytes:
    buf = bytearray(initial)
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError(f"expected {n} bytes, got {len(buf)}")
        buf.extend(chunk)
    return bytes(buf)


def handle_tunnel_client(conn: socket.socket, hang_eof_event: threading.Event | None = None) -> None:
    try:
        head, rest = recv_http_head(conn)
        if not head:
            return
        first_line = head.split(b"\r\n", 1)[0].decode("latin1")
        parts = first_line.split(" ")
        method = parts[0] if len(parts) >= 1 else ""
        target = parts[1] if len(parts) >= 2 else ""

        headers: dict[str, str] = {}
        for line in head.split(b"\r\n")[1:]:
            if b":" in line:
                k, v = line.split(b":", 1)
                headers[k.decode("latin1").strip().lower()] = v.decode("latin1").strip()

        if method == "CONNECT":
            conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            if hang_eof_event is not None:
                while conn.recv(4096):
                    pass
                hang_eof_event.set()
                return
            if rest:
                conn.sendall(rest)
            saw_ping = rest == b"ping"
            while True:
                data = conn.recv(4096)
                if not data:
                    if saw_ping:
                        conn.sendall(b"pong")
                    break
                if data == b"ping":
                    saw_ping = True
                else:
                    conn.sendall(data)
            return

        if target.startswith("/ws-403"):
            body = b"ws-denied"
            conn.sendall(
                f"HTTP/1.1 403 Forbidden\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
                + body
            )
            return

        if target.startswith("/ws-off"):
            body = json.dumps({"headers": headers}).encode()
            conn.sendall(
                f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
                + body
            )
            return

        if headers.get("upgrade", "").lower() == "websocket":
            key = headers.get("sec-websocket-key", "").encode("latin1")
            accept = base64.b64encode(hashlib.sha1(key + WS_GUID).digest()).decode("ascii")
            conn.sendall(
                f"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n".encode()
            )
            if rest:
                conn.sendall(rest)
            while True:
                data = conn.recv(4096)
                if not data:
                    break
                conn.sendall(data)
            return

        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
    except OSError:
        pass
    finally:
        try:
            conn.close()
        except OSError:
            pass


class UpstreamServer:
    def __init__(self, unix_path: Path | None = None, hang_eof_event: threading.Event | None = None):
        self.hang_eof_event = hang_eof_event
        self.stop_flag = False
        if unix_path is not None:
            self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.sock.bind(str(unix_path))
            self.port = 0
        else:
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.sock.bind(("127.0.0.1", 0))
            self.port = self.sock.getsockname()[1]
        self.sock.listen(64)
        self.sock.settimeout(0.2)
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self) -> None:
        while not self.stop_flag:
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(
                target=handle_tunnel_client,
                args=(conn, self.hang_eof_event),
                daemon=True,
            ).start()

    def close(self) -> None:
        self.stop_flag = True
        try:
            self.sock.close()
        except OSError:
            pass


def run_h1_tests(h1_port: int) -> None:
    # 1. H1 CONNECT (200 tunnel)
    with socket.create_connection(("127.0.0.1", h1_port), timeout=5) as s:
        s.sendall(b"CONNECT tunnel.test:443 HTTP/1.1\r\nHost: tunnel.test:443\r\n\r\n")
        head, rest = recv_http_head(s)
        assert b" 200 " in head.split(b"\r\n", 1)[0], head
        s.sendall(b"hello-connect")
        assert recv_exact(s, 13, rest) == b"hello-connect"

    # 2. H1 CONNECT (405 OFF)
    with socket.create_connection(("127.0.0.1", h1_port), timeout=5) as s:
        s.sendall(b"CONNECT off.test:443 HTTP/1.1\r\nHost: off.test:443\r\n\r\n")
        head, _ = recv_http_head(s)
        assert b" 405 " in head.split(b"\r\n", 1)[0], head

    # 3. H1 CONNECT early bytes
    with socket.create_connection(("127.0.0.1", h1_port), timeout=5) as s:
        s.sendall(b"CONNECT tunnel.test:443 HTTP/1.1\r\nHost: tunnel.test:443\r\n\r\nearly-bytes")
        head, rest = recv_http_head(s)
        assert b" 200 " in head.split(b"\r\n", 1)[0], head
        assert recv_exact(s, 11, rest) == b"early-bytes"

    # 4. H1 CONNECT asymmetric SHUT_WR
    with socket.create_connection(("127.0.0.1", h1_port), timeout=5) as s:
        s.sendall(b"CONNECT tunnel.test:443 HTTP/1.1\r\nHost: tunnel.test:443\r\n\r\n")
        head, rest = recv_http_head(s)
        assert b" 200 " in head.split(b"\r\n", 1)[0], head
        s.sendall(b"ping")
        s.shutdown(socket.SHUT_WR)
        assert recv_exact(s, 4, rest) == b"pong"

    # 5. H1 Upgrade: websocket (101 WS echo)
    with socket.create_connection(("127.0.0.1", h1_port), timeout=5) as s:
        s.sendall(
            b"GET /ws HTTP/1.1\r\nHost: tunnel.test\r\nConnection: Upgrade\r\n"
            b"Upgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
            b"Sec-WebSocket-Version: 13\r\n\r\n"
        )
        head, rest = recv_http_head(s)
        assert b" 101 " in head.split(b"\r\n", 1)[0], head
        assert b"s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" in head, head
        s.sendall(b"ws-echo-payload")
        assert recv_exact(s, 15, rest) == b"ws-echo-payload"

    # 6. H1 Upgrade: websocket (403 non-101 fallback)
    with socket.create_connection(("127.0.0.1", h1_port), timeout=5) as s:
        s.sendall(
            b"GET /ws-403 HTTP/1.1\r\nHost: tunnel.test\r\nConnection: Upgrade\r\n"
            b"Upgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
            b"Sec-WebSocket-Version: 13\r\n\r\n"
        )
        head, rest = recv_http_head(s)
        assert b" 403 " in head.split(b"\r\n", 1)[0], head
        assert recv_exact(s, 9, rest) == b"ws-denied"

    # 7. H1 Upgrade: websocket OFF stripped GET
    conn = http.client.HTTPConnection("127.0.0.1", h1_port, timeout=5)
    conn.request(
        "GET", "/ws-off",
        headers={
            "Host": "off.test",
            "Connection": "close, Upgrade",
            "Upgrade": "websocket",
        },
    )
    resp = conn.getresponse()
    assert resp.status == 200, resp.status
    info = json.loads(resp.read().decode("utf-8"))
    conn.close()
    assert "upgrade" not in info["headers"], info
    assert "upgrade" not in info["headers"].get("connection", "").lower(), info

    # 8. Unix upstream
    with socket.create_connection(("127.0.0.1", h1_port), timeout=5) as s:
        s.sendall(
            b"GET /ws HTTP/1.1\r\nHost: unix.test\r\nConnection: Upgrade\r\n"
            b"Upgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
            b"Sec-WebSocket-Version: 13\r\n\r\n"
        )
        head, rest = recv_http_head(s)
        assert b" 101 " in head.split(b"\r\n", 1)[0], head
        s.sendall(b"unix-ws-ok")
        assert recv_exact(s, 10, rest) == b"unix-ws-ok"

    # 9. TLS wss:// upstream
    with socket.create_connection(("127.0.0.1", h1_port), timeout=5) as s:
        s.sendall(
            b"GET /ws HTTP/1.1\r\nHost: wss.test\r\nConnection: Upgrade\r\n"
            b"Upgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
            b"Sec-WebSocket-Version: 13\r\n\r\n"
        )
        head, rest = recv_http_head(s)
        assert b" 101 " in head.split(b"\r\n", 1)[0], head
        s.sendall(b"wss-ws-ok")
        assert recv_exact(s, 9, rest) == b"wss-ws-ok"

    print("h1/unix/wss wire checks passed")


def run_idle_timeout_test(binary: Path, up_port: int, tmp: Path) -> None:
    idle_port = free_port()
    idle_conf = tmp / "silly_idle.yaml"
    idle_conf.write_text(f"""listen:
  host: 127.0.0.1
  port: {idle_port}
hosts:
  idle.test:
    paths:
      /:
        proxy.reverse.url: http://127.0.0.1:{up_port}
        proxy.tunnel: ON
        proxy.timeout.io: 250
""")
    proc = subprocess.Popen(
        [str(binary), "-c", str(idle_conf)],
        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
    )
    try:
        wait_port(idle_port, proc)
        with socket.create_connection(("127.0.0.1", idle_port), timeout=3) as s:
            s.sendall(b"CONNECT idle.test:443 HTTP/1.1\r\nHost: idle.test:443\r\n\r\n")
            head, rest = recv_http_head(s)
            assert b" 200 " in head.split(b"\r\n", 1)[0], head
            s.sendall(b"alive")
            assert recv_exact(s, 5, rest) == b"alive"
            t0 = time.monotonic()
            try:
                eof_chunk = s.recv(1024)
                assert eof_chunk == b"", f"expected EOF on idle timeout, got {eof_chunk!r}"
            except (ConnectionResetError, BrokenPipeError):
                pass
            elapsed = time.monotonic() - t0
            assert elapsed < 2.0, f"idle timeout took too long: {elapsed:.2f}s"
    finally:
        proc.terminate()
        proc.wait(timeout=5)
    print("idle timeout wire check passed")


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

        node_script = tmp / "node_wire.js"
        node_script.write_text(NODE_WSS_AND_H2_SCRIPT)
        wss_state = tmp / "wss_state.json"
        wss_proc = subprocess.Popen(
            ["node", str(node_script), "wss-upstream", str(cert), str(key), str(wss_state)]
        )
        hang_eof = threading.Event()
        up_main = UpstreamServer()
        up_hang = UpstreamServer(hang_eof_event=hang_eof)
        up_unix = UpstreamServer(unix_path=tmp / "up.sock")
        try:
            deadline = time.monotonic() + 10.0
            while not wss_state.exists() and time.monotonic() < deadline:
                time.sleep(0.05)
            wss_port = json.loads(wss_state.read_text())["port"]

            h1_port = free_port()
            h2_port = free_port()
            hosts_yaml = f"""hosts:
  tunnel.test:
    paths:
      /:
        proxy.reverse.url: http://127.0.0.1:{up_main.port}
        proxy.tunnel: ON
  off.test:
    paths:
      /:
        proxy.reverse.url: http://127.0.0.1:{up_main.port}
        proxy.tunnel: OFF
  unix.test:
    paths:
      /:
        proxy.reverse.url: "http://[unix:{tmp / 'up.sock'}]/"
        proxy.tunnel: ON
  wss.test:
    paths:
      /:
        proxy.reverse.url: https://127.0.0.1:{wss_port}
        proxy.ssl.cafile: {cert}
        proxy.tunnel: ON
  idle.test:
    paths:
      /:
        proxy.reverse.url: http://127.0.0.1:{up_main.port}
        proxy.tunnel: ON
        proxy.timeout.io: 250
  hang.test:
    paths:
      /:
        proxy.reverse.url: http://127.0.0.1:{up_hang.port}
        proxy.tunnel: ON
"""
            h1_conf = tmp / "silly_h1.yaml"
            h1_conf.write_text(
                f"listen:\n  host: 127.0.0.1\n  port: {h1_port}\n" + hosts_yaml
            )
            h2_conf = tmp / "silly_h2.yaml"
            h2_conf.write_text(
                f"listen:\n  host: 127.0.0.1\n  port: {h2_port}\n  ssl:\n"
                f"    certificate-file: {cert}\n    key-file: {key}\n" + hosts_yaml
            )
            silly_h1 = subprocess.Popen(
                [str(binary), "-c", str(h1_conf)],
                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
            )
            silly_h2 = subprocess.Popen(
                [str(binary), "-c", str(h2_conf)],
                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
            )
            try:
                wait_port(h1_port, silly_h1)
                wait_port(h2_port, silly_h2)
                run_h1_tests(h1_port)
                run_idle_timeout_test(binary, up_main.port, tmp)
                subprocess.run(
                    ["node", str(node_script), "h2-client", str(h2_port)],
                    check=True,
                )
                assert hang_eof.wait(timeout=3.0), "upstream did not observe EOF after H2 RST_STREAM"
            finally:
                silly_h1.terminate()
                silly_h2.terminate()
                silly_h1.wait(timeout=5)
                silly_h2.wait(timeout=5)
        finally:
            wss_proc.terminate()
            wss_proc.wait(timeout=5)
            up_main.close()
            up_hang.close()
            up_unix.close()

    print("reverse-tunnel wire.py passed")


if __name__ == "__main__":
    main()
