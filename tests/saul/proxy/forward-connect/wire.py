#!/usr/bin/env python3
"""End-to-end live H1/H2 wire parity, Happy Eyeballs v2, and 5-CVE security harness for forward CONNECT."""

import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

NODE_H2_SCRIPT = r"""
const http2 = require('http2');

const [,, proxyPortStr, echoPortStr, hangPortStr] = process.argv;
const proxyPort = parseInt(proxyPortStr, 10);
const echoPort = parseInt(echoPortStr, 10);
const hangPort = parseInt(hangPortStr, 10);

async function runConnect(sess, authority, payload) {
  return new Promise((resolve, reject) => {
    const st = sess.request({
      ':method': 'CONNECT',
      ':authority': authority,
    });
    let status = 0;
    let buf = Buffer.alloc(0);
    st.on('response', (hdrs) => { status = hdrs[':status']; });
    st.on('data', (chunk) => { buf = Buffer.concat([buf, chunk]); });
    st.on('end', () => {
      if (status !== 200) return reject(new Error(`H2 CONNECT ${authority} status=${status}`));
      if (buf.toString() !== payload) return reject(new Error(`H2 CONNECT echo=${buf.toString()} want=${payload}`));
      resolve();
    });
    st.on('error', reject);
    st.end(payload);
  });
}

async function run() {
  const sess = http2.connect(`https://127.0.0.1:${proxyPort}`, {
    rejectUnauthorized: false,
  });
  await new Promise((resolve, reject) => {
    sess.once('connect', resolve);
    sess.once('error', reject);
  });

  // 1. Single H2 CONNECT + END_STREAM half-close
  await runConnect(sess, `127.0.0.1:${echoPort}`, 'h2-connect-single');

  // 2. Concurrent multiplexed H2 CONNECT streams
  await Promise.all([
    runConnect(sess, `127.0.0.1:${echoPort}`, 'h2-mux-1'),
    runConnect(sess, `127.0.0.1:${echoPort}`, 'h2-mux-2'),
    runConnect(sess, `127.0.0.1:${echoPort}`, 'h2-mux-3'),
  ]);

  // 3. CVE-4: H2 RST_STREAM mid-connect against blackhole, then subsequent CONNECT succeeds
  await new Promise((resolve) => {
    const st = sess.request({
      ':method': 'CONNECT',
      ':authority': `192.0.2.1:${hangPort}`,
    });
    st.on('error', () => {});
    setTimeout(() => {
      st.close(http2.constants.NGHTTP2_CANCEL, () => resolve());
    }, 50);
  });
  await runConnect(sess, `127.0.0.1:${echoPort}`, 'h2-after-rst');

  sess.close();
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
"""


def free_port(family: int = socket.AF_INET, host: str = "127.0.0.1") -> int:
    with socket.socket(family, socket.SOCK_STREAM) as s:
        s.bind((host, 0))
        return s.getsockname()[1]


def wait_port(port: int, proc: subprocess.Popen, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            err = proc.stderr.read() if proc.stderr else ""
            raise RuntimeError(f"silly-server exited early ({proc.returncode}): {err}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"timed out waiting for port {port}")


def recv_http_head(sock: socket.socket) -> tuple[bytes, bytes]:
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
    if b"\r\n\r\n" not in buf:
        return buf, b""
    head, rest = buf.split(b"\r\n\r\n", 1)
    return head + b"\r\n\r\n", rest


def parse_status(head: bytes) -> int:
    first_line = head.split(b"\r\n", 1)[0].decode("latin1")
    parts = first_line.split(" ")
    if len(parts) < 2:
        raise AssertionError(f"malformed HTTP status line: {first_line!r}")
    return int(parts[1])


class EchoServer:
    def __init__(self, family: int = socket.AF_INET, host: str = "127.0.0.1", port: int = 0):
        self.accept_count = 0
        self._stop = threading.Event()
        self._sock = socket.socket(family, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if family == socket.AF_INET6:
            self._sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        self._sock.bind((host, port))
        self._sock.listen(32)
        self._sock.settimeout(0.2)
        self.port = self._sock.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _handle(self, conn: socket.socket) -> None:
        try:
            while True:
                data = conn.recv(4096)
                if not data:
                    break
                conn.sendall(data)
            try:
                conn.shutdown(socket.SHUT_WR)
            except OSError:
                pass
        except OSError:
            pass
        finally:
            conn.close()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            self.accept_count += 1
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def close(self) -> None:
        self._stop.set()
        self._sock.close()
        self._thread.join(timeout=2.0)


def connect_h1(proxy_port: int, host_header: str, target: str, extra_headers: str = "", trailing: bytes = b"") -> tuple[socket.socket, bytes, bytes]:
    s = socket.create_connection(("127.0.0.1", proxy_port), timeout=5.0)
    req = (
        f"CONNECT {target} HTTP/1.1\r\n"
        f"Host: {host_header}\r\n"
        f"{extra_headers}\r\n"
    ).encode("ascii") + trailing
    s.sendall(req)
    head, rest = recv_http_head(s)
    return s, head, rest


def http_get(proxy_port: int, host_header: str, path: str) -> tuple[int, bytes, bytes]:
    with socket.create_connection(("127.0.0.1", proxy_port), timeout=5.0) as s:
        req = f"GET {path} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\n\r\n".encode("ascii")
        s.sendall(req)
        head, rest = recv_http_head(s)
        chunks = [rest]
        while True:
            try:
                c = s.recv(4096)
            except OSError:
                break
            if not c:
                break
            chunks.append(c)
        return parse_status(head), head, b"".join(chunks)


def run_h1_tests(h1_port: int, echo_port: int, denied_port: int, blackhole_port: int, closed_port: int) -> None:
    # 1. H1 CONNECT 200 + bidirectional relay + pipelined bytes + TCP half-close
    s, head, rest = connect_h1(h1_port, "allow.test", f"127.0.0.1:{echo_port}", trailing=b"pipe-1")
    try:
        assert parse_status(head) == 200, f"expected 200, got {head!r}"
        got = rest
        while len(got) < len(b"pipe-1"):
            got += s.recv(4096)
        assert got == b"pipe-1", f"pipelined echo mismatch: {got!r}"

        s.sendall(b"bidir-2")
        got2 = b""
        while len(got2) < len(b"bidir-2"):
            got2 += s.recv(4096)
        assert got2 == b"bidir-2", f"bidir echo mismatch: {got2!r}"

        # Half-close: client sends FIN, server echoes/closes cleanly
        s.shutdown(socket.SHUT_WR)
        eof = s.recv(4096)
        assert eof == b"", f"expected EOF after half-close, got {eof!r}"
    finally:
        s.close()

    # 2. Ordered ACL enforcement
    # allow.test has: -127.0.0.1:<denied_port>, +127.0.0.1:1024-65535
    s, head, _ = connect_h1(h1_port, "allow.test", f"127.0.0.1:{denied_port}")
    s.close()
    assert parse_status(head) == 403, f"expected 403 for denied port, got {head!r}"

    # deny-default.test has only +127.0.0.1:1 (default-deny for echo_port)
    s, head, _ = connect_h1(h1_port, "deny-default.test", f"127.0.0.1:{echo_port}")
    s.close()
    assert parse_status(head) == 403, f"expected 403 for default-deny, got {head!r}"

    # 3. Ordered fall-through on '/'
    st, _, body = http_get(h1_port, "fallthrough.test", "/hello.txt")
    assert st == 200 and body == b"hello-from-file-dir\n", f"fallthrough GET failed: {st} {body!r}"
    s, head, _ = connect_h1(h1_port, "fallthrough.test", f"127.0.0.1:{echo_port}")
    s.close()
    assert parse_status(head) == 200, f"fallthrough CONNECT failed: {head!r}"

    # Sole proxy.connect on '/' -> GET returns 405 with Allow: CONNECT
    st, head, _ = http_get(h1_port, "allow.test", "/")
    assert st == 405, f"expected 405 for GET on sole proxy.connect, got {st}"
    assert b"allow: connect" in head.lower(), f"missing Allow: CONNECT header in {head!r}"

    # 4. Policy composition: header.set on 403, error-doc on 403, /status counters
    s, head, body = connect_h1(h1_port, "policy.test", f"127.0.0.1:{echo_port}")
    while True:
        c = s.recv(4096)
        if not c:
            break
        body += c
    s.close()
    assert parse_status(head) == 403, f"expected 403 on policy.test, got {head!r}"
    assert b"x-proxy-policy: enforced" in head.lower(), f"missing header.set on 403: {head!r}"
    assert b"custom-403-doc" in body, f"missing error-doc body on 403: {body!r}"

    st, _, status_body = http_get(h1_port, "fallthrough.test", "/status/json")
    assert st == 200, f"expected 200 from /status, got {st}"
    status_json = json.loads(status_body.decode("utf-8"))
    assert "connections" in status_json or "requests" in status_json, f"unexpected /status payload: {status_json}"

    # 5. CVE-1: Unspecified targets denied with 403 even under +*,
    #    and IPv4-mapped loopback denied with 403 under -127.0.0.0/8
    for host_hdr, target in (
        ("wildcard.test", f"0.0.0.0:{echo_port}"),
        ("wildcard.test", f"[::]:{echo_port}"),
        ("wildcard.test", f"[::ffff:0.0.0.0]:{echo_port}"),
        ("no-loopback.test", f"[::ffff:127.0.0.1]:{echo_port}"),
    ):
        s, head, _ = connect_h1(h1_port, host_hdr, target)
        s.close()
        assert parse_status(head) == 403, f"CVE-1 failed for {target}: {head!r}"

    # 6. CVE-2: localhost resolved to 127.0.0.1/::1 denied by -127.0.0.0/8 & -[::1]/128 with 0 upstream accepts
    local_probe = EchoServer()
    try:
        s, head, _ = connect_h1(h1_port, "no-loopback.test", f"localhost:{local_probe.port}")
        s.close()
        assert parse_status(head) == 403, f"CVE-2 expected 403, got {head!r}"
        assert local_probe.accept_count == 0, f"CVE-2 leaked upstream connect: accept_count={local_probe.accept_count}"
    finally:
        local_probe.close()

    # 7. CVE-3: Request smuggling / invalid CONNECT target -> 400 + close;
    #    denied 403 CONNECT with pipelined GET -> Connection: close + 0 second response bytes
    for target, extra in (
        (f"127.0.0.1:{echo_port}", "Content-Length: 5\r\n"),
        (f"127.0.0.1:{echo_port}", "Transfer-Encoding: chunked\r\n"),
        ("/", ""),
        (f"http://127.0.0.1:{echo_port}/", ""),
    ):
        s, head, _ = connect_h1(h1_port, "allow.test", target, extra_headers=extra)
        s.close()
        assert parse_status(head) == 400, f"CVE-3 expected 400 for {target!r} {extra!r}, got {head!r}"

    s, head, rest = connect_h1(
        h1_port,
        "deny-default.test",
        f"127.0.0.1:{echo_port}",
        trailing=b"GET /secret HTTP/1.1\r\nHost: fallthrough.test\r\n\r\n",
    )
    tail = rest
    while True:
        c = s.recv(4096)
        if not c:
            break
        tail += c
    s.close()
    assert parse_status(head) == 403, f"CVE-3 expected 403, got {head!r}"
    assert b"connection: close" in head.lower(), f"CVE-3 missing Connection: close: {head!r}"
    assert b"HTTP/1.1 200" not in tail and b"secret" not in tail, f"CVE-3 pipelined request leaked response: {tail!r}"

    # 8. CVE-4: H1 client disconnect mid-connect against blackhole, then subsequent CONNECT succeeds
    s = socket.create_connection(("127.0.0.1", h1_port), timeout=5.0)
    s.sendall(f"CONNECT 192.0.2.1:{blackhole_port} HTTP/1.1\r\nHost: allow.test\r\n\r\n".encode("ascii"))
    time.sleep(0.05)
    s.close()
    s2, head2, _ = connect_h1(h1_port, "allow.test", f"127.0.0.1:{echo_port}")
    s2.close()
    assert parse_status(head2) == 200, f"CVE-4 subsequent CONNECT failed: {head2!r}"

    # 9. CVE-5: Unreachable port -> 502, blackhole/timeout -> 504
    s, head, _ = connect_h1(h1_port, "allow.test", f"127.0.0.1:{closed_port}")
    s.close()
    assert parse_status(head) == 502, f"CVE-5 unreachable expected 502, got {head!r}"

    s, head, _ = connect_h1(h1_port, "short-timeout.test", f"192.0.2.1:{blackhole_port}")
    s.close()
    assert parse_status(head) == 504, f"CVE-5 blackhole expected 504, got {head!r}"


def run_happy_eyeballs_test(h1_port: int) -> None:
    # Bind only IPv4 127.0.0.1 on an ephemeral port; localhost resolves to ::1 and 127.0.0.1.
    # ::1 refuses immediately (or races), 127.0.0.1 succeeds rapidly with 50ms stagger.
    v4_echo = EchoServer(family=socket.AF_INET, host="127.0.0.1")
    try:
        t0 = time.monotonic()
        s, head, _ = connect_h1(h1_port, "eyeballs.test", f"localhost:{v4_echo.port}")
        elapsed = time.monotonic() - t0
        try:
            assert parse_status(head) == 200, f"Happy Eyeballs expected 200, got {head!r}"
            assert elapsed < 1.5, f"Happy Eyeballs took too long: {elapsed:.3f}s"
            s.sendall(b"he-ok")
            assert s.recv(4096) == b"he-ok"
        finally:
            s.close()
    finally:
        v4_echo.close()


def main() -> None:
    repo_root = Path(__file__).resolve().parents[4]
    openssl_bin = os.environ.get("OPENSSL", "openssl")

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        if len(sys.argv) > 1:
            binary = Path(sys.argv[1]).resolve()
        else:
            binary = tmp / "silly-server"
            subprocess.run(
                ["goose", "build", "--offline", "cmd/silly-server/main.goose", "-o", str(binary)],
                cwd=str(repo_root),
                check=True,
            )

        cert = tmp / "srv.pem"
        key = tmp / "srv.key"
        subprocess.run(
            [openssl_bin, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
             "-keyout", str(key), "-out", str(cert), "-days", "1",
             "-subj", "/CN=127.0.0.1",
             "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost"],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )

        docroot = tmp / "docroot"
        docroot.mkdir()
        (docroot / "hello.txt").write_text("hello-from-file-dir\n")
        (docroot / "403.html").write_text("custom-403-doc\n")
        access_log = tmp / "access.log"

        echo_srv = EchoServer()
        denied_srv = EchoServer()
        closed_port = free_port()

        # Blackhole socket: listen(1) with no accept, or we use a non-routable/stalled port?
        # On loopback, a socket with backlog=0 still completes TCP handshake in kernel on macOS.
        # 192.0.2.1 (TEST-NET-1) drops SYNs and triggers connect timeout (504).
        # For H1/H2 RST_STREAM mid-connect, we can also use 192.0.2.1:80.
        blackhole_port = 80

        try:
            h1_port = free_port()
            h2_port = free_port()
            hosts_yaml = f"""access-log: {access_log}
hosts:
  allow.test:
    paths:
      /:
        proxy.connect:
          - "-127.0.0.1:{denied_srv.port}"
          - "+127.0.0.1:1024-65535"
  deny-default.test:
    paths:
      /:
        proxy.connect:
          - "+127.0.0.1:1"
  fallthrough.test:
    paths:
      /:
        - proxy.connect:
            - "+127.0.0.1:1024-65535"
        - file.dir: {docroot}
      /status:
        status: ON
  policy.test:
    paths:
      /:
        proxy.connect:
          - "+127.0.0.1:1"
        header.set: "X-Proxy-Policy: enforced"
        error-doc:
          - status: 403
            url: /errors/403.html
      /errors:
        file.dir: {docroot}
  wildcard.test:
    paths:
      /:
        proxy.connect:
          - "+*"
  no-loopback.test:
    paths:
      /:
        proxy.connect:
          - "-127.0.0.0/8"
          - "-[::1]/128"
          - "+*"
  eyeballs.test:
    paths:
      /:
        proxy.happy-eyeballs.connection-attempt-delay: 50
        proxy.connect:
          - "+127.0.0.1:1024-65535"
          - "+[::1]:1024-65535"
  short-timeout.test:
    paths:
      /:
        proxy.timeout.io: 150
        proxy.connect:
          - "+*"
"""
            h1_conf = tmp / "silly_h1.yaml"
            h1_conf.write_text(f"listen:\n  host: 127.0.0.1\n  port: {h1_port}\n" + hosts_yaml)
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

                run_h1_tests(h1_port, echo_srv.port, denied_srv.port, blackhole_port, closed_port)
                run_happy_eyeballs_test(h1_port)

                node_script = tmp / "h2_wire.js"
                node_script.write_text(NODE_H2_SCRIPT)
                subprocess.run(
                    ["node", str(node_script), str(h2_port), str(echo_srv.port), str(blackhole_port)],
                    check=True,
                )

                # Verify access-log captured CONNECT statuses
                time.sleep(0.1)
                log_text = access_log.read_text()
                assert "CONNECT " in log_text, f"access-log missing CONNECT entries: {log_text[:200]!r}"
            finally:
                silly_h1.terminate()
                silly_h2.terminate()
                silly_h1.wait(timeout=5)
                silly_h2.wait(timeout=5)
        finally:
            echo_srv.close()
            denied_srv.close()

    print("forward-connect wire.py passed")


if __name__ == "__main__":
    main()
