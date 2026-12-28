#!/usr/bin/env python3
"""Live wire verification for fastcgi-transport (silly-server H1+H2 against TCP+Unix FastCGI)."""

from __future__ import annotations

import http.client
import os
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "tests/standalone/fixture_support"))
from directives import expected_directives

FCGI_VERSION_1 = 1
FCGI_BEGIN_REQUEST = 1
FCGI_ABORT_REQUEST = 2
FCGI_END_REQUEST = 3
FCGI_PARAMS = 4
FCGI_STDIN = 5
FCGI_STDOUT = 6
FCGI_STDERR = 7
FCGI_KEEP_CONN = 1
FCGI_REQUEST_COMPLETE = 0


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port: int, timeout: float = 5.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"port {port} did not open")


def build_server(work: Path) -> Path:
    binary = work / "silly-server"
    env = os.environ.copy()
    env.setdefault("GOOSE_HOME", str(work / "goose"))
    subprocess.run(
        ["goose", "build", "-O2", str(ROOT / "cmd/silly-server/main.goose"), "--offline", "-o", str(binary)],
        cwd=ROOT,
        env=env,
        check=True,
    )
    return binary


def gen_cert(work: Path) -> tuple[Path, Path]:
    cert = work / "cert.pem"
    key = work / "key.pem"
    openssl = os.environ.get("OPENSSL", "openssl")
    subprocess.run(
        [
            openssl, "req", "-x509", "-newkey", "rsa:2048",
            "-keyout", str(key), "-out", str(cert),
            "-days", "1", "-nodes", "-subj", "/CN=app.local",
        ],
        check=True,
        capture_output=True,
    )
    return cert, key


def fcgi_record(rec_type: int, req_id: int, content: bytes) -> bytes:
    pad_len = (8 - (len(content) % 8)) % 8
    header = struct.pack("!BBHHBB", FCGI_VERSION_1, rec_type, req_id, len(content), pad_len, 0)
    return header + content + (b"\x00" * pad_len)


def decode_nv_pairs(data: bytes) -> dict[str, str]:
    out: dict[str, str] = {}
    i = 0
    while i < len(data):
        if data[i] & 0x80:
            nlen = struct.unpack("!I", data[i:i + 4])[0] & 0x7FFFFFFF
            i += 4
        else:
            nlen = data[i]
            i += 1
        if data[i] & 0x80:
            vlen = struct.unpack("!I", data[i:i + 4])[0] & 0x7FFFFFFF
            i += 4
        else:
            vlen = data[i]
            i += 1
        name = data[i:i + nlen].decode("latin1")
        i += nlen
        val = data[i:i + vlen].decode("latin1")
        i += vlen
        out[name] = val
    return out


def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("unexpected EOF")
        buf.extend(chunk)
    return bytes(buf)


class MockFastCgiServer:
    def __init__(self, family: int, address) -> None:
        self.sock = socket.socket(family, socket.SOCK_STREAM)
        if family == socket.AF_INET:
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(address)
        self.sock.listen(32)
        self.sock.settimeout(0.2)
        self.stop_ev = threading.Event()
        self.conn_count = 0
        self.lock = threading.Lock()
        self.thread = threading.Thread(target=self._accept_loop, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.stop_ev.set()
        self.thread.join(timeout=2)
        self.sock.close()

    def _accept_loop(self) -> None:
        while not self.stop_ev.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with self.lock:
                self.conn_count += 1
                cid = self.conn_count
            t = threading.Thread(target=self._handle_conn, args=(conn, cid), daemon=True)
            t.start()

    def _handle_conn(self, conn: socket.socket, cid: int) -> None:
        try:
            while not self.stop_ev.is_set():
                try:
                    hdr = recv_exact(conn, 8)
                except (EOFError, OSError):
                    break
                _, rec_type, req_id, clen, plen, _ = struct.unpack("!BBHHBB", hdr)
                content = recv_exact(conn, clen) if clen else b""
                if plen:
                    recv_exact(conn, plen)
                if rec_type != FCGI_BEGIN_REQUEST:
                    continue
                keep = bool((content[2] if len(content) >= 3 else 0) & FCGI_KEEP_CONN)
                params_buf = bytearray()
                stdin_buf = bytearray()
                early_sent = False

                while True:
                    h2 = recv_exact(conn, 8)
                    _, rt2, _, cl2, pl2, _ = struct.unpack("!BBHHBB", h2)
                    c2 = recv_exact(conn, cl2) if cl2 else b""
                    if pl2:
                        recv_exact(conn, pl2)
                    if rt2 == FCGI_PARAMS:
                        params_buf.extend(c2)
                    elif rt2 == FCGI_STDIN:
                        if cl2 == 0:
                            break
                        stdin_buf.extend(c2)
                        params = decode_nv_pairs(bytes(params_buf))
                        uri = params.get("REQUEST_URI", "")
                        if uri.startswith("/fcgi/early") and not early_sent:
                            early_sent = True
                            body = b"Content-Type: text/plain\r\n\r\nearly-ok\n"
                            end_b = struct.pack("!IBBBB", 0, FCGI_REQUEST_COMPLETE, 0, 0, 0)
                            conn.sendall(
                                fcgi_record(FCGI_STDOUT, req_id, body)
                                + fcgi_record(FCGI_STDOUT, req_id, b"")
                                + fcgi_record(FCGI_END_REQUEST, req_id, end_b)
                            )
                            break

                if early_sent:
                    if not keep:
                        break
                    continue

                params = decode_nv_pairs(bytes(params_buf))
                uri = params.get("REQUEST_URI", "")
                method = params.get("REQUEST_METHOD", "GET")

                if uri.startswith("/fcgi/timeout"):
                    time.sleep(1.5)
                    break
                if uri.startswith("/fcgi/truncate"):
                    conn.sendall(fcgi_record(FCGI_STDOUT, req_id, b"Content-Type: text/plain\r\n"))
                    break
                if uri.startswith("/fcgi/204"):
                    resp = b"Status: 204 No Content\r\nX-No-Content: 1\r\n\r\n"
                elif uri.startswith("/fcgi/redirect"):
                    resp = b"Location: /target\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\n\r\n"
                elif uri.startswith("/fcgi/reproxy"):
                    resp = b"X-Reproxy-URL: /reproxy-target\r\n\r\nignored"
                elif uri.startswith("/fcgi/stderr"):
                    conn.sendall(fcgi_record(FCGI_STDERR, req_id, b"mock-fcgi-stderr-line\n"))
                    resp = b"Content-Type: text/plain\r\n\r\nstderr-ok\n"
                elif uri.startswith("/fcgi/stream"):
                    head = b"Content-Type: application/octet-stream\r\n\r\n"
                    conn.sendall(fcgi_record(FCGI_STDOUT, req_id, head))
                    payload = b"X" * 80000
                    for off in range(0, len(payload), 16384):
                        conn.sendall(fcgi_record(FCGI_STDOUT, req_id, payload[off:off + 16384]))
                    end_b = struct.pack("!IBBBB", 0, FCGI_REQUEST_COMPLETE, 0, 0, 0)
                    conn.sendall(fcgi_record(FCGI_STDOUT, req_id, b"") + fcgi_record(FCGI_END_REQUEST, req_id, end_b))
                    if not keep:
                        break
                    continue
                elif method == "HEAD":
                    resp = b"Content-Type: text/plain\r\nContent-Length: 5\r\n\r\n"
                elif uri.startswith("/fcgi/echo"):
                    resp = f"Content-Type: text/plain\r\nX-Conn-Id: {cid}\r\n\r\n".encode() + bytes(stdin_buf)
                else:
                    info = (
                        f"cid={cid} script={params.get('SCRIPT_FILENAME', '')} "
                        f"path_info={params.get('PATH_INFO', '')} "
                        f"env_a={params.get('ENV_A', '')} env_b={params.get('ENV_B', '')}"
                    )
                    resp = f"Content-Type: text/plain\r\nX-Conn-Id: {cid}\r\n\r\n{info}".encode()

                end_b = struct.pack("!IBBBB", 0, FCGI_REQUEST_COMPLETE, 0, 0, 0)
                out_chunks = bytearray()
                for off in range(0, len(resp), 16384):
                    out_chunks.extend(fcgi_record(FCGI_STDOUT, req_id, resp[off:off + 16384]))
                out_chunks.extend(fcgi_record(FCGI_STDOUT, req_id, b""))
                out_chunks.extend(fcgi_record(FCGI_END_REQUEST, req_id, end_b))
                conn.sendall(bytes(out_chunks))
                if not keep:
                    break
        except (EOFError, OSError):
            pass
        finally:
            conn.close()


def req_h1(port: int, method: str, path: str, headers: dict[str, str] | None = None, body: bytes | None = None):
    hdrs = {"Host": "app.local"}
    if headers:
        hdrs.update(headers)
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.request(method, path, body=body, headers=hdrs)
    resp = conn.getresponse()
    data = resp.read()
    hdr_list = resp.getheaders()
    conn.close()
    return resp.status, hdr_list, data


def req_h2(port: int, method: str, path: str, body: bytes | None = None):
    cmd = ["curl", "-skS", "--http2", "-D", "-", "-o", "-", "-X", method, "-H", "Host: app.local"]
    if body is not None:
        cmd.extend(["--data-binary", "@-"])
    cmd.append(f"https://127.0.0.1:{port}{path}")
    res = subprocess.run(cmd, input=body, capture_output=True, check=True)
    raw = res.stdout
    sep = b"\r\n\r\n" if b"\r\n\r\n" in raw else b"\n\n"
    head_bytes, resp_body = raw.split(sep, 1)
    status_line = head_bytes.splitlines()[0].decode("latin1")
    status = int(status_line.split()[1])
    return status, head_bytes.decode("latin1"), resp_body


def check_list_directives(binary: Path) -> None:
    res = subprocess.run([str(binary), "--list-directives"], capture_output=True, text=True, check=True)
    actual = [line.strip() for line in res.stdout.splitlines() if line.strip()]
    expected = expected_directives()
    assert actual == expected, f"--list-directives mismatch:\nactual={actual}\nexpected={expected}"
    print("--list-directives parity PASSED")


def check_invalid_configs(binary: Path, work: Path) -> None:
    base = "listen:\n  host: 127.0.0.1\n  port: 0\nhosts:\n  app.local:\n    paths:\n      /:\n"
    bad_configs = [
        ("bad-timeout-io", base + "        fastcgi.connect: 9000\n        fastcgi.timeout.io: -1\n"),
        ("bad-timeout-ka", base + "        fastcgi.connect: 9000\n        fastcgi.timeout.keepalive: -5\n"),
        ("bad-connect-empty", base + "        fastcgi.connect: \"\"\n"),
    ]
    for name, content in bad_configs:
        cfg = work / f"invalid-{name}.yaml"
        cfg.write_text(content)
        res = subprocess.run([str(binary), "-t", "-c", str(cfg)], capture_output=True, text=True)
        assert res.returncode != 0, f"expected invalid config {name} to fail"
    print("invalid config rejections PASSED")


def main() -> None:
    with tempfile.TemporaryDirectory() as td:
        work = Path(td)
        binary = build_server(work)
        check_list_directives(binary)
        check_invalid_configs(binary, work)

        cert, key = gen_cert(work)
        docroot = work / "www"
        docroot.mkdir(parents=True)
        (docroot / "index.php").write_text("<?php echo 'idx'; ?>\n")
        (docroot / "app.php").write_text("<?php echo 'app'; ?>\n")
        (docroot / "reproxy-target").write_text("reproxied-ok\n")

        tcp_port = free_port()
        unix_sock = work / "fcgi.sock"
        fcgi_tcp = MockFastCgiServer(socket.AF_INET, ("127.0.0.1", tcp_port))
        fcgi_unix = MockFastCgiServer(socket.AF_UNIX, str(unix_sock))

        h1_port = free_port()
        h2_port = free_port()
        err_log = work / "error.log"
        routes_yaml = f"""error-log: {err_log}
setenv:
  ENV_A: global_a
  ENV_B: global_b
hosts:
  "app.local":
    setenv:
      ENV_B: host_b
    unsetenv:
      - ENV_A
    paths:
      "/fcgi":
        fastcgi.connect: {tcp_port}
        fastcgi.timeout.io: 500
        fastcgi.timeout.keepalive: 400
        reproxy: ON
      "/fcgi-no-ka":
        fastcgi.connect: {tcp_port}
        fastcgi.timeout.keepalive: 0
      "/fcgi-unix":
        fastcgi.connect:
          port: {unix_sock}
          type: unix
        fastcgi.timeout.keepalive: 500
      "/php":
        file.dir: {docroot}
        file.index:
          - index.php
        file.custom-handler:
          - extension: .php
            fastcgi.connect: {tcp_port}
      "/":
        file.dir: {docroot}
"""
        cfg_h1 = work / "server_h1.yaml"
        cfg_h1.write_text(f"listen:\n  host: 127.0.0.1\n  port: {h1_port}\n" + routes_yaml)
        cfg_h2 = work / "server_h2.yaml"
        cfg_h2.write_text(
            f"listen:\n  host: 127.0.0.1\n  port: {h2_port}\n  ssl:\n    certificate-file: {cert}\n    key-file: {key}\n"
            + routes_yaml
        )

        proc_h1 = subprocess.Popen([str(binary), "-c", str(cfg_h1)], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        proc_h2 = subprocess.Popen([str(binary), "-c", str(cfg_h2)], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        try:
            for p, pr in ((h1_port, proc_h1), (h2_port, proc_h2)):
                try:
                    wait_port(p)
                except Exception:
                    if pr.poll() is not None:
                        raise RuntimeError(f"silly-server exited {pr.returncode}: {pr.stderr.read()}")
                    raise

            st, hdrs, body = req_h1(h1_port, "GET", "/fcgi/hello")
            assert st == 200 and b"cid=" in body, f"tcp GET failed: {st} {body!r}"

            st, hdrs, body = req_h1(h1_port, "GET", "/fcgi-unix/hello")
            assert st == 200 and b"cid=" in body, f"unix GET failed: {st} {body!r}"

            st, _, body = req_h1(h1_port, "POST", "/fcgi/echo", body=b"Z" * 70000)
            assert st == 200 and body == b"Z" * 70000, f"H1 >64KiB POST failed: {st} len={len(body)}"

            st, _, body = req_h1(h1_port, "GET", "/fcgi/stream")
            assert st == 200 and body == b"X" * 80000, f"H1 >64KiB stream failed: {st} len={len(body)}"

            st, _, body = req_h1(h1_port, "HEAD", "/fcgi/head")
            assert st == 200 and body == b"", f"HEAD failed: {st} {body!r}"

            st, _, body = req_h1(h1_port, "GET", "/fcgi/204")
            assert st == 204 and body == b"", f"204 failed: {st} {body!r}"

            st, hdrs, _ = req_h1(h1_port, "GET", "/fcgi/redirect")
            assert st == 302, f"Location->302 failed: {st}"
            cookies = [v for k, v in hdrs if k.lower() == "set-cookie"]
            assert cookies == ["a=1", "b=2"], f"duplicate Set-Cookie failed: {cookies}"

            st, _, body = req_h1(h1_port, "GET", "/fcgi/reproxy")
            assert st == 200 and body == b"reproxied-ok\n", f"X-Reproxy-URL failed: {st} {body!r}"

            st, _, body = req_h1(h1_port, "GET", "/fcgi/stderr")
            assert st == 200 and body == b"stderr-ok\n"

            st, _, body = req_h1(h1_port, "GET", "/php/app.php/extra/info")
            text = body.decode()
            assert st == 200 and "app.php" in text and "path_info=/extra/info" in text, f"custom-handler PATH_INFO: {text}"
            assert "env_a= " in text and "env_b=host_b" in text, f"setenv/unsetenv precedence: {text}"

            st, _, body = req_h1(h1_port, "GET", "/php/")
            assert st == 200 and "index.php" in body.decode(), f"index.php failed: {body!r}"

            st, _, _ = req_h1(h1_port, "GET", "/fcgi/timeout")
            assert st == 504, f"timeout->504 failed: {st}"

            st, _, _ = req_h1(h1_port, "GET", "/fcgi/truncate")
            assert st == 502, f"truncate->502 failed: {st}"

            st1, h1_1, _ = req_h1(h1_port, "GET", "/fcgi-no-ka/a")
            st2, h1_2, _ = req_h1(h1_port, "GET", "/fcgi-no-ka/b")
            cid1 = dict((k.lower(), v) for k, v in h1_1)["x-conn-id"]
            cid2 = dict((k.lower(), v) for k, v in h1_2)["x-conn-id"]
            assert st1 == 200 and st2 == 200 and cid1 != cid2, f"keepalive=0 reused conn: {cid1} vs {cid2}"

            _, ha, _ = req_h1(h1_port, "GET", "/fcgi/a")
            _, hb, _ = req_h1(h1_port, "GET", "/fcgi/b")
            ca = dict((k.lower(), v) for k, v in ha)["x-conn-id"]
            cb = dict((k.lower(), v) for k, v in hb)["x-conn-id"]
            assert ca == cb, f"keepalive>0 did not reuse conn: {ca} vs {cb}"
            time.sleep(0.55)
            _, hc, _ = req_h1(h1_port, "GET", "/fcgi/c")
            cc = dict((k.lower(), v) for k, v in hc)["x-conn-id"]
            assert cc != ca, f"keepalive>0 did not expire conn: {ca} vs {cc}"

            st, _, body = req_h1(h1_port, "POST", "/fcgi/early", body=b"E" * 70000)
            assert st == 200 and body == b"early-ok\n", f"H1 early response failed: {st} {body!r}"

            st, _, body = req_h2(h2_port, "GET", "/fcgi/stream")
            assert st == 200 and body == b"X" * 80000, f"H2 >64KiB stream failed: {st} len={len(body)}"

            st, _, body = req_h2(h2_port, "POST", "/fcgi/early", body=b"E" * 70000)
            assert st == 200 and body == b"early-ok\n", f"H2 early response failed: {st} {body!r}"

            st, _, body = req_h2(h2_port, "GET", "/fcgi-unix/h2")
            assert st == 200 and b"cid=" in body, f"H2 unix GET failed: {st} {body!r}"

            time.sleep(0.1)
            assert "mock-fcgi-stderr-line" in err_log.read_text(), "FCGI_STDERR not found in error-log"
            print("fastcgi-transport live H1+H2 TCP+Unix wire check passed")
        finally:
            fcgi_tcp.close()
            fcgi_unix.close()
            if err_log.exists():
                log_txt = err_log.read_text()
                if log_txt:
                    print(f"error-log:\n{log_txt}", file=sys.stderr)
            for name, pr in (("h1", proc_h1), ("h2", proc_h2)):
                if pr.poll() is None:
                    pr.send_signal(signal.SIGTERM)
                    pr.wait(timeout=5)
                else:
                    print(f"proc_{name} exited early with {pr.returncode}: {pr.stderr.read()}", file=sys.stderr)


if __name__ == "__main__":
    main()
